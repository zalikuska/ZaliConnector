//! Как дойти до релея: обычный TCP на 7777 или WebSocket поверх TLS на 443 (через nginx),
//! при необходимости — через HTTP-прокси из `HTTPS_PROXY` (метод CONNECT).
//!
//! Адрес релея:
//!   `host[:порт]`              — как раньше; порт TCP по умолчанию 7777, для wss берётся host:443
//!   `wss://host[:порт][/путь]` — только WebSocket (порт 443, путь /zc по умолчанию); `https://` — то же
//!   `tcp://host[:порт]`        — только TCP
//!
//! Режим (`--transport`, `ZC_TRANSPORT`, `zc config --transport`):
//!   `auto` (по умолчанию) — TCP, а если не вышло за несколько секунд — wss; если для релея задан
//!                           HTTPS-прокси, наоборот: сначала wss через прокси, потом TCP;
//!   `tcp`, `wss`          — только этот способ.

use crate::proto::{keepalive, read_line, with_port, DEFAULT_RELAY_PORT};
use anyhow::{anyhow, bail, Context, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

pub const DEFAULT_WS_PATH: &str = "/zc";
const TCP_PROBE: Duration = Duration::from_secs(4);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    Auto,
    Tcp,
    Wss,
}

impl Transport {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Transport::Auto,
            "tcp" | "7777" => Transport::Tcp,
            "wss" | "ws" | "https" | "443" | "websocket" => Transport::Wss,
            other => bail!("неизвестный транспорт «{other}» (auto, tcp или wss)"),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Transport::Auto => "auto",
            Transport::Tcp => "tcp",
            Transport::Wss => "wss",
        }
    }
}

/// Куда подключаться к релею по каждому из способов.
#[derive(Clone, Debug)]
pub struct Relay {
    /// host:порт для TCP (и для UDP-запроса внешнего адреса при пробивке NAT)
    pub tcp_addr: String,
    /// имя для TLS/Host и порт wss
    pub host: String,
    pub wss_port: u16,
    pub path: String,
    /// способ, заданный схемой в адресе (`wss://`, `tcp://`)
    pub forced: Option<Transport>,
}

/// Отрезает `:порт` от `host:порт` / `[v6]:порт`.
pub fn split_host_port(s: &str) -> (String, Option<u16>) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once(']') {
            return (h.to_string(), p.strip_prefix(':').and_then(|p| p.parse().ok()));
        }
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_string(), p.parse().ok())
        }
        _ => (s.to_string(), None),
    }
}

fn join_host_port(h: &str, p: u16) -> String {
    if h.contains(':') { format!("[{h}]:{p}") } else { format!("{h}:{p}") }
}

impl Relay {
    pub fn parse(spec: &str) -> Result<Relay> {
        let spec = spec.trim().trim_end_matches('/');
        let (scheme, rest) = match spec.split_once("://") {
            Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
            None => (None, spec),
        };
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, DEFAULT_WS_PATH.to_string()),
        };
        if hostport.is_empty() {
            bail!("пустой адрес релея");
        }
        let (host, port) = split_host_port(hostport);
        let tcp_default = join_host_port(&host, DEFAULT_RELAY_PORT);
        Ok(match scheme.as_deref() {
            None => Relay {
                tcp_addr: with_port(hostport, DEFAULT_RELAY_PORT),
                host,
                wss_port: 443,
                path,
                forced: None,
            },
            Some("wss" | "https") => Relay { tcp_addr: tcp_default, host, wss_port: port.unwrap_or(443), path, forced: Some(Transport::Wss) },
            Some("tcp") => Relay { tcp_addr: with_port(hostport, DEFAULT_RELAY_PORT), host, wss_port: 443, path, forced: Some(Transport::Tcp) },
            Some(s) => bail!("неизвестная схема адреса релея: {s}:// (можно wss://, https://, tcp://)"),
        })
    }

    /// Сравнимая форма (чтобы понять, совпадает ли релей с настроенным по умолчанию).
    pub fn key(&self) -> String {
        format!("{}|{}:{}{}", self.tcp_addr, self.host, self.wss_port, self.path)
    }

    fn order(&self, pref: Transport) -> Vec<Transport> {
        match self.forced.unwrap_or(pref) {
            Transport::Tcp => vec![Transport::Tcp],
            Transport::Wss => vec![Transport::Wss],
            Transport::Auto if proxy_for(&self.host).is_some() => vec![Transport::Wss, Transport::Tcp],
            Transport::Auto => vec![Transport::Tcp, Transport::Wss],
        }
    }
}

/// Подключается к релею выбранным способом (в `auto` — перебирает). Возвращает поток,
/// готовый к строкам `ZC1 …`, и способ, которым получилось.
pub async fn dial(relay: &Relay, pref: Transport) -> Result<(BoxStream, Transport)> {
    let order = relay.order(pref);
    let many = order.len() > 1;
    let mut errs = Vec::new();
    for t in order {
        let r = match t {
            Transport::Tcp => {
                let limit = if many { TCP_PROBE } else { CONNECT_TIMEOUT };
                tcp(&relay.tcp_addr, limit).await.map(|s| Box::new(s) as BoxStream)
            }
            _ => wss(relay).await,
        };
        match r {
            Ok(s) => return Ok((s, t)),
            Err(e) => {
                crate::punch::debug(&format!("релей через {}: {e:#}", t.name()));
                errs.push(format!("{}: {e:#}", t.name()));
            }
        }
    }
    Err(anyhow!("{}", errs.join("; ")))
}

pub async fn tcp(addr: &str, limit: Duration) -> Result<TcpStream> {
    let s = timeout(limit, TcpStream::connect(addr))
        .await
        .with_context(|| format!("таймаут подключения к {addr}"))?
        .with_context(|| format!("не могу подключиться к {addr}"))?;
    keepalive(&s);
    Ok(s)
}

/// WebSocket поверх TLS (или без TLS при `ZC_HTTPS_PLAIN`, только для тестов) до релея.
async fn wss(relay: &Relay) -> Result<BoxStream> {
    let s = https_stream(&relay.host, relay.wss_port).await?;
    let mut s = s;
    timeout(CONNECT_TIMEOUT, crate::ws::client_handshake(&mut s, &relay.host, &relay.path))
        .await
        .context("таймаут websocket-рукопожатия")??;
    Ok(Box::new(crate::ws::WsStream::new(s, true)))
}

/// TCP (напрямую или через HTTP-прокси) + TLS до host:port. Тестовые переменные:
/// `ZC_HTTPS_ADDR` — куда реально подключаться, `ZC_HTTPS_PLAIN` — без TLS.
pub async fn https_stream(host: &str, port: u16) -> Result<BoxStream> {
    let target = join_host_port(host, port);
    let tcp = match std::env::var("ZC_HTTPS_ADDR") {
        Ok(a) => tcp(&a, CONNECT_TIMEOUT).await?,
        Err(_) => match proxy_for(host) {
            Some(p) => via_proxy(&p, &target).await?,
            None => tcp(&target, CONNECT_TIMEOUT).await?,
        },
    };
    if std::env::var_os("ZC_HTTPS_PLAIN").is_some() {
        return Ok(Box::new(tcp));
    }
    let tls = timeout(CONNECT_TIMEOUT, tls_connector()?.connect(server_name(host)?, tcp))
        .await
        .context("таймаут TLS")?
        .with_context(|| format!("TLS-соединение с {host} не удалось"))?;
    Ok(Box::new(tls))
}

fn server_name(host: &str) -> Result<quinn::rustls::pki_types::ServerName<'static>> {
    quinn::rustls::pki_types::ServerName::try_from(host.to_string()).context("плохое имя сервера")
}

/// Корни: встроенные (webpki) + дополнительные из `ZC_CA_FILE` и `SSL_CERT_FILE` (PEM) —
/// нужны за прокси, которые перешифровывают TLS своим сертификатом.
fn tls_connector() -> Result<tokio_rustls::TlsConnector> {
    use quinn::rustls::{self, pki_types::{pem::PemObject, CertificateDer}};
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for var in ["ZC_CA_FILE", "SSL_CERT_FILE"] {
        let Some(path) = std::env::var_os(var) else { continue };
        match CertificateDer::pem_file_iter(&path) {
            Ok(it) => {
                for c in it.flatten() {
                    let _ = roots.add(c);
                }
            }
            Err(e) => crate::punch::debug(&format!("{var}: {e}")),
        }
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

// ------------------------------------------------------------------ прокси

#[derive(Debug, PartialEq)]
pub struct Proxy {
    addr: String,
    auth: Option<String>,
}

fn env_any(names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| std::env::var(n).ok().filter(|v| !v.trim().is_empty()))
}

/// HTTP-прокси для этого хоста из `HTTPS_PROXY`/`ALL_PROXY` с учётом `NO_PROXY`.
pub fn proxy_for(host: &str) -> Option<Proxy> {
    let url = env_any(&["ZC_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"])?;
    let no = env_any(&["no_proxy", "NO_PROXY"]).unwrap_or_default();
    if no_proxy_match(&no, host) {
        return None;
    }
    parse_proxy(&url)
}

pub fn parse_proxy(url: &str) -> Option<Proxy> {
    let url = url.trim();
    let rest = match url.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("http") => r,
        Some((s, _)) => {
            crate::punch::debug(&format!("прокси {s}:// не поддерживается (только http://), иду без него"));
            return None;
        }
        None => url,
    };
    let rest = rest.split('/').next().unwrap_or(rest);
    let (auth, hp) = match rest.rsplit_once('@') {
        Some((a, h)) => (Some(crate::ws::base64(pct_decode(a).as_bytes())), h),
        None => (None, rest),
    };
    if hp.is_empty() {
        return None;
    }
    Some(Proxy { addr: with_port(hp, 80), auth })
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn no_proxy_match(list: &str, host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    list.split(',').map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()).any(|e| {
        if e == "*" {
            return true;
        }
        let e = e.trim_start_matches("*.").trim_start_matches('.');
        let e = split_host_port(e).0;
        host == e || host.ends_with(&format!(".{e}"))
    })
}

async fn via_proxy(p: &Proxy, target: &str) -> Result<TcpStream> {
    let mut s = tcp(&p.addr, CONNECT_TIMEOUT).await.context("прокси недоступен")?;
    let auth = p.auth.as_ref().map(|a| format!("Proxy-Authorization: Basic {a}\r\n")).unwrap_or_default();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n").as_bytes()).await?;
    let status = timeout(CONNECT_TIMEOUT, read_line(&mut s)).await.context("прокси не отвечает")??;
    loop {
        if read_line(&mut s).await?.trim().is_empty() {
            break;
        }
    }
    if status.split_whitespace().nth(1) != Some("200") {
        bail!("прокси {} не пустил к {target}: {status}", p.addr);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_specs() {
        let r = Relay::parse("zc.zalikus.org").unwrap();
        assert_eq!((r.tcp_addr.as_str(), r.host.as_str(), r.wss_port, r.path.as_str(), r.forced), ("zc.zalikus.org:7777", "zc.zalikus.org", 443, "/zc", None));
        let r = Relay::parse("vps.example.com:9000").unwrap();
        assert_eq!((r.tcp_addr.as_str(), r.host.as_str(), r.wss_port), ("vps.example.com:9000", "vps.example.com", 443));
        let r = Relay::parse("wss://relay.example.org").unwrap();
        assert_eq!((r.tcp_addr.as_str(), r.wss_port, r.path.as_str(), r.forced), ("relay.example.org:7777", 443, "/zc", Some(Transport::Wss)));
        let r = Relay::parse("https://relay.example.org:8443/zc2/").unwrap();
        assert_eq!((r.wss_port, r.path.as_str()), (8443, "/zc2"));
        let r = Relay::parse("tcp://1.2.3.4").unwrap();
        assert_eq!((r.tcp_addr.as_str(), r.forced), ("1.2.3.4:7777", Some(Transport::Tcp)));
        let r = Relay::parse("[2001:db8::1]:7000").unwrap();
        assert_eq!((r.tcp_addr.as_str(), r.host.as_str()), ("[2001:db8::1]:7000", "2001:db8::1"));
        assert!(Relay::parse("ftp://x").is_err());
    }

    #[test]
    fn proxies() {
        assert_eq!(parse_proxy("http://127.0.0.1:3128"), Some(Proxy { addr: "127.0.0.1:3128".into(), auth: None }));
        assert_eq!(parse_proxy("proxy.corp"), Some(Proxy { addr: "proxy.corp:80".into(), auth: None }));
        assert_eq!(parse_proxy("http://u%40x:p@proxy:8080/").unwrap().auth.as_deref(), Some("dUB4OnA="));
        assert_eq!(parse_proxy("socks5://h:1"), None);
        assert!(no_proxy_match("localhost,.corp.local", "a.corp.local"));
        assert!(no_proxy_match("example.org", "zc.example.org"));
        assert!(no_proxy_match("*", "x"));
        assert!(!no_proxy_match("localhost,127.0.0.1", "zc.zalikus.org"));
        assert!(!no_proxy_match("ample.org", "example.org"));
    }

    #[test]
    fn transports() {
        assert_eq!(Transport::parse("WSS").unwrap(), Transport::Wss);
        assert_eq!(Transport::parse("443").unwrap(), Transport::Wss);
        assert_eq!(Transport::parse("").unwrap(), Transport::Auto);
        assert!(Transport::parse("udp").is_err());
    }
}
