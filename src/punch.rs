//! Прямое соединение сквозь NAT: UDP hole punching + QUIC.
//!
//! 1. Обе стороны узнают свой внешний UDP-адрес у релея («STUN»).
//! 2. Обмениваются адресами по уже зашифрованному каналу через релей.
//! 3. Одновременно шлют друг другу UDP-пакеты (NAT открываются) и поднимают QUIC.
//! 4. Поверх QUIC заново делается Noise-рукопожатие (сам TLS QUIC не проверяется, он
//!    нужен только как транспорт — аутентификация целиком на коде доступа).
//! 5. Если у обеих сторон получилось — работаем напрямую, иначе остаёмся на релее.

use crate::proto::*;
use anyhow::{bail, Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use quinn::rustls::crypto::CryptoProvider;
use quinn::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use quinn::rustls::{self, DigitallySignedStruct, SignatureScheme};
use quinn::{Connection, Endpoint, EndpointConfig, RecvStream, SendStream, TokioRuntime, TransportConfig};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{sleep, timeout};

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Clone, Copy, PartialEq)]
pub enum Role {
    Client,
    Host,
}

/// Установленное прямое соединение. `ep` и `conn` нужно держать живыми, пока идёт сессия.
pub struct Direct {
    pub ep: Endpoint,
    pub conn: Connection,
    pub r: RecvStream,
    pub w: SendStream,
    pub crypto: Crypto,
}

impl Direct {
    pub fn close(&self) {
        self.conn.close(0u32.into(), b"bye");
    }
}

pub(crate) fn debug(msg: &str) {
    if std::env::var_os("ZC_DEBUG").is_some() {
        eprintln!("[zc debug] {msg}");
    }
}

// ----------------------------------------------------------------------- STUN

/// Узнаёт внешний UDP-адрес у релея. Сокет возвращается, чтобы потом отдать его QUIC:
/// тот же локальный порт = то же NAT-отображение.
async fn stun(relay: &str) -> Result<(UdpSocket, String)> {
    let relay_addr = tokio::net::lookup_host(relay)
        .await?
        .find(|a| a.is_ipv4())
        .context("у релея нет IPv4-адреса")?;
    tokio::task::spawn_blocking(move || {
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.set_read_timeout(Some(Duration::from_millis(500)))?;
        let mut req = [0u8; 64];
        req[..4].copy_from_slice(b"ZCP1");
        let mut buf = [0u8; 128];
        for _ in 0..4 {
            sock.send_to(&req, relay_addr)?;
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                if from == relay_addr {
                    if let Some(addr) = text.strip_prefix("ZCP1 ") {
                        if addr.parse::<SocketAddr>().is_ok() {
                            sock.set_read_timeout(None)?;
                            sock.set_nonblocking(true)?;
                            return Ok((sock, addr.to_string()));
                        }
                    }
                }
            }
        }
        bail!("релей не отвечает по UDP")
    })
    .await?
}

// ----------------------------------------------------------------- QUIC-конфиги

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(10)));
    t.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    Arc::new(t)
}

/// Сертификат не проверяем: личность проверяет Noise с кодом доступа поверх потока.
#[derive(Debug)]
pub(crate) struct AcceptAny(pub(crate) Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn server_config() -> Result<quinn::ServerConfig> {
    let ck = rcgen::generate_simple_self_signed(vec!["zc".to_string()])?;
    let cert = ck.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
    let mut sc = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    sc.alpn_protocols = vec![b"zc1".to_vec()];
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(sc)?));
    cfg.transport_config(transport());
    Ok(cfg)
}

fn client_config() -> Result<quinn::ClientConfig> {
    let p = provider();
    let mut cc = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(p)))
        .with_no_client_auth();
    cc.alpn_protocols = vec![b"zc1".to_vec()];
    let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(cc)?));
    cfg.transport_config(transport());
    Ok(cfg)
}

// ---------------------------------------------------------------- попытка

/// Шлёт мелкие «пробивающие» пакеты с того же сокета, что использует QUIC.
/// (Первый байт 0 — не валидный QUIC, получатель молча отбросит.)
fn spawn_punching(sock: &UdpSocket, peer: SocketAddr) {
    if let Ok(s) = sock.try_clone() {
        tokio::spawn(async move {
            for _ in 0..40 {
                let _ = s.send_to(&[0u8; 8], peer);
                sleep(Duration::from_millis(100)).await;
            }
        });
    }
}

async fn try_direct(role: Role, sock: UdpSocket, peer: SocketAddr, secret: &Secret) -> Result<Direct> {
    spawn_punching(&sock, peer);
    match role {
        Role::Client => {
            let mut ep = Endpoint::new(EndpointConfig::default(), None, sock, Arc::new(TokioRuntime))?;
            ep.set_default_client_config(client_config()?);
            let conn = ep.connect(peer, "zc")?.await?;
            let (mut w, mut r) = conn.open_bi().await?;
            let crypto = handshake_initiator(&mut r, &mut w, secret).await?;
            Ok(Direct { ep, conn, r, w, crypto })
        }
        Role::Host => {
            let ep = Endpoint::new(EndpointConfig::default(), Some(server_config()?), sock, Arc::new(TokioRuntime))?;
            let conn = ep.accept().await.context("endpoint закрыт")?.await?;
            let (mut w, mut r) = conn.accept_bi().await?;
            let crypto = handshake_responder(&mut r, &mut w, secret).await?;
            Ok(Direct { ep, conn, r, w, crypto })
        }
    }
}

async fn expect_punch<R: AsyncRead + Unpin>(r: &mut R, c: &Crypto) -> Result<String> {
    match timeout(Duration::from_secs(20), recv(r, c))
        .await
        .context("собеседник не ответил")??
    {
        Some(Msg::Punch { addr }) => Ok(addr),
        Some(m) => bail!("ожидался Punch, пришло {m:?}"),
        None => bail!("соединение закрыто"),
    }
}

/// Пробует установить прямое соединение. `r`/`w`/`crypto` — уже защищённый канал через релей.
/// `Ok(None)` — прямое не вышло (или не нужно), продолжаем через релей.
pub async fn negotiate<R, W>(
    r: &mut R,
    w: &mut W,
    crypto: &Crypto,
    role: Role,
    relay: &str,
    secret: &Secret,
    enabled: bool,
) -> Result<Option<Direct>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut sock: Option<(UdpSocket, String)> = None;
    let peer_addr;
    if role == Role::Client {
        if enabled {
            sock = stun(relay).await.map_err(|e| debug(&format!("stun: {e:#}"))).ok();
        }
        let mine = sock.as_ref().map(|s| s.1.clone()).unwrap_or_default();
        send(w, crypto, &Msg::Punch { addr: mine }).await?;
        peer_addr = expect_punch(r, crypto).await?;
    } else {
        peer_addr = expect_punch(r, crypto).await?;
        if enabled && !peer_addr.is_empty() {
            sock = stun(relay).await.map_err(|e| debug(&format!("stun: {e:#}"))).ok();
        }
        let mine = sock.as_ref().map(|s| s.1.clone()).unwrap_or_default();
        send(w, crypto, &Msg::Punch { addr: mine }).await?;
    }

    let attempt = match (sock, peer_addr.parse::<SocketAddr>()) {
        (Some((s, mine)), Ok(peer)) => {
            debug(&format!("пробиваю {mine} ↔ {peer}"));
            match timeout(ATTEMPT_TIMEOUT, try_direct(role, s, peer, secret)).await {
                Ok(Ok(d)) => Some(d),
                Ok(Err(e)) => {
                    debug(&format!("прямое не вышло: {e:#}"));
                    None
                }
                Err(_) => {
                    debug("прямое не вышло: таймаут");
                    None
                }
            }
        }
        _ => None,
    };

    // используем прямой путь только если он получился у обеих сторон
    send(w, crypto, &Msg::PunchResult(attempt.is_some())).await?;
    let peer_ok = matches!(
        timeout(Duration::from_secs(15), recv(r, crypto)).await,
        Ok(Ok(Some(Msg::PunchResult(true))))
    );
    if peer_ok {
        Ok(attempt)
    } else {
        if let Some(d) = &attempt {
            d.close();
        }
        Ok(None)
    }
}
