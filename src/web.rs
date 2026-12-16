//! HTTPS-вход релея (за nginx на 443): клиент `zc ssh --https пользователь@КОД` подключается к серверу
//! обычным HTTPS-запросом с `Upgrade: zc`, а сервер сам заходит на хост по ssh со своим ключом
//! и отдаёт клиенту терминал. Ключ сервера ставится на хост автоматически при каждом подключении
//! (по каналу zc, уже защищённому кодом доступа).
//!
//! ВАЖНО: в этой схеме сервер видит всю сессию (команды, вывод, пароли), а его ключ допущен на хостах.
//!
//! Протокол после `101 Switching Protocols` (строки, затем обычные кадры сессии без шифрования):
//!   клиент → `ZCW1 <пользователь> <порт sshd> <код> [токен]`   ← `OK <заметка>` или `ERR <причина>`
//!
//! Кроме того, здесь же работает **обычный релей по 443**: запрос `GET /zc` с `Upgrade: websocket`,
//! внутри WebSocket — тот же протокол `ZC1 HOST|CONNECT`, что и на порту 7777 (сквозное шифрование
//! клиент ↔ хост сохраняется, сервер видит только шифртекст). Для этого ssh-ключ сервера не нужен.

use crate::proto::*;
use crate::punch::{self, Role};
use crate::server::State;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const MAX_SESSIONS: usize = 32;

fn key_path() -> PathBuf {
    crate::config::dir().join("relay_ed25519")
}

/// Ключ сервера для входа на хосты: создаётся при первом запуске (без парольной фразы).
fn ensure_key() -> Result<String> {
    let k = key_path();
    std::fs::create_dir_all(crate::config::dir()).context("не могу создать папку настроек")?;
    if !k.exists() {
        let st = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "zc-relay"])
            .arg("-f")
            .arg(&k)
            .status()
            .context("не могу запустить ssh-keygen (нужен openssh-client)")?;
        if !st.success() {
            bail!("ssh-keygen не смог создать ключ");
        }
    }
    Ok(std::fs::read_to_string(k.with_extension("pub"))?.trim().to_string())
}

pub async fn spawn(addr: &str, st: Arc<State>) -> Result<()> {
    // без ssh-keygen не работает только `zc ssh --https`; релей по websocket работает всё равно
    let pubkey = match ensure_key() {
        Ok(k) => Some(k),
        Err(e) => {
            eprintln!("ZaliConnector: `zc ssh --https` выключен: {e:#}");
            None
        }
    };
    let l = TcpListener::bind(addr).await.with_context(|| format!("не могу занять {addr}"))?;
    eprintln!(
        "ZaliConnector: https-вход на {addr} (релей по websocket{})",
        pubkey
            .as_deref()
            .and_then(|k| k.split_whitespace().nth(1))
            .map(|b| format!(" + ssh через сервер, ключ …{}", &b[b.len().saturating_sub(16)..]))
            .unwrap_or_default()
    );
    let sem = Arc::new(Semaphore::new(MAX_SESSIONS));
    tokio::spawn(async move {
        loop {
            let Ok((s, peer)) = l.accept().await else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            let (st, pubkey, sem) = (st.clone(), pubkey.clone(), sem.clone());
            tokio::spawn(async move {
                let Ok(_permit) = sem.try_acquire() else {
                    let mut s = s;
                    let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n").await;
                    return;
                };
                if let Err(e) = handle(s, &st, pubkey.as_deref()).await {
                    eprintln!("[web {peer}] {e:#}");
                }
            });
        }
    });
    Ok(())
}

/// Читает HTTP-заголовки до пустой строки (по байту: за ними сразу идёт наш протокол).
async fn read_headers(s: &mut TcpStream) -> Result<String> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 8192 || s.read(&mut b).await? == 0 {
            bail!("плохой http-запрос");
        }
        buf.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && !u.starts_with('-')
        && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '\\' | '$' | '@'))
}

async fn handle(mut s: TcpStream, st: &State, pubkey: Option<&str>) -> Result<()> {
    keepalive(&s);
    let head = timeout(Duration::from_secs(10), read_headers(&mut s)).await.context("таймаут")??;
    let upgrade = crate::ws::header(&head, "upgrade").unwrap_or("").to_ascii_lowercase();
    if head.starts_with("GET /zn ") && upgrade == "websocket" {
        return handle_noise(s, &head, st).await;
    }
    if !head.starts_with("GET /zc ") || !(upgrade == "zc" || upgrade == "websocket") {
        s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
        return Ok(());
    }
    if upgrade == "websocket" {
        let Some(key) = crate::ws::header(&head, "sec-websocket-key") else {
            s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
            return Ok(());
        };
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            crate::ws::accept_key(key)
        );
        s.write_all(resp.as_bytes()).await?;
        let mut ws = crate::ws::WsStream::new(s, false);
        let line = timeout(Duration::from_secs(10), read_line(&mut ws)).await.context("таймаут приветствия")??;
        if line.starts_with("ZC1 ") {
            return crate::server::handle_line(ws, &line, st, crate::server::hold_ws).await;
        }
        return ssh_via_server(ws, &line, st, pubkey).await;
    }
    s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: zc\r\nConnection: Upgrade\r\n\r\n").await?;
    let line = timeout(Duration::from_secs(10), read_line(&mut s)).await.context("таймаут приветствия")??;
    if line.starts_with("ZC1 ") {
        return crate::server::handle_line(s, &line, st, crate::server::Waiting::Tcp).await;
    }
    ssh_via_server(s, &line, st, pubkey).await
}

/// `GET /zn` (транспорт `noise`): WebSocket, поверх него Noise_NK с приватным ключом релея.
/// Только релей (`ZC1 …`), ssh через этот путь не отдаём. Без `--noise-key` путь закрыт.
async fn handle_noise(mut s: TcpStream, head: &str, st: &State) -> Result<()> {
    let Some(priv_key) = st.noise else {
        s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
        return Ok(());
    };
    let Some(key) = crate::ws::header(head, "sec-websocket-key") else {
        s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
        return Ok(());
    };
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        crate::ws::accept_key(key)
    );
    s.write_all(resp.as_bytes()).await?;
    let ws = crate::ws::WsStream::new(s, false);
    let ws: crate::transport::BoxStream = Box::new(ws);
    let mut ns = timeout(Duration::from_secs(10), crate::noiserelay::responder(ws, &priv_key))
        .await
        .context("таймаут Noise-рукопожатия")??;
    let line = timeout(Duration::from_secs(10), read_line(&mut ns)).await.context("таймаут приветствия")??;
    if !line.starts_with("ZC1 ") {
        bail!("на /zn принимаем только ZC1");
    }
    crate::server::handle_line(ns, &line, st, crate::server::hold_ws).await
}

/// `ZCW1 …`: сервер сам заходит на хост по ssh и отдаёт терминал (см. описание модуля).
async fn ssh_via_server<S>(mut s: S, line: &str, st: &State, pubkey: Option<&str>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let prep = match pubkey.context("на сервере выключен вход по ssh (нет ssh-keygen)") {
        Ok(k) => prepare(line, st, k).await,
        Err(e) => Err(e),
    };
    let prep = match prep {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("{e:#}").replace('\n', " ");
            let _ = s.write_all(format!("ERR {msg}\n").as_bytes()).await;
            let _ = s.flush().await;
            return Err(e);
        }
    };
    s.write_all(format!("OK {}\n", prep.note).as_bytes()).await?;
    s.flush().await?;
    let (cr, cw) = tokio::io::split(s);
    let res = crate::host::serve_command(cr, cw, Crypto::plain(), &prep.secret, prep.argv).await;
    prep.leg.abort(); // сессия кончилась — закрываем туннель (и соединение с хостом)
    res
}

struct Prep {
    argv: Vec<String>,
    secret: Secret,
    note: String,
    leg: tokio::task::JoinHandle<Option<&'static str>>,
}

async fn prepare(line: &str, st: &State, pubkey: &str) -> Result<Prep> {
    let p: Vec<&str> = line.split_whitespace().collect();
    if p.len() < 4 || p[0] != "ZCW1" {
        bail!("плохой запрос");
    }
    if let Some(tok) = &st.token {
        if p.get(4) != Some(&tok.as_str()) {
            bail!("unauthorized");
        }
    }
    let (user, port) = (p[1], p[2].parse::<u16>().ok().filter(|&n| n != 0).context("плохой порт")?);
    if !valid_user(user) {
        bail!("недопустимое имя пользователя");
    }
    let secret = Secret::parse(p[3]).map_err(|_| anyhow::anyhow!("неверный код доступа"))?;

    // сервер сам становится клиентом zc для хоста: рукопожатие, ключ, туннель к sshd
    let host = st.take_host(&secret.room()).await.context("хост с таким кодом сейчас не подключён к релею")?;
    let (mut hr, mut hw) = tokio::io::split(host);
    let crypto = timeout(Duration::from_secs(10), handshake_initiator(&mut hr, &mut hw, &secret))
        .await
        .context("хост не ответил")?
        .map_err(|_| anyhow::anyhow!("не удалось связаться с хостом (неверный код?)"))?;
    // пробивка NAT серверу не нужна: он и так на связи с хостом
    let _ = punch::negotiate(&mut hr, &mut hw, &crypto, Role::Client, "", &secret, false).await?;
    let (lport, leg, note) = crate::tunnel::start_ssh_leg(hr, hw, crypto, pubkey.to_string(), port).await?;

    let kh = crate::config::dir().join("known_hosts");
    let argv: Vec<String> = [
        "ssh".to_string(),
        "-F".into(), "/dev/null".into(),
        "-p".into(), lport.to_string(),
        "-i".into(), key_path().display().to_string(),
        "-o".into(), "IdentitiesOnly=yes".into(),
        "-o".into(), format!("UserKnownHostsFile={}", kh.display()),
        "-o".into(), format!("HostKeyAlias=zc-{}", &secret.room()[..8]),
        "-o".into(), "StrictHostKeyChecking=accept-new".into(),
        "-o".into(), "ServerAliveInterval=15".into(),
        format!("{user}@127.0.0.1"),
    ].into();

    Ok(Prep { argv, secret, note, leg })
}
