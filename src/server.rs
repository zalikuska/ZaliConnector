//! Релей: хосты регистрируются по «комнате», клиенты подключаются к ней,
//! сервер просто гонит байты между ними (трафик зашифрован end-to-end).
//!
//! Протокол (строки):
//!   host   → `ZC1 HOST <room> [token]`     ← `OK`, позже `GO` когда пришёл клиент
//!   client → `ZC1 CONNECT <room> [token]`  ← `OK` или `ERR <причина>`
//!
//! Тот же протокол идёт и по TCP (порт 7777), и внутри WebSocket на 443 (`--http` за nginx,
//! см. web.rs); хост и клиент могут прийти разными способами — релей их всё равно сведёт.

use crate::proto::{keepalive, read_line};
use crate::transport::BoxStream;
use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const MAX_PER_ROOM: usize = 8;
const MAX_TOTAL: usize = 4096;

/// Хост, ожидающий клиента.
pub(crate) enum Waiting {
    /// по TCP: живость проверяется чтением без блокировки
    Tcp(TcpStream),
    /// по WebSocket: соединение держит своя задача (отвечает на ping), отдаёт его по запросу
    Ws(mpsc::Sender<oneshot::Sender<BoxStream>>),
}

pub struct State {
    pub(crate) token: Option<String>,
    /// приватный ключ для транспорта `noise` (путь /zn); без него путь выключен
    pub(crate) noise: Option<[u8; 32]>,
    waiting: Mutex<HashMap<String, VecDeque<Waiting>>>,
}

impl State {
    pub(crate) fn new(token: Option<String>, noise: Option<[u8; 32]>) -> Self {
        State { token, noise, waiting: Mutex::new(HashMap::new()) }
    }

    pub(crate) fn push(&self, room: String, s: Waiting) -> bool {
        let mut m = self.waiting.lock().unwrap();
        if m.values().map(|q| q.len()).sum::<usize>() >= MAX_TOTAL {
            return false;
        }
        let q = m.entry(room).or_default();
        if q.len() >= MAX_PER_ROOM {
            q.pop_front(); // самый старый закроется
        }
        q.push_back(s);
        true
    }

    fn pop(&self, room: &str) -> Option<Waiting> {
        let mut m = self.waiting.lock().unwrap();
        let q = m.get_mut(room)?;
        let s = q.pop_back(); // свежие соединения живее
        if q.is_empty() {
            m.remove(room);
        }
        s
    }
}

impl State {
    /// Забирает живого ожидающего хоста комнаты и будит его (`GO`).
    pub(crate) async fn take_host(&self, room: &str) -> Option<BoxStream> {
        loop {
            match self.pop(room)? {
                Waiting::Tcp(mut h) => {
                    // живой ли ожидающий хост? (EOF/ошибка = мёртв, WouldBlock = жив)
                    let mut b = [0u8; 1];
                    match h.try_read(&mut b) {
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        _ => continue,
                    }
                    if h.write_all(b"GO\n").await.is_err() {
                        continue;
                    }
                    return Some(Box::new(h));
                }
                Waiting::Ws(tx) => {
                    let (otx, orx) = oneshot::channel();
                    if tx.send(otx).await.is_err() {
                        continue; // задача уже кончилась: хост отвалился
                    }
                    match orx.await {
                        Ok(s) => return Some(s),
                        Err(_) => continue,
                    }
                }
            }
        }
    }
}

/// Держит ожидающего WebSocket-хоста: читает (так обрабатываются ping/pong и замечается обрыв),
/// а когда приходит клиент — пишет `GO` и отдаёт соединение.
pub(crate) fn hold_ws<S>(ws: S) -> Waiting
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = mpsc::channel::<oneshot::Sender<BoxStream>>(1);
    tokio::spawn(async move {
        let mut ws = ws;
        let mut b = [0u8; 64];
        tokio::select! {
            req = rx.recv() => {
                let Some(req) = req else { return }; // вытеснен из очереди
                if ws.write_all(b"GO\n").await.is_err() || ws.flush().await.is_err() {
                    return;
                }
                let _ = req.send(Box::new(ws));
            }
            // до GO хост ничего не шлёт: данные или EOF = соединение больше не годится
            _ = ws.read(&mut b) => {}
        }
    });
    Waiting::Ws(tx)
}

pub async fn run(bind: &str, token: Option<String>, no_udp: bool, http: Option<String>, noise_key: Option<std::path::PathBuf>) -> Result<()> {
    let noise = match &noise_key {
        Some(p) => Some(crate::noiserelay::load_or_create(p)?),
        None => None,
    };
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("не могу занять {bind}"))?;
    eprintln!("ZaliConnector: relay слушает на {bind}{}", if token.is_some() { " (нужен токен)" } else { "" });
    if !no_udp {
        // «STUN»: говорит каждому его внешний UDP-адрес — нужно для прямого соединения
        let udp = UdpSocket::bind(bind)
            .await
            .with_context(|| format!("не могу занять UDP {bind}"))?;
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                let Ok((n, peer)) = udp.recv_from(&mut buf).await else { continue };
                // запрос должен быть ≥32 байт, ответ короче: чтобы релей нельзя было использовать для усиления
                if n >= 32 && buf.starts_with(b"ZCP1") {
                    let _ = udp.send_to(format!("ZCP1 {peer}").as_bytes(), peer).await;
                }
            }
        });
    }
    let st = Arc::new(State::new(token, noise));
    if let Some(addr) = http {
        crate::web::spawn(&addr, st.clone()).await?;
    }
    loop {
        let (s, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("accept: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let st = st.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(s, &st).await {
                eprintln!("[{peer}] {e:#}");
            }
        });
    }
}

async fn handle(mut s: TcpStream, st: &State) -> Result<()> {
    keepalive(&s);
    let line = timeout(Duration::from_secs(10), read_line(&mut s))
        .await
        .context("таймаут приветствия")??;
    handle_line(s, &line, st, Waiting::Tcp).await
}

/// Обрабатывает приветствие `ZC1 …` (уже прочитанное) на соединении `s`.
/// `wait` превращает соединение хоста в ожидающего (по-разному для TCP и WebSocket).
pub(crate) async fn handle_line<S, F>(mut s: S, line: &str, st: &State, wait: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(S) -> Waiting,
{
    let p: Vec<&str> = line.split_whitespace().collect();
    if p.len() < 3 || p[0] != "ZC1" || p[2].len() > 64 || !p[2].chars().all(|c| c.is_ascii_hexdigit()) {
        err(&mut s, b"ERR bad request\n").await?;
        return Ok(());
    }
    if let Some(tok) = &st.token {
        if p.get(3) != Some(&tok.as_str()) {
            err(&mut s, b"ERR unauthorized\n").await?;
            return Ok(());
        }
    }
    let room = p[2].to_string();
    match p[1] {
        "HOST" => {
            s.write_all(b"OK\n").await?;
            s.flush().await?;
            if !st.push(room, wait(s)) {
                eprintln!("слишком много ожидающих хостов, соединение отброшено");
            }
        }
        "CONNECT" => {
            let Some(mut host) = st.take_host(&room).await else {
                err(&mut s, b"ERR host offline\n").await?;
                return Ok(());
            };
            s.write_all(b"OK\n").await?;
            s.flush().await?;
            let _ = tokio::io::copy_bidirectional(&mut s, &mut host).await;
            let _ = s.shutdown().await;
            let _ = host.shutdown().await;
        }
        _ => err(&mut s, b"ERR bad request\n").await?,
    }
    Ok(())
}

async fn err<S: AsyncWrite + Unpin>(s: &mut S, msg: &[u8]) -> Result<()> {
    s.write_all(msg).await?;
    s.flush().await?;
    let _ = s.shutdown().await;
    Ok(())
}
