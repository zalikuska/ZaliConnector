//! Релей: хосты регистрируются по «комнате», клиенты подключаются к ней,
//! сервер просто гонит байты между ними (трафик зашифрован end-to-end).
//!
//! Протокол (строки):
//!   host   → `ZC1 HOST <room> [token]`     ← `OK`, позже `GO` когда пришёл клиент
//!   client → `ZC1 CONNECT <room> [token]`  ← `OK` или `ERR <причина>`

use crate::proto::{keepalive, read_line};
use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const MAX_PER_ROOM: usize = 8;
const MAX_TOTAL: usize = 4096;

pub struct State {
    pub(crate) token: Option<String>,
    waiting: Mutex<HashMap<String, VecDeque<TcpStream>>>,
}

impl State {
    pub(crate) fn push(&self, room: String, s: TcpStream) -> bool {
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

    fn pop(&self, room: &str) -> Option<TcpStream> {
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
    pub(crate) async fn take_host(&self, room: &str) -> Option<TcpStream> {
        loop {
            let mut h = self.pop(room)?;
            // живой ли ожидающий хост? (EOF/ошибка = мёртв, WouldBlock = жив)
            let mut b = [0u8; 1];
            match h.try_read(&mut b) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => continue,
            }
            if h.write_all(b"GO\n").await.is_err() {
                continue;
            }
            return Some(h);
        }
    }
}

pub async fn run(bind: &str, token: Option<String>, no_udp: bool, http: Option<String>) -> Result<()> {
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
    let st = Arc::new(State { token, waiting: Mutex::new(HashMap::new()) });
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
    let p: Vec<&str> = line.split_whitespace().collect();
    if p.len() < 3 || p[0] != "ZC1" || p[2].len() > 64 || !p[2].chars().all(|c| c.is_ascii_hexdigit()) {
        s.write_all(b"ERR bad request\n").await?;
        return Ok(());
    }
    if let Some(tok) = &st.token {
        if p.get(3) != Some(&tok.as_str()) {
            s.write_all(b"ERR unauthorized\n").await?;
            return Ok(());
        }
    }
    let room = p[2].to_string();
    match p[1] {
        "HOST" => {
            s.write_all(b"OK\n").await?;
            if !st.push(room, s) {
                eprintln!("слишком много ожидающих хостов, соединение отброшено");
            }
        }
        "CONNECT" => {
            let Some(mut host) = st.take_host(&room).await else {
                s.write_all(b"ERR host offline\n").await?;
                return Ok(());
            };
            s.write_all(b"OK\n").await?;
            let _ = tokio::io::copy_bidirectional(&mut s, &mut host).await;
        }
        _ => s.write_all(b"ERR bad request\n").await?,
    }
    Ok(())
}
