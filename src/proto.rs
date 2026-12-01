//! Общий протокол: код доступа, фреймы, Noise-шифрование, сообщения.

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MAX_CHUNK: usize = 16 * 1024;
pub const DEFAULT_HOST_PORT: u16 = 7722;
pub const DEFAULT_RELAY_PORT: u16 = 7777;
/// Первая строка, которую `zc host --stdio` печатает в stdout (чтобы пропустить
/// мусор из .bashrc и т.п. при подключении через ssh).
pub const STDIO_MAGIC: &str = "ZCSTDIO1";
const NOISE_PARAMS: &str = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";

// ---------------------------------------------------------------- код доступа

/// Секрет хоста (160 бит). Человеку показывается как `zc1-xxxxxxxx-...`.
#[derive(Clone)]
pub struct Secret([u8; 20]);

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Secret {
    pub fn generate() -> Result<Self> {
        let mut b = [0u8; 20];
        getrandom::fill(&mut b).map_err(|e| anyhow!("rng error: {e}"))?;
        Ok(Secret(b))
    }

    pub fn code(&self) -> String {
        let h = hex(&self.0);
        let parts: Vec<&str> = (0..5).map(|i| &h[i * 8..i * 8 + 8]).collect();
        format!("zc1-{}", parts.join("-"))
    }

    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        let s = s.strip_prefix("zc1-").unwrap_or(s);
        let h: String = s.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect();
        if h.len() != 40 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("неверный код доступа (ожидается вид zc1-xxxxxxxx-xxxxxxxx-xxxxxxxx-xxxxxxxx-xxxxxxxx)");
        }
        let mut b = [0u8; 20];
        for i in 0..20 {
            b[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16)?;
        }
        Ok(Secret(b))
    }

    fn derive(&self, label: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(label.as_bytes());
        h.update(self.0);
        h.finalize().into()
    }

    /// Ключ Noise PSK.
    fn psk(&self) -> [u8; 32] {
        self.derive("zc-psk-v1")
    }

    /// Публичное имя «комнаты» на релее (хеш, секрет по нему не восстановить).
    pub fn room(&self) -> String {
        hex(&self.derive("zc-room-v1")[..8])
    }
}

// ------------------------------------------------------------------- фреймы

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 2];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    match r.read_exact(&mut buf).await {
        Ok(_) => Ok(Some(buf)),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> Result<()> {
    if data.len() > u16::MAX as usize {
        bail!("frame too large");
    }
    let mut b = Vec::with_capacity(2 + data.len());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    w.write_all(&b).await?;
    w.flush().await?;
    Ok(())
}

/// Читает строку до `\n` побайтно (чтобы не «съесть» следующие данные).
pub async fn read_line<R: AsyncRead + Unpin>(r: &mut R) -> Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if r.read(&mut b).await? == 0 {
            bail!("соединение закрыто");
        }
        match b[0] {
            b'\n' => break,
            c => out.push(c),
        }
        if out.len() > 4096 {
            bail!("слишком длинная строка");
        }
    }
    Ok(String::from_utf8_lossy(&out).trim_end_matches('\r').to_string())
}

pub fn keepalive(s: &TcpStream) {
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&ka);
    let _ = s.set_nodelay(true);
}

// ----------------------------------------------------------------- шифрование

/// Состояние канала: `None` — открытый текст (внутри ssh), иначе Noise.
#[derive(Clone)]
pub struct Crypto(Option<Arc<Mutex<snow::TransportState>>>);

impl Crypto {
    pub fn plain() -> Self {
        Crypto(None)
    }
}

fn new_handshake(secret: &Secret, initiator: bool) -> Result<snow::HandshakeState> {
    let psk = secret.psk();
    let b = snow::Builder::new(NOISE_PARAMS.parse()?).prologue(b"zc1")?.psk(0, &psk)?;
    Ok(if initiator { b.build_initiator()? } else { b.build_responder()? })
}

pub async fn handshake_initiator<R, W>(r: &mut R, w: &mut W, secret: &Secret) -> Result<Crypto>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut hs = new_handshake(secret, true)?;
    let mut buf = [0u8; 1024];
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(w, &buf[..n]).await?;
    let f = read_frame(r).await?.context("хост закрыл соединение при рукопожатии")?;
    hs.read_message(&f, &mut buf)
        .context("рукопожатие не удалось (неверный код?)")?;
    Ok(Crypto(Some(Arc::new(Mutex::new(hs.into_transport_mode()?)))))
}

pub async fn handshake_responder<R, W>(r: &mut R, w: &mut W, secret: &Secret) -> Result<Crypto>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut hs = new_handshake(secret, false)?;
    let mut buf = [0u8; 1024];
    let f = read_frame(r).await?.context("клиент закрыл соединение при рукопожатии")?;
    hs.read_message(&f, &mut buf)
        .context("рукопожатие не удалось (неверный код у клиента)")?;
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(w, &buf[..n]).await?;
    Ok(Crypto(Some(Arc::new(Mutex::new(hs.into_transport_mode()?)))))
}

// ----------------------------------------------------------------- сообщения

#[derive(Debug)]
pub enum Msg {
    /// клиент → хост: размер терминала и $TERM
    Hello { cols: u16, rows: u16, term: String },
    /// хост → клиент: шелл запущен
    Ready,
    /// байты терминала (в обе стороны)
    Data(Vec<u8>),
    /// клиент → хост: смена размера окна
    Resize { cols: u16, rows: u16 },
    /// хост → клиент: шелл завершился
    Exit(i32),
    /// обе стороны (через релей): внешний UDP-адрес для пробивки NAT, пусто = не хочу
    Punch { addr: String },
    /// обе стороны (через релей): удалось ли прямое соединение
    PunchResult(bool),
    /// клиент → хост: вместо Hello — режим проброса портов (без шелла); хост отвечает Ready
    Forward,
    /// клиент → хост: открыть соединение `id` на 127.0.0.1:port хоста
    Open { id: u32, port: u16 },
    /// байты туннельного соединения `id` (в обе стороны)
    TData { id: u32, data: Vec<u8> },
    /// закрыть туннельное соединение `id` (в обе стороны)
    TClose { id: u32 },
    /// клиент → хост: добавить публичный ssh-ключ в authorized_keys хоста
    AuthKey(String),
    /// хост → клиент: результат («ok: …» или «err: …»)
    AuthKeyResult(String),
}

impl Msg {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Msg::Hello { cols, rows, term } => {
                let mut v = vec![1];
                v.extend_from_slice(&cols.to_be_bytes());
                v.extend_from_slice(&rows.to_be_bytes());
                v.extend_from_slice(term.as_bytes());
                v
            }
            Msg::Ready => vec![2],
            Msg::Data(d) => {
                let mut v = Vec::with_capacity(d.len() + 1);
                v.push(3);
                v.extend_from_slice(d);
                v
            }
            Msg::Resize { cols, rows } => {
                let mut v = vec![4];
                v.extend_from_slice(&cols.to_be_bytes());
                v.extend_from_slice(&rows.to_be_bytes());
                v
            }
            Msg::Exit(c) => {
                let mut v = vec![5];
                v.extend_from_slice(&c.to_be_bytes());
                v
            }
            Msg::Punch { addr } => {
                let mut v = vec![6];
                v.extend_from_slice(addr.as_bytes());
                v
            }
            Msg::PunchResult(ok) => vec![7, *ok as u8],
            Msg::Forward => vec![8],
            Msg::Open { id, port } => {
                let mut v = vec![9];
                v.extend_from_slice(&id.to_be_bytes());
                v.extend_from_slice(&port.to_be_bytes());
                v
            }
            Msg::TData { id, data } => {
                let mut v = Vec::with_capacity(data.len() + 5);
                v.push(10);
                v.extend_from_slice(&id.to_be_bytes());
                v.extend_from_slice(data);
                v
            }
            Msg::TClose { id } => {
                let mut v = vec![11];
                v.extend_from_slice(&id.to_be_bytes());
                v
            }
            Msg::AuthKey(k) => {
                let mut v = vec![12];
                v.extend_from_slice(k.as_bytes());
                v
            }
            Msg::AuthKeyResult(t) => {
                let mut v = vec![13];
                v.extend_from_slice(t.as_bytes());
                v
            }
        }
    }

    pub fn decode(b: &[u8]) -> Result<Msg> {
        let (&tag, rest) = b.split_first().context("пустое сообщение")?;
        let u16at = |i: usize| u16::from_be_bytes([rest[i], rest[i + 1]]);
        let u32at = |i: usize| u32::from_be_bytes([rest[i], rest[i + 1], rest[i + 2], rest[i + 3]]);
        Ok(match tag {
            1 if rest.len() >= 4 => Msg::Hello {
                cols: u16at(0),
                rows: u16at(2),
                term: String::from_utf8_lossy(&rest[4..]).into_owned(),
            },
            2 => Msg::Ready,
            3 => Msg::Data(rest.to_vec()),
            4 if rest.len() >= 4 => Msg::Resize { cols: u16at(0), rows: u16at(2) },
            5 if rest.len() >= 4 => Msg::Exit(i32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]])),
            6 => Msg::Punch { addr: String::from_utf8_lossy(rest).into_owned() },
            7 if !rest.is_empty() => Msg::PunchResult(rest[0] != 0),
            8 => Msg::Forward,
            9 if rest.len() >= 6 => Msg::Open { id: u32at(0), port: u16at(4) },
            10 if rest.len() >= 4 => Msg::TData { id: u32at(0), data: rest[4..].to_vec() },
            11 if rest.len() >= 4 => Msg::TClose { id: u32at(0) },
            12 => Msg::AuthKey(String::from_utf8_lossy(rest).into_owned()),
            13 => Msg::AuthKeyResult(String::from_utf8_lossy(rest).into_owned()),
            t => bail!("неизвестное сообщение (тип {t})"),
        })
    }
}

pub async fn send<W: AsyncWrite + Unpin>(w: &mut W, c: &Crypto, m: &Msg) -> Result<()> {
    let plain = m.encode();
    let frame = match &c.0 {
        None => plain,
        Some(t) => {
            let mut out = vec![0u8; plain.len() + 16];
            let n = t.lock().unwrap().write_message(&plain, &mut out)?;
            out.truncate(n);
            out
        }
    };
    write_frame(w, &frame).await
}

pub async fn recv<R: AsyncRead + Unpin>(r: &mut R, c: &Crypto) -> Result<Option<Msg>> {
    let Some(frame) = read_frame(r).await? else {
        return Ok(None);
    };
    let plain = match &c.0 {
        None => frame,
        Some(t) => {
            let mut out = vec![0u8; frame.len()];
            let n = t
                .lock()
                .unwrap()
                .read_message(&frame, &mut out)
                .context("не удалось расшифровать кадр")?;
            out.truncate(n);
            out
        }
    };
    Ok(Some(Msg::decode(&plain)?))
}

// ------------------------------------------------------------------- адреса

/// Добавляет порт по умолчанию, если он не указан.
pub fn with_port(addr: &str, default: u16) -> String {
    let has_port = if addr.starts_with('[') {
        addr.contains("]:")
    } else {
        addr.matches(':').count() == 1
    };
    if has_port {
        addr.to_string()
    } else if addr.contains(':') && !addr.starts_with('[') {
        format!("[{addr}]:{default}") // голый IPv6
    } else {
        format!("{addr}:{default}")
    }
}
