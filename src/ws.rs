//! Минимальный WebSocket (RFC 6455) поверх любого потока: нужен, чтобы ходить к релею по 443
//! через nginx, Cloudflare и корпоративные HTTPS-прокси (они пропускают WebSocket, но не
//! произвольные `Upgrade`). Для zc это просто байтовый поток: данные идут бинарными кадрами,
//! ping/pong/close обрабатываются внутри, а пока соединение молчит, раз в 25 с уходит ping —
//! чтобы прокси не рвали простаивающее соединение (у Cloudflare это ~100 с).

use anyhow::{bail, Context, Result};
use sha1::{Digest, Sha1};
use std::io;
use std::pin::Pin;
use std::task::{ready, Context as Cx, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, Sleep};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const PING_EVERY: Duration = Duration::from_secs(25);
/// Больше одного кадра такого размера не принимаем (защита памяти релея).
const MAX_PAYLOAD: u64 = 1 << 20;
const MAX_OUT_FRAME: usize = 16 * 1024;

// ------------------------------------------------------------------ base64

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `Sec-WebSocket-Accept` для ключа клиента.
pub fn accept_key(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.trim().as_bytes());
    h.update(GUID.as_bytes());
    base64(&h.finalize())
}

pub fn new_key() -> String {
    let mut k = [0u8; 16];
    let _ = getrandom::fill(&mut k);
    base64(&k)
}

// ------------------------------------------------------------------ HTTP

/// Читает HTTP-заголовки до пустой строки побайтно (за ними сразу идут кадры — их не трогаем).
pub async fn read_head<R: AsyncRead + Unpin>(r: &mut R) -> Result<String> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 16384 || r.read(&mut b).await? == 0 {
            bail!("плохой http-ответ");
        }
        buf.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Значение заголовка (без учёта регистра имени).
pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Клиентская часть рукопожатия: `GET path` с `Upgrade: websocket`, ждём `101` и проверяем accept.
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, host: &str, path: &str) -> Result<()> {
    let key = new_key();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: zc/{}\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let head = read_head(s).await.context("сервер не ответил на websocket-запрос")?;
    let status = head.lines().next().unwrap_or("").to_string();
    if status.split_whitespace().nth(1) != Some("101") {
        bail!("сервер не принял websocket ({status}) — на релее нужен новый zc server --http и location /zc в nginx");
    }
    if header(&head, "sec-websocket-accept") != Some(accept_key(&key).as_str()) {
        bail!("неверный Sec-WebSocket-Accept от сервера");
    }
    Ok(())
}

// ------------------------------------------------------------------ поток

/// WebSocket-соединение как обычный байтовый поток.
pub struct WsStream<S> {
    inner: S,
    /// клиент маскирует свои кадры, сервер — нет
    client: bool,
    rbuf: Vec<u8>,
    payload: Vec<u8>,
    ppos: usize,
    eof: bool,
    wbuf: Vec<u8>,
    close_sent: bool,
    ping: Pin<Box<Sleep>>,
}

impl<S> WsStream<S> {
    pub fn new(inner: S, client: bool) -> Self {
        WsStream {
            inner,
            client,
            rbuf: Vec::new(),
            payload: Vec::new(),
            ppos: 0,
            eof: false,
            wbuf: Vec::new(),
            close_sent: false,
            ping: Box::pin(tokio::time::sleep(PING_EVERY)),
        }
    }

    fn queue(&mut self, opcode: u8, data: &[u8]) {
        let b = &mut self.wbuf;
        b.push(0x80 | opcode);
        let mask = if self.client { 0x80 } else { 0 };
        match data.len() {
            n if n < 126 => b.push(mask | n as u8),
            n if n <= 0xffff => {
                b.push(mask | 126);
                b.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                b.push(mask | 127);
                b.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        if self.client {
            let mut k = [0u8; 4];
            let _ = getrandom::fill(&mut k);
            b.extend_from_slice(&k);
            b.extend(data.iter().enumerate().map(|(i, x)| x ^ k[i & 3]));
        } else {
            b.extend_from_slice(data);
        }
    }

    /// Разбирает один кадр из `rbuf`. `Ok(None)` — нужно больше байт.
    fn parse(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        let b = &self.rbuf;
        if b.len() < 2 {
            return Ok(None);
        }
        let opcode = b[0] & 0x0f;
        let masked = b[1] & 0x80 != 0;
        let (len, mut pos) = match b[1] & 0x7f {
            126 if b.len() >= 4 => (u16::from_be_bytes([b[2], b[3]]) as u64, 4),
            127 if b.len() >= 10 => (u64::from_be_bytes(b[2..10].try_into().unwrap()), 10),
            126 | 127 => return Ok(None),
            n => (n as u64, 2),
        };
        if len > MAX_PAYLOAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "websocket: слишком большой кадр"));
        }
        let key = if masked {
            if b.len() < pos + 4 {
                return Ok(None);
            }
            let k = [b[pos], b[pos + 1], b[pos + 2], b[pos + 3]];
            pos += 4;
            Some(k)
        } else {
            None
        };
        let end = pos + len as usize;
        if b.len() < end {
            return Ok(None);
        }
        let mut data = b[pos..end].to_vec();
        if let Some(k) = key {
            data.iter_mut().enumerate().for_each(|(i, x)| *x ^= k[i & 3]);
        }
        self.rbuf.drain(..end);
        Ok(Some((opcode, data)))
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    fn poll_flush_wbuf(&mut self, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        while !self.wbuf.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wbuf.drain(..n);
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn touch(&mut self) {
        self.ping.as_mut().reset(Instant::now() + PING_EVERY);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Cx<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        loop {
            if me.ppos < me.payload.len() {
                let n = (me.payload.len() - me.ppos).min(out.remaining());
                out.put_slice(&me.payload[me.ppos..me.ppos + n]);
                me.ppos += n;
                return Poll::Ready(Ok(()));
            }
            if me.eof {
                return Poll::Ready(Ok(()));
            }
            if let Some((op, data)) = me.parse()? {
                match op {
                    0x0..=0x2 => {
                        me.payload = data;
                        me.ppos = 0;
                    }
                    0x8 => {
                        if !me.close_sent {
                            me.queue(0x8, &[]);
                            me.close_sent = true;
                        }
                        let _ = me.poll_flush_wbuf(cx);
                        me.eof = true;
                    }
                    0x9 => {
                        me.queue(0xA, &data);
                        let _ = me.poll_flush_wbuf(cx)?;
                    }
                    _ => {} // pong и неизвестные управляющие кадры
                }
                continue;
            }
            let mut tmp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        me.eof = true; // соединение закрыто без close-кадра
                    } else {
                        me.rbuf.extend_from_slice(rb.filled());
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // тишина: время послать ping (и дописать то, что ещё не ушло)
                    if me.ping.as_mut().poll(cx).is_ready() {
                        if !me.close_sent {
                            me.queue(0x9, b"zc");
                        }
                        me.touch();
                        let _ = me.ping.as_mut().poll(cx); // зарегистрировать новый срок
                    }
                    if !me.wbuf.is_empty() {
                        if let Poll::Ready(Err(e)) = me.poll_flush_wbuf(cx) {
                            return Poll::Ready(Err(e));
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Cx<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if me.close_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(me.poll_flush_wbuf(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = data.len().min(MAX_OUT_FRAME);
        me.queue(0x2, &data[..n]);
        me.touch();
        let _ = me.poll_flush_wbuf(cx)?; // остаток допишется при следующем write/flush
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_wbuf(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if !me.close_sent {
            me.queue(0x8, &[]);
            me.close_sent = true;
        }
        ready!(me.poll_flush_wbuf(cx))?;
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}

use std::future::Future;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn rfc_accept() {
        // пример из RFC 6455, раздел 1.3
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[tokio::test]
    async fn roundtrip_big_and_small() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut c = WsStream::new(a, true);
        let mut s = WsStream::new(b, false);
        let big: Vec<u8> = (0..200_000u32).map(|i| (i * 7) as u8).collect();
        let big2 = big.clone();
        let w = tokio::spawn(async move {
            c.write_all(b"hi").await.unwrap();
            c.write_all(&big2).await.unwrap();
            c.shutdown().await.unwrap();
            c
        });
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got[..2], b"hi");
        assert_eq!(&got[2..], &big[..]);
        let _ = w.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn idle_ping_is_answered() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut c = WsStream::new(a, true);
        let mut s = WsStream::new(b, false);
        // сервер молчит 60 с: клиент шлёт ping, сервер отвечает pong; данные после этого целы
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.flush().await.unwrap();
            s
        });
        let cl = tokio::spawn(async move {
            let mut one = [0u8; 1];
            // читаем в фоне, пока «тишина»: внутри уйдут ping-и
            let r = tokio::time::timeout(Duration::from_secs(60), c.read(&mut one)).await;
            assert!(r.is_err());
            c.write_all(b"hello").await.unwrap();
            let mut buf = [0u8; 5];
            c.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
        });
        cl.await.unwrap();
        let _ = srv.await.unwrap();
    }
}
