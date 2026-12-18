//! Транспорт `noise`: защищённый канал до релея поверх обычного `ws://` на порту 80.
//!
//! Зачем: на некоторых сетях TLS до релея перехватывается (подменный сертификат), а TCP 7777
//! режется. Здесь релей аутентифицируется статическим ключом: клиент знает его публичную часть
//! (прошита в бинарник или задаётся `ZC_RELAY_PUBKEY`) и проверяет её в рукопожатии Noise `NK`.
//! Подменить релей без приватного ключа нельзя, даже если перехватчик держит порт 80.
//!
//! Слои (снаружи внутрь):
//!   TCP :80 → WebSocket `GET /zn` → Noise_NK (ключ релея, prologue `zc-relay1`)
//!   → дальше тот же протокол `ZC1 …` и сквозной `NNpsk0` из `proto.rs`, как и на других транспортах.
//!
//! Внутри Noise-туннеля поток превращается в обычный байтовый поток через пару задач-насосов,
//! поэтому остальной код (`BoxStream`) не меняется.

use crate::proto::{read_frame, write_frame};
use crate::transport::BoxStream;
use anyhow::{anyhow, bail, Context, Result};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncWriteExt, DuplexStream};

/// Шаблон Noise: клиент знает статический ключ релея (`NK`); прологу `zc-relay1` отделяет от других протоколов.
pub const PATTERN: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"zc-relay1";
/// Публичный ключ релея, прошитый в клиент (64 hex). Ключ релея zc.zalikus.org; для другого релея задайте `ZC_RELAY_PUBKEY`.
const BAKED_PUBKEY_HEX: &str = "8d33977cf4d29d0aee2b5314f463d77706ed5477b5c483ef3af554f8970bb62e";
/// Максимум открытого текста в одном Noise-сообщении (65535 − 16 байт тега).
const MAX_PLAIN: usize = 65535 - 16;
const PIPE: usize = 64 * 1024;

/// Hex (64 символа) → 32 байта.
pub fn parse_key(hex: &str) -> Result<[u8; 32]> {
    let h = hex.trim();
    if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("ключ должен быть 64 hex-символа");
    }
    let mut b = [0u8; 32];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16)?;
    }
    Ok(b)
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Публичный ключ релея для клиента: `ZC_RELAY_PUBKEY`, иначе прошитый в бинарник.
pub fn relay_pubkey() -> Result<[u8; 32]> {
    if let Ok(h) = std::env::var("ZC_RELAY_PUBKEY") {
        return parse_key(&h).context("ZC_RELAY_PUBKEY");
    }
    if BAKED_PUBKEY_HEX.is_empty() {
        bail!("ключ релея не задан (нет прошитого ключа и ZC_RELAY_PUBKEY)");
    }
    parse_key(BAKED_PUBKEY_HEX)
}

/// Пара ключей (приватный, публичный) для релея.
pub fn generate_keypair() -> Result<([u8; 32], [u8; 32])> {
    let kp = snow::Builder::new(PATTERN.parse()?).generate_keypair()?;
    let private: [u8; 32] = kp.private.try_into().map_err(|_| anyhow!("неожиданная длина ключа"))?;
    let public: [u8; 32] = kp.public.try_into().map_err(|_| anyhow!("неожиданная длина ключа"))?;
    Ok((private, public))
}

/// Файл ключей релея (`priv=…`/`pub=…`, права 0600). Если файла нет — создаётся.
/// Возвращает приватный ключ и печатает публичный (его ставят в клиенты).
pub fn load_or_create(path: &std::path::Path) -> Result<[u8; 32]> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (private, public) = generate_keypair()?;
            let text = format!("priv={}\npub={}\n", to_hex(&private), to_hex(&public));
            write_private(path, text.as_bytes())?;
            text
        }
        Err(e) => return Err(e).with_context(|| format!("не могу прочитать {}", path.display())),
    };
    let private_hex = text
        .lines()
        .find_map(|l| l.strip_prefix("priv="))
        .context("в файле ключа нет строки priv=")?;
    let private = parse_key(private_hex).context("приватный ключ релея")?;
    let pub_hex = text.lines().find_map(|l| l.strip_prefix("pub=")).unwrap_or("");
    eprintln!("ZaliConnector: noise-ключ релея (публичный, для клиентов): {pub_hex}");
    Ok(private)
}

#[cfg(unix)]
fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("не могу создать {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    std::fs::write(path, data).with_context(|| format!("не могу создать {}", path.display()))
}

/// Клиентская сторона: поверх уже поднятого WebSocket проводит рукопожатие `NK` с ключом релея.
pub async fn initiator(mut s: BoxStream, relay_pub: &[u8; 32]) -> Result<BoxStream> {
    let mut hs = snow::Builder::new(PATTERN.parse()?)
        .prologue(PROLOGUE)?
        .remote_public_key(&relay_pub[..])?
        .build_initiator()?;
    let mut buf = vec![0u8; 65535];
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(&mut s, &buf[..n]).await?;
    let f = read_frame(&mut s)
        .await?
        .context("релей закрыл соединение при рукопожатии: неверный ключ релея или подмена")?;
    hs.read_message(&f, &mut buf)
        .context("релей не подтвердил свой ключ (возможна подмена)")?;
    Ok(pump(s, hs.into_transport_mode()?))
}

/// Серверная сторона: то же рукопожатие, но с приватным ключом релея.
pub async fn responder(mut s: BoxStream, relay_priv: &[u8; 32]) -> Result<BoxStream> {
    let mut hs = snow::Builder::new(PATTERN.parse()?)
        .prologue(PROLOGUE)?
        .local_private_key(&relay_priv[..])?
        .build_responder()?;
    let mut buf = vec![0u8; 65535];
    let f = read_frame(&mut s).await?.context("клиент закрыл соединение при рукопожатии")?;
    hs.read_message(&f, &mut buf).context("рукопожатие не удалось")?;
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(&mut s, &buf[..n]).await?;
    Ok(pump(s, hs.into_transport_mode()?))
}

/// Превращает Noise-транспорт в обычный поток: две задачи переносят данные между `s` и дуплексом,
/// шифруя (приложение → сеть) и расшифровывая (сеть → приложение).
fn pump(s: BoxStream, ts: snow::TransportState) -> BoxStream {
    let (app, inner): (DuplexStream, DuplexStream) = tokio::io::duplex(PIPE);
    let ts = Arc::new(Mutex::new(ts));
    let (mut nr, mut nw) = tokio::io::split(s);
    let (mut ir, mut iw) = tokio::io::split(inner);

    let tx = ts.clone();
    tokio::spawn(async move {
        let mut plain = vec![0u8; MAX_PLAIN];
        let mut out = vec![0u8; 65535];
        loop {
            let n = match tokio::io::AsyncReadExt::read(&mut ir, &mut plain).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let m = match tx.lock().unwrap().write_message(&plain[..n], &mut out) {
                Ok(m) => m,
                Err(_) => break,
            };
            if write_frame(&mut nw, &out[..m]).await.is_err() {
                break;
            }
        }
        let _ = nw.shutdown().await;
    });

    tokio::spawn(async move {
        let mut out = vec![0u8; 65535];
        loop {
            let Ok(Some(f)) = read_frame(&mut nr).await else { break };
            let m = match ts.lock().unwrap().read_message(&f, &mut out) {
                Ok(m) => m,
                Err(_) => break,
            };
            if iw.write_all(&out[..m]).await.is_err() {
                break;
            }
        }
        let _ = iw.shutdown().await;
    });

    Box::new(app)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pair() -> (BoxStream, BoxStream) {
        let (a, b) = tokio::io::duplex(1 << 16);
        (Box::new(a), Box::new(b))
    }

    #[tokio::test]
    async fn roundtrip_large_payload() {
        let (priv_, pub_) = generate_keypair().unwrap();
        let (a, b) = pair();
        let srv = tokio::spawn(async move { responder(b, &priv_).await });
        let mut cli = initiator(a, &pub_).await.unwrap();
        let mut srv = srv.await.unwrap().unwrap();

        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let expect = data.clone();
        let w = tokio::spawn(async move {
            cli.write_all(&data).await.unwrap();
            cli.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        srv.read_to_end(&mut got).await.unwrap();
        w.await.unwrap();
        assert_eq!(got, expect);
    }

    #[tokio::test]
    async fn wrong_relay_key_is_rejected() {
        let (priv_, _) = generate_keypair().unwrap();
        let (_, other_pub) = generate_keypair().unwrap();
        let (a, b) = pair();
        let srv = tokio::spawn(async move { responder(b, &priv_).await });
        assert!(initiator(a, &other_pub).await.is_err());
        assert!(srv.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn plain_peer_without_noise_is_rejected() {
        // на порту 80 без Noise (например, подменный прокси) клиент не должен ничего принять
        let (_, pub_) = generate_keypair().unwrap();
        let (a, mut b) = pair();
        let srv = tokio::spawn(async move {
            let _ = b.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            let _ = b.shutdown().await;
        });
        assert!(initiator(a, &pub_).await.is_err());
        let _ = srv.await;
    }

    #[test]
    fn key_hex_roundtrip() {
        let (_, pub_) = generate_keypair().unwrap();
        assert_eq!(parse_key(&to_hex(&pub_)).unwrap(), pub_);
        assert!(parse_key("zz").is_err());
    }
}
