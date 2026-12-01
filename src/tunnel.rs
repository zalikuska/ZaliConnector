//! Проброс портов поверх сессии zc (как `ssh -L`): клиент слушает локальные порты, каждое входящее
//! соединение мультиплексируется в одну сессию (напрямую по QUIC или через релей) и на хосте
//! превращается в соединение с 127.0.0.1:<порт>. Авторизация — тот же код доступа.

use crate::proto::*;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

const MAX_CONNS: usize = 64;

/// Состояние туннельного соединения. TClose = «я больше не пришлю данных» (полузакрытие);
/// запись удаляется, когда закрылись обе стороны.
struct Conn {
    tx: Option<mpsc::Sender<Vec<u8>>>, // данные от другой стороны → локальный сокет; None — она закрылась
    sent_close: bool,                  // наш конец уже закрыт
}

type Map = Arc<Mutex<HashMap<u32, Conn>>>;

fn add(map: &Map, id: u32, tx: mpsc::Sender<Vec<u8>>) {
    map.lock().unwrap().insert(id, Conn { tx: Some(tx), sent_close: false });
}

/// Прокачивает байты между TCP-соединением и туннелем.
fn pump(id: u32, stream: TcpStream, mut rx: mpsc::Receiver<Vec<u8>>, out: mpsc::Sender<Msg>, map: Map) {
    let (mut rd, mut wr) = stream.into_split();
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_CHUNK];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out.send(Msg::TData { id, data: buf[..n].to_vec() }).await.is_err() {
                        return;
                    }
                }
            }
        }
        // наш конец закрыт; если другая сторона уже закрылась — запись больше не нужна
        {
            let mut g = map.lock().unwrap();
            if let Some(c) = g.get_mut(&id) {
                c.sent_close = true;
                if c.tx.is_none() {
                    g.remove(&id);
                }
            }
        }
        let _ = out.send(Msg::TClose { id }).await;
    });
    tokio::spawn(async move {
        while let Some(d) = rx.recv().await {
            if wr.write_all(&d).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
}

/// Общий цикл: читает кадры от другой стороны и отправляет то, что накопили задачи соединений.
async fn mux<R, W>(
    mut r: R,
    w: &mut W,
    crypto: &Crypto,
    map: Map,
    out_tx: mpsc::Sender<Msg>,
    mut out_rx: mpsc::Receiver<Msg>,
    mut on_open: impl FnMut(u32, u16),
    mut stop: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Option<&'static str>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let (net_tx, mut net_rx) = mpsc::channel::<Msg>(64);
    let c2 = crypto.clone();
    tokio::spawn(async move {
        while let Ok(Some(m)) = recv(&mut r, &c2).await {
            if net_tx.send(m).await.is_err() {
                break;
            }
        }
    });
    drop(out_tx);
    loop {
        tokio::select! {
            m = net_rx.recv() => match m {
                Some(Msg::TData { id, data }) => {
                    let tx = map.lock().unwrap().get(&id).and_then(|c| c.tx.clone());
                    if let Some(tx) = tx {
                        let _ = tx.send(data).await;
                    }
                }
                Some(Msg::TClose { id }) => {
                    let mut g = map.lock().unwrap();
                    if let Some(c) = g.get_mut(&id) {
                        c.tx = None; // писатель досылает очередь и закрывает сокет на запись
                        if c.sent_close {
                            g.remove(&id);
                        }
                    }
                }
                Some(Msg::Open { id, port }) => on_open(id, port),
                Some(Msg::AuthKey(k)) => {
                    // хост: клиент просит добавить свой публичный ключ (код доступа он уже доказал)
                    let reply = match crate::authkey::add(&k) {
                        Ok((p, n)) => format!("ok: {} ({})", if n > 0 { "ключ добавлен" } else { "ключ уже был" }, p.display()),
                        Err(e) => format!("err: {e:#}"),
                    };
                    if send(w, crypto, &Msg::AuthKeyResult(reply)).await.is_err() {
                        return Some("соединение потеряно");
                    }
                }
                Some(Msg::Exit(_)) => return Some("хост завершил сессию"),
                Some(_) => {}
                None => return Some("соединение потеряно"),
            },
            o = out_rx.recv() => match o {
                Some(m) => {
                    if send(w, crypto, &m).await.is_err() {
                        return Some("соединение потеряно");
                    }
                }
                None => return None,
            },
            _ = async { match stop.as_mut() { Some(s) => { let _ = s.await; } None => std::future::pending::<()>().await } } => return None,
        }
    }
}

/// Сторона хоста: открывает соединения на localhost по просьбе клиента.
pub async fn serve<R, W>(r: R, mut w: W, crypto: Crypto) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    send(&mut w, &crypto, &Msg::Ready).await?;
    let map: Map = Arc::new(Mutex::new(HashMap::new()));
    let (out_tx, out_rx) = mpsc::channel::<Msg>(256);
    let (m2, o2) = (map.clone(), out_tx.clone());
    let on_open = move |id: u32, port: u16| {
        let (m, o) = (m2.clone(), o2.clone());
        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
        {
            let mut g = m.lock().unwrap();
            if g.len() >= MAX_CONNS {
                drop(g);
                tokio::spawn(async move {
                    let _ = o.send(Msg::TClose { id }).await;
                });
                return;
            }
            g.insert(id, Conn { tx: Some(tx), sent_close: false }); // сразу: данные могут прийти раньше, чем соединимся
        }
        tokio::spawn(async move {
            match timeout(Duration::from_secs(5), TcpStream::connect(("127.0.0.1", port))).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    pump(id, s, rx, o, m);
                }
                _ => {
                    m.lock().unwrap().remove(&id);
                    let _ = o.send(Msg::TClose { id }).await;
                }
            }
        });
    };
    mux(r, &mut w, &crypto, map, out_tx, out_rx, on_open, None).await;
    Ok(())
}

/// Разбор `-L`: `ЛОКАЛЬНЫЙ:УДАЛЁННЫЙ` или просто `ПОРТ` (одинаковый с обеих сторон).
pub fn parse_forward(s: &str) -> Result<(u16, u16)> {
    let p = |x: &str| x.trim().parse::<u16>().ok().filter(|&n| n != 0);
    let r = match s.split_once(':') {
        Some((l, r)) => p(l).zip(p(r)),
        None => p(s).map(|n| (n, n)),
    };
    r.with_context(|| format!("не понял -L {s:?}: нужно ЛОКАЛЬНЫЙ_ПОРТ:ПОРТ_НА_ХОСТЕ, например 2222:22"))
}

/// Сторона клиента: слушает локальные порты и гонит соединения в туннель.
pub async fn run_client<R, W>(mut r: R, mut w: W, crypto: Crypto, forwards: &[(u16, u16)]) -> Result<i32>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    start_forward(&mut r, &mut w, &crypto).await?;

    let map: Map = Arc::new(Mutex::new(HashMap::new()));
    let (out_tx, out_rx) = mpsc::channel::<Msg>(256);
    let next = Arc::new(std::sync::atomic::AtomicU32::new(1));
    for &(local, remote) in forwards {
        let l = TcpListener::bind(("127.0.0.1", local))
            .await
            .with_context(|| format!("не могу занять localhost:{local} (занят другой программой?)"))?;
        eprintln!("[zc: localhost:{local} → хост:{remote}]");
        let (map, out, next) = (map.clone(), out_tx.clone(), next.clone());
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let _ = s.set_nodelay(true);
                let id = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                add(&map, id, tx);
                if out.send(Msg::Open { id, port: remote }).await.is_err() {
                    return;
                }
                pump(id, s, rx, out.clone(), map.clone());
            }
        });
    }
    eprintln!("[zc: туннель готов, Ctrl+C — остановить]");

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = stop_tx.send(());
    });
    let note = mux(r, &mut w, &crypto, map, out_tx, out_rx, |_, _| {}, Some(stop_rx)).await;
    match note {
        Some(n) => {
            eprintln!("[zc: {n}]");
            Ok(255)
        }
        None => {
            eprintln!("[zc: туннель закрыт]");
            Ok(0)
        }
    }
}

async fn start_forward<R, W>(r: &mut R, w: &mut W, crypto: &Crypto) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    send(w, crypto, &Msg::Forward).await?;
    match timeout(Duration::from_secs(20), recv(r, crypto))
        .await
        .context("хост не отвечает")??
    {
        Some(Msg::Ready) => Ok(()),
        Some(Msg::Data(_)) | Some(Msg::Exit(_)) => {
            bail!("хост не поддерживает проброс портов — обновите zc на хосте")
        }
        Some(m) => bail!("неожиданный ответ хоста: {m:?}"),
        None => bail!("хост закрыл соединение (возможно, старая версия zc: обновите хост)"),
    }
}

/// Что запустить поверх туннеля в режиме `zc ssh`.
pub struct SshJob {
    pub user: String,
    pub alias: String,       // HostKeyAlias: одинаковый для хоста при любом локальном порту
    pub extra: Vec<String>,  // дополнительные аргументы ssh
    pub cmd: Vec<String>,    // команда на хосте (пусто — интерактивный шелл)
    pub remote_port: u16,
}

/// Публичный ключ для установки на хост: берём существующий ключ пользователя,
/// иначе создаём отдельный ключ zc (в папке настроек) без парольной фразы.
fn pick_key() -> Result<(String, std::path::PathBuf)> {
    let home = crate::config::home_dir();
    let mut cands: Vec<std::path::PathBuf> = Vec::new();
    if let Some(h) = &home {
        for n in ["id_ed25519", "id_ecdsa", "id_rsa"] {
            cands.push(h.join(".ssh").join(n));
        }
    }
    cands.push(crate::config::dir().join("id_ed25519"));
    for k in &cands {
        let pubf = k.with_extension(match k.extension() {
            Some(e) => format!("{}.pub", e.to_string_lossy()),
            None => "pub".into(),
        });
        if k.exists() {
            if let Ok(t) = std::fs::read_to_string(&pubf) {
                return Ok((t.trim().to_string(), k.clone()));
            }
        }
    }
    let k = crate::config::dir().join("id_ed25519");
    std::fs::create_dir_all(crate::config::dir())?;
    eprintln!("[zc: ssh-ключа нет, создаю отдельный: {}]", k.display());
    let st = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "zc"])
        .arg("-f")
        .arg(&k)
        .status()
        .context("не могу запустить ssh-keygen (нужен OpenSSH-клиент)")?;
    if !st.success() {
        bail!("ssh-keygen не смог создать ключ");
    }
    let t = std::fs::read_to_string(k.with_extension("pub")).context("не прочитал созданный публичный ключ")?;
    Ok((t.trim().to_string(), k))
}

/// Общая часть «ssh через туннель»: Forward → установка ключа на хост → локальный порт → мультиплексор в фоне.
/// Возвращает локальный порт, задачу туннеля и сообщение об установке ключа.
pub async fn start_ssh_leg<R, W>(
    mut r: R,
    mut w: W,
    crypto: Crypto,
    pubkey: String,
    remote_port: u16,
) -> Result<(u16, tokio::task::JoinHandle<Option<&'static str>>, String)>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    start_forward(&mut r, &mut w, &crypto).await?;

    send(&mut w, &crypto, &Msg::AuthKey(pubkey)).await?;
    let note = match timeout(Duration::from_secs(20), recv(&mut r, &crypto)).await.context("хост не ответил на установку ключа")?? {
        Some(Msg::AuthKeyResult(t)) => match t.strip_prefix("ok: ") {
            Some(ok) => ok.to_string(),
            None => format!("ключ не установлен на хосте ({}); вход по паролю", t.trim_start_matches("err: ")),
        },
        Some(m) => bail!("неожиданный ответ хоста: {m:?}"),
        None => bail!("хост закрыл соединение"),
    };

    let map: Map = Arc::new(Mutex::new(HashMap::new()));
    let (out_tx, out_rx) = mpsc::channel::<Msg>(256);
    let l = TcpListener::bind(("127.0.0.1", 0)).await.context("не могу занять локальный порт")?;
    let port = l.local_addr()?.port();
    {
        let (map, out) = (map.clone(), out_tx.clone());
        let next = Arc::new(std::sync::atomic::AtomicU32::new(1));
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let _ = s.set_nodelay(true);
                let id = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                add(&map, id, tx);
                if out.send(Msg::Open { id, port: remote_port }).await.is_err() {
                    return;
                }
                pump(id, s, rx, out.clone(), map.clone());
            }
        });
    }
    let handle = tokio::spawn(async move {
        let mut w = w;
        mux(r, &mut w, &crypto, map, out_tx, out_rx, |_, _| {}, None).await
    });
    Ok((port, handle, note))
}

/// `zc ssh user@КОД`: ставит ключ на хост через туннель, слушает свободный локальный порт и запускает ssh.
pub async fn run_ssh<R, W>(r: R, w: W, crypto: Crypto, job: &SshJob) -> Result<i32>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (pubkey, privkey) = pick_key()?;
    let (port, mut leg, note) = start_ssh_leg(r, w, crypto, pubkey, job.remote_port).await?;
    eprintln!("[zc: {note}]");

    let mut cmd = tokio::process::Command::new(std::env::var("ZC_SSH_BIN").unwrap_or_else(|_| "ssh".into()));
    cmd.arg("-p").arg(port.to_string())
        .args(["-o", &format!("HostKeyAlias={}", job.alias)])
        .args(["-o", "StrictHostKeyChecking=accept-new", "-o", "IdentitiesOnly=yes", "-o", "ServerAliveInterval=15"])
        .arg("-i").arg(&privkey)
        .args(&job.extra)
        .arg(format!("{}@127.0.0.1", job.user))
        .args(&job.cmd)
        .kill_on_drop(true);
    let mut child = cmd.spawn().context("не могу запустить ssh (нужен OpenSSH-клиент)")?;

    tokio::select! {
        st = child.wait() => Ok(st?.code().unwrap_or(255)),
        note = &mut leg => {
            let _ = child.kill().await;
            eprintln!("\r\n[zc: {}]", note.ok().flatten().unwrap_or("туннель закрыт"));
            Ok(255)
        }
    }
}
