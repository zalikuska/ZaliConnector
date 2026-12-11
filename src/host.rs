//! Хост: раздаёт шелл (в PTY) клиентам — напрямую, через релей или через stdio (ssh).

use crate::proto::*;
use crate::punch::{self, debug, Direct, Role};
use crate::transport::{dial, BoxStream, Relay, Transport};
use anyhow::{bail, Context, Result};
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

pub struct Opts {
    pub listen: Option<String>,
    pub relay: Option<String>,
    pub relay_token: Option<String>,
    pub transport: Transport,
    pub stdio: bool,
    pub shell: Option<String>,
    pub no_direct: bool,
}

/// Параметры подключения через релей (нужны для пробивки NAT).
struct RelayInfo {
    addr: String,
    direct: bool,
}

struct Cfg {
    secret: Secret,
    shell: Option<String>,
    /// Если задано — вместо шелла запускается эта команда (программа и аргументы); так релей запускает ssh.
    argv: Option<Vec<String>>,
}

/// Обслуживает клиентскую сессию (Hello → PTY → Exit), запуская в PTY команду `argv`.
pub async fn serve_command<R, W>(r: R, w: W, crypto: Crypto, secret: &Secret, argv: Vec<String>) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let cfg = Cfg { secret: secret.clone(), shell: None, argv: Some(argv) };
    serve_session(r, w, crypto, &cfg).await
}

pub async fn run(o: Opts) -> Result<()> {
    let secret = crate::config::load_or_create_secret(false)?;
    let cfg = Arc::new(Cfg { secret: secret.clone(), shell: o.shell, argv: None });

    if o.stdio {
        // Режим для `zc ssh`: канал уже защищён ssh, шифрование не нужно.
        let mut out = tokio::io::stdout();
        out.write_all(format!("{STDIO_MAGIC}\n").as_bytes()).await?;
        out.flush().await?;
        let _ = serve_session(tokio::io::stdin(), out, Crypto::plain(), &cfg).await;
        std::process::exit(0); // не ждём заблокированный stdin
    }

    let code = secret.code();
    eprintln!("ZaliConnector: host запущен\n  код доступа: {code}");

    if let Some(addr) = &o.listen {
        let l = TcpListener::bind(addr)
            .await
            .with_context(|| format!("не могу занять {addr}"))?;
        eprintln!("  напрямую:    zc connect <ip-этого-компа>:{} -c {code}", port_of(addr));
        let cfg = cfg.clone();
        tokio::spawn(async move {
            loop {
                match l.accept().await {
                    Ok((s, peer)) => {
                        let cfg = cfg.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_tcp(s, &cfg, peer.to_string(), None).await {
                                eprintln!("[{peer}] {e:#}");
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("accept: {e}");
                        sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        });
    }

    if let Some(relay) = o.relay {
        let rel = Relay::parse(&relay)?;
        let st = crate::config::load_settings();
        let same = Relay::parse(&st.relay_or_default()).map(|d| d.key() == rel.key()).unwrap_or(false);
        if same {
            eprintln!("  через релей: zc connect {code}");
        } else {
            eprintln!("  через релей: zc connect --relay {relay} {code}");
        }
        let cfg = cfg.clone();
        let token = o.relay_token;
        let info = Arc::new(RelayInfo { addr: rel.tcp_addr.clone(), direct: !o.no_direct });
        let transport = o.transport;
        tokio::spawn(async move { relay_loop(rel, transport, token, cfg, info).await });
    }
    eprintln!("  по ssh:      zc ssh пользователь@этот-комп   (нужен zc и здесь)");
    eprintln!("Ctrl+C — остановить.");

    tokio::signal::ctrl_c().await?;
    Ok(())
}

fn port_of(addr: &str) -> &str {
    addr.rsplit(':').next().unwrap_or("7722")
}

async fn handle_tcp(stream: TcpStream, cfg: &Cfg, peer: String, relay: Option<&RelayInfo>) -> Result<()> {
    keepalive(&stream);
    handle_stream(Box::new(stream), cfg, peer, relay).await
}

async fn handle_stream(stream: BoxStream, cfg: &Cfg, peer: String, relay: Option<&RelayInfo>) -> Result<()> {
    let (mut r, mut w) = tokio::io::split(stream);
    let crypto = timeout(Duration::from_secs(10), handshake_responder(&mut r, &mut w, &cfg.secret))
        .await
        .context("таймаут рукопожатия")??;
    if let Some(rc) = relay {
        // пробуем пробить NAT и уйти с релея на прямое соединение
        if let Some(d) = punch::negotiate(&mut r, &mut w, &crypto, Role::Host, &rc.addr, &cfg.secret, rc.direct).await? {
            drop((r, w)); // релей больше не нужен
            let Direct { ep, conn, r, w, crypto } = d;
            eprintln!("[{peer}] сессия открыта (напрямую)");
            let res = serve_session(r, w, crypto, cfg).await;
            // QUIC: немедленный close отбросил бы недоставленное (например, код выхода) —
            // даём клиенту закрыть соединение первым
            let _ = timeout(Duration::from_secs(3), conn.closed()).await;
            conn.close(0u32.into(), b"bye");
            drop(ep);
            eprintln!("[{peer}] сессия закрыта");
            return res;
        }
        eprintln!("[{peer}] сессия открыта (через релей)");
    } else {
        eprintln!("[{peer}] сессия открыта");
    }
    let res = serve_session(r, w, crypto, cfg).await;
    eprintln!("[{peer}] сессия закрыта");
    res
}

// ------------------------------------------------------------------- релей

async fn relay_loop(rel: Relay, pref: Transport, token: Option<String>, cfg: Arc<Cfg>, info: Arc<RelayInfo>) {
    let mut backoff = 1u64;
    let mut announced: Option<Transport> = None;
    // в auto запоминаем способ, который сработал, чтобы не перебирать каждый раз
    let mut sticky = pref;
    loop {
        match register(&rel, sticky, &token, &cfg.secret, announced).await {
            Ok((stream, via)) => {
                announced = Some(via);
                backoff = 1;
                let cfg = cfg.clone();
                let info = info.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_stream(stream, &cfg, "relay".into(), Some(&info)).await {
                        eprintln!("[relay] {e:#}");
                    }
                });
            }
            Err(Reg::Dropped(via, e)) => {
                // релей (или прокси по дороге) закрыл простаивающее соединение — встаём в очередь заново
                debug(&format!("релей закрыл ожидание ({}): {e:#}", via.name()));
                if pref == Transport::Auto {
                    sticky = via;
                }
                announced = Some(via);
                backoff = 1;
                sleep(Duration::from_millis(300)).await;
            }
            Err(Reg::Failed(e)) => {
                announced = None;
                sticky = pref;
                eprintln!("релей: {e:#} (повтор через {backoff}с)");
                sleep(Duration::from_secs(backoff)).await;
                backoff = (backoff * 2).min(30);
            }
        }
    }
}

enum Reg {
    /// не удалось встать в очередь
    Failed(anyhow::Error),
    /// встали в очередь, но соединение оборвалось до прихода клиента
    Dropped(Transport, anyhow::Error),
}

/// Встаёт в очередь на релее и ждёт, пока придёт клиент.
async fn register(rel: &Relay, pref: Transport, token: &Option<String>, secret: &Secret, announced: Option<Transport>) -> std::result::Result<(BoxStream, Transport), Reg> {
    let (mut s, via) = dial(rel, pref).await.map_err(Reg::Failed)?;
    let tok = token.as_deref().map(|t| format!(" {t}")).unwrap_or_default();
    let hello = async {
        s.write_all(format!("ZC1 HOST {}{tok}\n", secret.room()).as_bytes()).await?;
        s.flush().await?;
        let l = timeout(Duration::from_secs(10), read_line(&mut s)).await.context("релей молчит")??;
        if l != "OK" {
            bail!("релей отказал: {l}");
        }
        anyhow::Ok(())
    };
    hello.await.map_err(Reg::Failed)?;
    if announced != Some(via) {
        let how = if via == Transport::Wss { " по 443 (websocket)" } else { "" };
        eprintln!("  релей: подключён{how}, жду клиентов");
    }
    let since = std::time::Instant::now();
    match read_line(&mut s).await {
        // блокируется, пока не придёт клиент
        Ok(l) if l == "GO" => Ok((s, via)),
        Ok(l) => Err(Reg::Failed(anyhow::anyhow!("неожиданный ответ релея: {l}"))),
        // сразу оборвалось — это не простой, а проблема: повторяем с паузой
        Err(e) if since.elapsed() < Duration::from_secs(5) => Err(Reg::Failed(e.context("релей закрыл соединение"))),
        Err(e) => Err(Reg::Dropped(via, e)),
    }
}

// ------------------------------------------------------------------- сессия

fn clean_term(t: &str) -> String {
    if !t.is_empty() && t.len() <= 64 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        t.to_string()
    } else {
        "xterm-256color".to_string()
    }
}

async fn serve_session<R, W>(mut r: R, mut w: W, crypto: Crypto, cfg: &Cfg) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let hello = timeout(Duration::from_secs(15), recv(&mut r, &crypto))
        .await
        .context("клиент не прислал hello")??;
    let (cols, rows, term) = match hello {
        Some(Msg::Hello { cols, rows, term }) => (cols, rows, term),
        Some(Msg::Forward) => return crate::tunnel::serve(r, w, crypto).await, // проброс портов, без шелла
        _ => bail!("ожидался hello"),
    };

    let size = |cols: u16, rows: u16| PtySize { rows: rows.max(1), cols: cols.max(1), pixel_width: 0, pixel_height: 0 };
    let pair = native_pty_system().openpty(size(cols, rows))?;
    let mut cmd = match (&cfg.argv, &cfg.shell) {
        (Some(a), _) => {
            let mut c = CommandBuilder::new(&a[0]);
            c.args(&a[1..]);
            c
        }
        (None, Some(s)) => CommandBuilder::new(s),
        #[cfg(windows)]
        (None, None) => {
            let mut c = CommandBuilder::new("powershell.exe");
            c.arg("-NoLogo");
            c
        }
        #[cfg(not(windows))]
        (None, None) => CommandBuilder::new_default_prog(),
    };
    cmd.env("TERM", clean_term(&term));
    if let Some(home) = crate::config::home_dir() {
        cmd.cwd(home);
    }
    let mut child = match pair.slave.spawn_command(cmd) {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("zc: не удалось запустить шелл: {e}\r\n");
            let _ = send(&mut w, &crypto, &Msg::Data(msg.into_bytes())).await;
            let _ = send(&mut w, &crypto, &Msg::Exit(127)).await;
            return Ok(());
        }
    };
    drop(pair.slave);
    let mut killer_net = child.clone_killer();
    let mut killer_main = child.clone_killer();
    let mut pty_reader = pair.master.try_clone_reader()?;
    let mut pty_writer = pair.master.take_writer()?;
    let master: Arc<Mutex<Box<dyn MasterPty + Send>>> = Arc::new(Mutex::new(pair.master));

    // PTY → канал
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match pty_reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    // канал → PTY
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(64);
    let dsr_tx = in_tx.clone();
    std::thread::spawn(move || {
        while let Some(d) = in_rx.blocking_recv() {
            if pty_writer.write_all(&d).and_then(|_| pty_writer.flush()).is_err() {
                break;
            }
        }
    });
    // ожидание выхода шелла
    let (exit_tx, mut exit_rx) = oneshot::channel::<i32>();
    std::thread::spawn(move || {
        let code = child.wait().map(|s| s.exit_code() as i32).unwrap_or(-1);
        let _ = exit_tx.send(code);
    });

    send(&mut w, &crypto, &Msg::Ready).await?;

    // сеть → PTY (отдельная задача: чтение кадров не отменяемо)
    let crypto_rx = crypto.clone();
    let net_task = tokio::spawn(async move {
        loop {
            match recv(&mut r, &crypto_rx).await {
                Ok(Some(Msg::Data(d))) => {
                    if in_tx.send(d).await.is_err() {
                        break;
                    }
                }
                Ok(Some(Msg::Resize { cols, rows })) => {
                    let _ = master.lock().unwrap().resize(size(cols, rows));
                }
                Ok(Some(_)) => {}
                other => {
                    if std::env::var_os("ZC_DEBUG").is_some() {
                        eprintln!("[zc debug] чтение от клиента закончилось: {other:?}");
                    }
                    break;
                }
            }
        }
        let _ = killer_net.kill(); // клиент ушёл — гасим шелл
    });

    // PTY → сеть
    let mut failed = false;
    // Windows ConPTY при старте спрашивает позицию курсора (ESC[6n) и без ответа не запускает шелл.
    // Отвечаем сами и не пересылаем запрос клиенту: так работает в любом терминале, даже без поддержки DSR.
    let mut dsr_pending = cfg!(windows);
    let code = 'main: loop {
        tokio::select! {
            chunk = out_rx.recv() => match chunk {
                Some(c) => {
                    let c = answer_first_dsr(c, &mut dsr_pending, &dsr_tx).await;
                    for part in c.chunks(MAX_CHUNK) {
                        if send(&mut w, &crypto, &Msg::Data(part.to_vec())).await.is_err() {
                            failed = true;
                            break 'main -1;
                        }
                    }
                }
                None => break (&mut exit_rx).await.unwrap_or(0),
            },
            c = &mut exit_rx => {
                let code = c.unwrap_or(0);
                // забираем остаток вывода
                while let Ok(Some(c)) = timeout(Duration::from_millis(200), out_rx.recv()).await {
                    let c = answer_first_dsr(c, &mut dsr_pending, &dsr_tx).await;
                    for part in c.chunks(MAX_CHUNK) {
                        if send(&mut w, &crypto, &Msg::Data(part.to_vec())).await.is_err() {
                            failed = true;
                            break;
                        }
                    }
                }
                break code;
            }
        }
    };
    if failed {
        let _ = killer_main.kill();
    } else {
        let _ = send(&mut w, &crypto, &Msg::Exit(code)).await;
    }
    net_task.abort();
    Ok(())
}

/// Если в выводе шелла есть запрос позиции курсора `ESC[6n` (пока `pending`), отвечает на него
/// фиксированной позицией 1;1 прямо в PTY и вырезает запрос из потока для клиента.
async fn answer_first_dsr(mut chunk: Vec<u8>, pending: &mut bool, tx: &mpsc::Sender<Vec<u8>>) -> Vec<u8> {
    const Q: &[u8] = b"\x1b[6n";
    if *pending {
        if let Some(pos) = chunk.windows(Q.len()).position(|w| w == Q) {
            chunk.drain(pos..pos + Q.len());
            *pending = false;
            let _ = tx.send(b"\x1b[1;1R".to_vec()).await;
        }
    }
    chunk
}
