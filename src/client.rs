//! Клиент: подключается к хосту (напрямую, через релей или через ssh) и
//! отдаёт локальный терминал.

use crate::proto::*;
use crate::punch::{self, Direct, Role};
use anyhow::{bail, Context, Result};
use std::io::IsTerminal;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::timeout;

/// Что делать после установки соединения.
pub enum Mode {
    /// интерактивный шелл хоста
    Shell,
    /// проброс портов (ЛОКАЛЬНЫЙ, УДАЛЁННЫЙ)
    Forward(Vec<(u16, u16)>),
    /// запустить ssh через туннель (ключ ставится автоматически)
    Ssh(crate::tunnel::SshJob),
}

// ------------------------------------------------------------ транспорты

pub async fn direct(addr: &str, secret: &Secret, mode: &Mode) -> Result<i32> {
    let addr = with_port(addr, DEFAULT_HOST_PORT);
    let s = connect_tcp(&addr).await?;
    let (mut r, mut w) = s.into_split();
    let crypto = handshake_initiator(&mut r, &mut w, secret).await?;
    session(r, w, crypto, mode).await
}

pub async fn relay(addr: &str, token: Option<&str>, secret: &Secret, no_direct: bool, mode: &Mode) -> Result<i32> {
    let addr = with_port(addr, DEFAULT_RELAY_PORT);
    let mut s = connect_tcp(&addr).await?;
    let tok = token.map(|t| format!(" {t}")).unwrap_or_default();
    s.write_all(format!("ZC1 CONNECT {}{tok}\n", secret.room()).as_bytes()).await?;
    let l = timeout(Duration::from_secs(15), read_line(&mut s))
        .await
        .context("релей не отвечает")??;
    match l.as_str() {
        "OK" => {}
        "ERR host offline" => bail!("хост с таким кодом сейчас не подключён к релею"),
        other => bail!("релей отказал: {other}"),
    }
    let (mut r, mut w) = s.into_split();
    let crypto = handshake_initiator(&mut r, &mut w, secret).await?;

    // пробуем пробить NAT и уйти с релея на прямое соединение
    match punch::negotiate(&mut r, &mut w, &crypto, Role::Client, &addr, secret, !no_direct).await? {
        Some(d) => {
            drop((r, w)); // релей больше не нужен
            let Direct { ep, conn, r, w, crypto } = d;
            eprintln!("[zc: прямое соединение (UDP/QUIC)]");
            let res = session(r, w, crypto, mode).await;
            conn.close(0u32.into(), b"bye");
            let _ = timeout(Duration::from_secs(1), ep.wait_idle()).await; // дать close уйти в сеть
            res
        }
        None => {
            if no_direct {
                eprintln!("[zc: через релей]");
            } else {
                eprintln!("[zc: через релей — пробить NAT не удалось]");
            }
            session(r, w, crypto, mode).await
        }
    }
}

/// `zc ssh --https пользователь@КОД`: HTTPS до сервера, дальше сервер сам заходит на хост по ssh
/// (со своим ключом, который ставится на хост автоматически). Сервер видит сессию целиком.
pub async fn web(user: &str, port: u16, code: &str, token: Option<&str>, relay: &str) -> Result<i32> {
    let hostname = relay.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(h, _)| h).unwrap_or(relay);
    let plain = std::env::var_os("ZC_HTTPS_PLAIN").is_some(); // только для тестов: без TLS
    let addr = std::env::var("ZC_HTTPS_ADDR").unwrap_or_else(|_| format!("{hostname}:443"));
    let tcp = connect_tcp(&addr).await?;
    if plain {
        web_session(tcp, hostname, user, port, code, token).await
    } else {
        use quinn::rustls::{self, pki_types::ServerName};
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from(hostname.to_string()).context("плохое имя сервера")?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(name, tcp)
            .await
            .context("TLS-соединение с сервером не удалось")?;
        web_session(tls, hostname, user, port, code, token).await
    }
}

async fn web_session<S>(s: S, host: &str, user: &str, port: u16, code: &str, token: Option<&str>) -> Result<i32>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut r, mut w) = tokio::io::split(s);
    w.write_all(format!("GET /zc HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: zc\r\n\r\n").as_bytes()).await?;
    let status = timeout(Duration::from_secs(15), read_line(&mut r)).await.context("сервер не отвечает")??;
    if !status.contains(" 101 ") {
        bail!("сервер не поддерживает вход по https ({status}) — на сервере нужен zc server --http и обновлённый nginx");
    }
    loop {
        // остаток заголовков до пустой строки
        if read_line(&mut r).await?.trim().is_empty() {
            break;
        }
    }
    let tok = token.map(|t| format!(" {t}")).unwrap_or_default();
    w.write_all(format!("ZCW1 {user} {port} {code}{tok}\n").as_bytes()).await?;
    let l = timeout(Duration::from_secs(60), read_line(&mut r)).await.context("сервер не ответил")??;
    match l.strip_prefix("OK") {
        Some(note) => {
            let note = note.trim();
            if !note.is_empty() {
                eprintln!("[zc: через сервер; {note}]");
            }
        }
        None => bail!("{}", l.strip_prefix("ERR ").unwrap_or(&l)),
    }
    session(r, w, Crypto::plain(), &Mode::Shell).await
}

pub async fn ssh(dest: &str, extra: &[String], remote_zc: &str) -> Result<i32> {
    let bin = std::env::var("ZC_SSH_BIN").unwrap_or_else(|_| "ssh".into());
    let remote = format!(
        "env PATH=\"$HOME/.local/bin:/usr/local/bin:/opt/homebrew/bin:$PATH\" {remote_zc} host --stdio"
    );
    let mut child = Command::new(&bin)
        .args(["-T", "-o", "ServerAliveInterval=15"])
        .args(extra)
        .arg(dest)
        .arg(remote)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit()) // сюда ssh пишет запросы пароля и ошибки
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("не могу запустить {bin}"))?;
    let mut r = child.stdout.take().unwrap();
    let w = child.stdin.take().unwrap();

    // ждём маркер, пропуская любой мусор из профиля шелла
    let mut skipped = 0;
    loop {
        match read_line(&mut r).await {
            Ok(l) if l == STDIO_MAGIC => break,
            Ok(l) => {
                eprintln!("(remote) {l}");
                skipped += 1;
                if skipped > 200 {
                    bail!("удалённая сторона не похожа на zc host");
                }
            }
            Err(_) => bail!(
                "ssh завершился, не запустив zc host. Установлен ли zc на удалённой машине? \
                 (путь можно задать флагом --remote-zc /путь/к/zc)"
            ),
        }
    }
    session(r, w, Crypto::plain(), &Mode::Shell).await
}

async fn connect_tcp(addr: &str) -> Result<TcpStream> {
    let s = timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .with_context(|| format!("таймаут подключения к {addr}"))?
        .with_context(|| format!("не могу подключиться к {addr}"))?;
    keepalive(&s);
    Ok(s)
}

// ----------------------------------------------------------------- сессия

struct RawMode(bool);

impl RawMode {
    fn enable() -> Self {
        let on = std::io::stdin().is_terminal() && crossterm::terminal::enable_raw_mode().is_ok();
        #[cfg(windows)]
        if on {
            enable_windows_vt();
        }
        RawMode(on)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        if self.0 {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

enum Input {
    Data(Vec<u8>),
    Quit,
}

fn term_size() -> (u16, u16) {
    crossterm::terminal::size().unwrap_or((80, 24))
}

/// Событие «размер окна изменился»: на Unix — SIGWINCH, на Windows — опрос размера.
struct Winch {
    #[cfg(unix)]
    sig: tokio::signal::unix::Signal,
    #[cfg(windows)]
    last: (u16, u16),
}

impl Winch {
    fn new() -> Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Ok(Winch { sig: signal(SignalKind::window_change())? })
        }
        #[cfg(windows)]
        {
            Ok(Winch { last: term_size() })
        }
    }

    async fn changed(&mut self) {
        #[cfg(unix)]
        {
            self.sig.recv().await;
        }
        #[cfg(windows)]
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let now = term_size();
            if now != self.last {
                self.last = now;
                return;
            }
        }
    }
}

/// Windows: чтобы стрелки, Home/End и т.п. приходили как VT-последовательности,
/// а удалённый вывод с escape-кодами корректно рисовался.
#[cfg(windows)]
fn enable_windows_vt() {
    use windows_sys::Win32::System::Console::*;
    unsafe {
        let hin = GetStdHandle(STD_INPUT_HANDLE);
        let mut m = 0;
        if GetConsoleMode(hin, &mut m) != 0 {
            SetConsoleMode(hin, m | ENABLE_VIRTUAL_TERMINAL_INPUT);
        }
        let hout = GetStdHandle(STD_OUTPUT_HANDLE);
        if GetConsoleMode(hout, &mut m) != 0 {
            SetConsoleMode(hout, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

async fn session<R, W>(mut r: R, mut w: W, crypto: Crypto, mode: &Mode) -> Result<i32>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    match mode {
        Mode::Shell => {}
        Mode::Forward(f) => return crate::tunnel::run_client(r, w, crypto, f).await,
        Mode::Ssh(job) => return crate::tunnel::run_ssh(r, w, crypto, job).await,
    }
    let (cols, rows) = term_size();
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
    send(&mut w, &crypto, &Msg::Hello { cols, rows, term }).await?;
    match timeout(Duration::from_secs(20), recv(&mut r, &crypto))
        .await
        .context("хост не отвечает")??
    {
        Some(Msg::Ready) => {}
        Some(m) => bail!("неожиданный ответ хоста: {m:?}"),
        None => bail!("хост закрыл соединение"),
    }

    let raw = RawMode::enable();
    // Без настоящего терминала (скрипты, CI) на запрос позиции курсора `ESC[6n` отвечать некому,
    // а Windows ConPTY на хосте без ответа не стартует шелл. Отвечаем сами.
    let stdin_is_tty = std::io::stdin().is_terminal() || std::env::var_os("ZC_NO_AUTO_DSR").is_some();

    // сеть → канал (чтение кадров не отменяемо, поэтому в задаче)
    let (net_tx, mut net_rx) = mpsc::channel::<Msg>(64);
    let c2 = crypto.clone();
    tokio::spawn(async move {
        while let Ok(Some(m)) = recv(&mut r, &c2).await {
            if net_tx.send(m).await.is_err() {
                break;
            }
        }
    });

    // stdin → канал, с ssh-подобным выходом по `~.` в начале строки
    let (in_tx, mut in_rx) = mpsc::channel::<Input>(64);
    tokio::spawn(async move {
        let mut si = tokio::io::stdin();
        let mut buf = [0u8; 4096];
        let (mut at_line_start, mut pending_tilde) = (true, false);
        loop {
            let n = match si.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let mut out = Vec::with_capacity(n + 1);
            for &b in &buf[..n] {
                if pending_tilde {
                    pending_tilde = false;
                    if b == b'.' {
                        let _ = in_tx.send(Input::Quit).await;
                        return;
                    }
                    out.push(b'~');
                    at_line_start = false;
                }
                if at_line_start && b == b'~' {
                    pending_tilde = true;
                    continue;
                }
                out.push(b);
                at_line_start = b == b'\r' || b == b'\n';
            }
            if !out.is_empty() && in_tx.send(Input::Data(out)).await.is_err() {
                return;
            }
        }
    });

    let mut winch = Winch::new()?;
    let mut stdout = tokio::io::stdout();
    let mut stdin_open = true;

    let (code, note): (i32, Option<&str>) = loop {
        tokio::select! {
            m = net_rx.recv() => match m {
                Some(Msg::Data(d)) => {
                    stdout.write_all(&d).await?;
                    stdout.flush().await?;
                    if !stdin_is_tty && d.windows(4).any(|w| w == b"\x1b[6n") {
                        let _ = send(&mut w, &crypto, &Msg::Data(b"\x1b[1;1R".to_vec())).await;
                    }
                }
                Some(Msg::Exit(c)) => break (c, None),
                Some(_) => {}
                None => break (255, Some("соединение потеряно")),
            },
            i = in_rx.recv(), if stdin_open => match i {
                Some(Input::Data(d)) => {
                    for part in d.chunks(MAX_CHUNK) {
                        if send(&mut w, &crypto, &Msg::Data(part.to_vec())).await.is_err() {
                            break;
                        }
                    }
                }
                Some(Input::Quit) => break (0, Some("отключено (~.)")),
                None => stdin_open = false,
            },
            _ = winch.changed() => {
                let (cols, rows) = term_size();
                let _ = send(&mut w, &crypto, &Msg::Resize { cols, rows }).await;
            }
        }
    };
    drop(raw);
    if let Some(n) = note {
        eprintln!("\r\n[zc: {n}]");
    }
    Ok(code)
}
