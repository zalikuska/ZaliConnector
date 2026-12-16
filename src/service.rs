//! Фоновый сервис `zc host`: стартует при входе в систему, перезапускается при падении
//! и переживает перезагрузку. macOS — LaunchAgent, Linux — systemd (user unit),
//! Windows — задача Планировщика при входе, запускающая `zcw.exe` (без окна).
//!
//! Сервис работает от имени того пользователя, который его установил (не root): шелл хоста —
//! это шелл этого пользователя. Секреты в файлы сервиса не пишутся: код доступа и токен релея
//! лежат в ~/.config/zc и читаются самим `zc host`. Здесь передаются только HOME, XDG_CONFIG_HOME
//! (чтобы сервис взял тот же каталог и тот же код доступа) и несколько переменных окружения.

// Вне macOS часть генераторов и путей не используется: это не ошибка.
#![cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Метка LaunchAgent (macOS).
pub const LABEL: &str = "org.zalikus.zc";
/// Имя user unit (Linux).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const UNIT_NAME: &str = "zc.service";
/// PATH для сервиса: окружение launchd/systemd почти пустое.
const SERVICE_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// Команды управления фоновым сервисом.
#[derive(Subcommand, Clone)]
pub enum Action {
    /// Установить и запустить `zc host` как фоновый сервис (стартует при входе и перезапускается).
    /// Всё после `install` передаётся в `zc host`, например: zc service install --listen 0.0.0.0:7722
    Install {
        /// Аргументы для `zc host` (без токена релея: он берётся из `zc config`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        host_args: Vec<String>,
    },
    /// Остановить и удалить сервис. Конфиг и код доступа не трогаются.
    Uninstall,
    /// Запустить установленный сервис.
    Start,
    /// Остановить сервис (автозапуск остаётся).
    Stop,
    /// Перезапустить сервис, например после обновления zc.
    Restart,
    /// Показать состояние сервиса.
    Status,
}

/// Что запускать: путь к zc, аргументы `zc host` и переменные окружения.
#[derive(Debug, Clone, PartialEq)]
pub struct Spec {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Собирает спецификацию из текущего zc и текущего окружения установки.
pub fn spec(host_args: &[String]) -> Result<Spec> {
    for a in host_args {
        // токен не должен попасть в файл сервиса (он читается из ~/.config/zc/config)
        if a.starts_with("--relay-token") {
            bail!("не передавайте --relay-token в сервис: токен берётся из `zc config --token`");
        }
    }
    let exe = std::env::current_exe().context("не могу узнать путь к zc")?;
    let mut args = vec!["host".to_string()];
    args.extend(host_args.iter().cloned());
    let home = crate::config::home_dir().context("не задан HOME")?;
    let mut env = vec![
        ("HOME".to_string(), home.display().to_string()),
        ("PATH".to_string(), SERVICE_PATH.to_string()),
    ];
    for k in ["XDG_CONFIG_HOME", "SHELL", "LANG"] {
        if let Some(v) = std::env::var_os(k) {
            env.push((k.to_string(), v.to_string_lossy().into_owned()));
        }
    }
    Ok(Spec { exe, args, env })
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Содержимое LaunchAgent plist (macOS).
pub fn launchd_plist(sp: &Spec, log: &str) -> String {
    let mut p = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n",
    );
    p += &format!("  <key>Label</key>\n  <string>{LABEL}</string>\n");
    p += "  <key>ProgramArguments</key>\n  <array>\n";
    p += &format!("    <string>{}</string>\n", xml_escape(&sp.exe.display().to_string()));
    for a in &sp.args {
        p += &format!("    <string>{}</string>\n", xml_escape(a));
    }
    p += "  </array>\n";
    p += "  <key>EnvironmentVariables</key>\n  <dict>\n";
    for (k, v) in &sp.env {
        p += &format!("    <key>{}</key>\n    <string>{}</string>\n", xml_escape(k), xml_escape(v));
    }
    p += "  </dict>\n";
    p += "  <key>RunAtLoad</key>\n  <true/>\n";
    p += "  <key>KeepAlive</key>\n  <true/>\n";
    p += "  <key>ThrottleInterval</key>\n  <integer>10</integer>\n";
    p += &format!(
        "  <key>StandardOutPath</key>\n  <string>{}</string>\n  <key>StandardErrorPath</key>\n  <string>{}</string>\n",
        xml_escape(log),
        xml_escape(log)
    );
    p += "</dict>\n</plist>\n";
    p
}

/// Кавычки для systemd. `$` экранируется только в ExecStart (там идёт подстановка переменных).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn sd_quote(s: &str, exec: bool) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '%' => o.push_str("%%"),
            '$' if exec => o.push_str("$$"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Содержимое systemd user unit (Linux).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn systemd_unit(sp: &Spec) -> String {
    let mut exec = sd_quote(&sp.exe.display().to_string(), true);
    for a in &sp.args {
        exec.push(' ');
        exec += &sd_quote(a, true);
    }
    let mut u = String::from("[Unit]\nDescription=ZaliConnector: zc host (доступ к этому компьютеру)\n\n[Service]\n");
    u += &format!("ExecStart={exec}\n");
    for (k, v) in &sp.env {
        u += &format!("Environment={}\n", sd_quote(&format!("{k}={v}"), false));
    }
    u += "Restart=always\nRestartSec=5\nStandardOutput=journal\nStandardError=journal\n\n";
    u += "[Install]\nWantedBy=default.target\n";
    u
}

// ----------------------------------------------------------------- общие функции

fn sh(prog: &str, args: &[&str]) -> Result<Output> {
    Command::new(prog)
        .args(args)
        .output()
        .with_context(|| format!("не могу запустить {prog}"))
}

/// Запускает команду и требует успеха; возвращает stdout.
fn must(prog: &str, args: &[&str]) -> Result<String> {
    let o = sh(prog, args)?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    } else {
        bail!("{prog} {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim())
    }
}

fn home() -> Result<PathBuf> {
    crate::config::home_dir().context("не задан HOME")
}

#[cfg(target_os = "linux")]
fn user_name() -> Result<String> {
    Ok(must("id", &["-un"])?.trim().to_string())
}

fn current_uid() -> Result<String> {
    Ok(must("id", &["-u"])?.trim().to_string())
}

fn refuse_root() -> Result<()> {
    if current_uid()? == "0" {
        bail!("сервис работает от вашего пользователя: запускайте zc service без sudo");
    }
    Ok(())
}

/// Создаёт код доступа (если его ещё нет) и печатает его: сервис пишет его в лог, а не на экран.
fn announce_code() -> Result<()> {
    let s = crate::config::load_or_create_secret(false)?;
    eprintln!("код доступа: {}", s.code());
    Ok(())
}

/// Файл лога, создаётся сразу с правами 600: в нём окажется код доступа.
#[cfg(unix)]
fn create_private_log(path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("не могу создать {}", path.display()))?;
    Ok(())
}

pub fn run(action: Action) -> Result<i32> {
    #[cfg(target_os = "macos")]
    {
        return macos::run(action);
    }
    #[cfg(target_os = "linux")]
    {
        return linux::run(action);
    }
    #[cfg(windows)]
    {
        return windows::run(action);
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = action;
        bail!("zc service поддерживается только на macOS, Linux и Windows");
    }
}

// ----------------------------------------------------------------- macOS (LaunchAgent)

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    fn plist_path() -> Result<PathBuf> {
        Ok(home()?.join("Library/LaunchAgents").join(format!("{LABEL}.plist")))
    }

    fn log_path() -> Result<PathBuf> {
        Ok(home()?.join("Library/Logs/zc-host.log"))
    }

    fn target() -> Result<String> {
        Ok(format!("gui/{}/{LABEL}", current_uid()?))
    }

    fn domain() -> Result<String> {
        Ok(format!("gui/{}", current_uid()?))
    }

    fn is_loaded() -> Result<bool> {
        Ok(sh("launchctl", &["print", &target()?])?.status.success())
    }

    fn require_installed() -> Result<PathBuf> {
        let p = plist_path()?;
        if !p.exists() {
            bail!("сервис не установлен: zc service install");
        }
        Ok(p)
    }

    /// Загружает plist в launchd (сначала выгружает старую копию, если была).
    fn load(plist: &Path) -> Result<()> {
        let _ = sh("launchctl", &["bootout", &target()?]);
        must("launchctl", &["bootstrap", &domain()?, &plist.display().to_string()])?;
        Ok(())
    }

    fn install(host_args: &[String]) -> Result<()> {
        let sp = spec(host_args)?;
        announce_code()?;
        let plist = plist_path()?;
        let log = log_path()?;
        fs::create_dir_all(plist.parent().context("плохой путь plist")?)?;
        fs::create_dir_all(log.parent().context("плохой путь лога")?)?;
        create_private_log(&log)?;
        fs::write(&plist, launchd_plist(&sp, &log.display().to_string()))?;
        load(&plist)?;
        eprintln!("✓ сервис установлен: {}", plist.display());
        eprintln!("  стартует при входе в систему и перезапускается при падении");
        eprintln!("  логи: {}", log.display());
        eprintln!("  состояние: zc service status · код доступа: zc code");
        Ok(())
    }

    fn uninstall() -> Result<()> {
        let _ = sh("launchctl", &["bootout", &target()?]);
        let p = plist_path()?;
        if p.exists() {
            fs::remove_file(&p).with_context(|| format!("не могу удалить {}", p.display()))?;
            eprintln!("✓ сервис удалён");
        } else {
            eprintln!("сервис не установлен");
        }
        Ok(())
    }

    fn status() -> Result<i32> {
        let installed = plist_path()?.exists();
        let out = sh("launchctl", &["print", &target()?])?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let running = out.status.success() && text.lines().any(|l| l.trim() == "state = running");
        println!("установлен: {}", if installed { "да" } else { "нет" });
        if out.status.success() {
            for l in text.lines() {
                let t = l.trim();
                if t.starts_with("state =") || t.starts_with("pid =") || t.starts_with("last exit code =") {
                    println!("{t}");
                }
            }
        } else {
            println!("загружен: нет");
        }
        println!("запущен: {}", if running { "да" } else { "нет" });
        Ok(if running { 0 } else { 3 })
    }

    pub fn run(action: Action) -> Result<i32> {
        refuse_root()?;
        match action {
            Action::Install { host_args } => install(&host_args)?,
            Action::Uninstall => uninstall()?,
            Action::Start => {
                let p = require_installed()?;
                if is_loaded()? {
                    eprintln!("сервис уже запущен");
                } else {
                    load(&p)?;
                    eprintln!("✓ сервис запущен");
                }
            }
            Action::Stop => {
                require_installed()?;
                if is_loaded()? {
                    must("launchctl", &["bootout", &target()?])?;
                    eprintln!("✓ сервис остановлен (автозапуск при входе остаётся)");
                } else {
                    eprintln!("сервис не запущен");
                }
            }
            Action::Restart => {
                require_installed()?;
                if is_loaded()? {
                    // kickstart -k перезапускает без выгрузки из launchd (без гонки bootout/bootstrap)
                    must("launchctl", &["kickstart", "-k", &target()?])?;
                } else {
                    load(&plist_path()?)?;
                }
                eprintln!("✓ сервис перезапущен");
            }
            Action::Status => return status(),
        }
        Ok(0)
    }
}

// ----------------------------------------------------------------- Linux (systemd user)

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    fn config_base() -> Result<PathBuf> {
        match std::env::var_os("XDG_CONFIG_HOME") {
            Some(x) if !x.is_empty() => Ok(PathBuf::from(x)),
            _ => Ok(home()?.join(".config")),
        }
    }

    fn unit_path() -> Result<PathBuf> {
        Ok(config_base()?.join("systemd/user").join(UNIT_NAME))
    }

    /// `systemctl --user ...`
    fn sctl(args: &[&str]) -> Result<Output> {
        let mut a = vec!["--user"];
        a.extend_from_slice(args);
        sh("systemctl", &a)
    }

    fn sctl_must(args: &[&str]) -> Result<String> {
        let mut a = vec!["--user"];
        a.extend_from_slice(args);
        must("systemctl", &a)
    }

    fn require_installed() -> Result<PathBuf> {
        let p = unit_path()?;
        if !p.exists() {
            bail!("сервис не установлен: zc service install");
        }
        Ok(p)
    }

    fn install(host_args: &[String]) -> Result<()> {
        let sp = spec(host_args)?;
        announce_code()?;
        let unit = unit_path()?;
        fs::create_dir_all(unit.parent().context("плохой путь unit")?)?;
        fs::write(&unit, systemd_unit(&sp))?;
        let reload = sctl(&["daemon-reload"])?;
        if !reload.status.success() {
            bail!(
                "systemd --user недоступен (нужна сессия пользователя с systemd): {}",
                String::from_utf8_lossy(&reload.stderr).trim()
            );
        }
        sctl_must(&["enable", UNIT_NAME])?;
        // restart: запускает и заодно подхватывает новый бинарник при переустановке
        sctl_must(&["restart", UNIT_NAME])?;
        eprintln!("✓ сервис установлен: {}", unit.display());
        let user = user_name()?;
        match sh("loginctl", &["enable-linger", &user]) {
            Ok(o) if o.status.success() => {
                eprintln!("✓ автозапуск после перезагрузки без входа в систему включён (linger)");
            }
            _ => eprintln!(
                "! не удалось включить linger: после перезагрузки сервис будет ждать входа в систему.\n  \
                 Выполните: sudo loginctl enable-linger {user}"
            ),
        }
        eprintln!("  логи: journalctl --user -u {UNIT_NAME} · состояние: zc service status · код доступа: zc code");
        Ok(())
    }

    fn uninstall() -> Result<()> {
        let _ = sctl(&["disable", "--now", UNIT_NAME]);
        let p = unit_path()?;
        if p.exists() {
            fs::remove_file(&p).with_context(|| format!("не могу удалить {}", p.display()))?;
            let _ = sctl(&["daemon-reload"]);
            eprintln!("✓ сервис удалён (linger оставлен как был)");
        } else {
            eprintln!("сервис не установлен");
        }
        Ok(())
    }

    fn status() -> Result<i32> {
        let installed = unit_path()?.exists();
        let enabled = String::from_utf8_lossy(&sctl(&["is-enabled", UNIT_NAME])?.stdout).trim().to_string();
        let active_out = sctl(&["is-active", UNIT_NAME])?;
        let active = String::from_utf8_lossy(&active_out.stdout).trim().to_string();
        let user = user_name()?;
        let linger = String::from_utf8_lossy(&sh("loginctl", &["show-user", &user, "-p", "Linger", "--value"])?.stdout)
            .trim()
            .to_string();
        println!("установлен: {}", if installed { "да" } else { "нет" });
        println!("автозапуск: {}", if enabled.is_empty() { "нет" } else { &enabled });
        println!("запущен: {}", if active == "active" { "да" } else { "нет" });
        println!("linger (старт после перезагрузки без входа): {}", if linger == "yes" { "да" } else { "нет" });
        Ok(if active == "active" { 0 } else { 3 })
    }

    pub fn run(action: Action) -> Result<i32> {
        refuse_root()?;
        match action {
            Action::Install { host_args } => install(&host_args)?,
            Action::Uninstall => uninstall()?,
            Action::Start => {
                require_installed()?;
                sctl_must(&["start", UNIT_NAME])?;
                eprintln!("✓ сервис запущен");
            }
            Action::Stop => {
                require_installed()?;
                sctl_must(&["stop", UNIT_NAME])?;
                eprintln!("✓ сервис остановлен (автозапуск остаётся)");
            }
            Action::Restart => {
                require_installed()?;
                sctl_must(&["restart", UNIT_NAME])?;
                eprintln!("✓ сервис перезапущен");
            }
            Action::Status => return status(),
        }
        Ok(0)
    }
}

// ----------------------------------------------------------------- Windows (Планировщик)

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::winsvc::*;

    fn data_dir() -> Result<PathBuf> {
        Ok(PathBuf::from(std::env::var_os("LOCALAPPDATA").context("не задан LOCALAPPDATA")?).join("zc"))
    }

    fn installed() -> Result<bool> {
        Ok(sh("schtasks", &["/Query", "/TN", TASK_NAME])?.status.success() && data_dir()?.join(ARGS_FILE).exists())
    }

    fn require_installed() -> Result<()> {
        if !installed()? {
            bail!("сервис не установлен: zc service install");
        }
        Ok(())
    }

    /// schtasks с выводом прямо в консоль: тексты локализованы, разбираем только код возврата.
    fn schtasks(args: &[&str]) -> Result<()> {
        let st = Command::new("schtasks").args(args).status().context("не могу запустить schtasks")?;
        if !st.success() {
            bail!("schtasks {} завершился с ошибкой", args.join(" "));
        }
        Ok(())
    }

    /// Есть ли процесс с таким именем (и PID, если задан). CSV не зависит от языка системы.
    fn process_exists(image: &str, pid: Option<u32>) -> Result<bool> {
        let name = format!("IMAGENAME eq {image}");
        let by_pid = pid.map(|p| format!("PID eq {p}"));
        let mut args = vec!["/FO", "CSV", "/NH", "/FI", &name];
        if let Some(f) = &by_pid {
            args.extend(["/FI", f]);
        }
        let out = sh("tasklist", &args)?;
        Ok(String::from_utf8_lossy(&out.stdout).to_ascii_lowercase().contains(&format!("\"{image}\"")))
    }

    fn host_pid() -> Result<Option<u32>> {
        let pid = fs::read_to_string(data_dir()?.join(PID_FILE)).ok().and_then(|s| s.trim().parse().ok());
        Ok(match pid {
            Some(p) if process_exists("zc.exe", Some(p))? => Some(p),
            _ => None,
        })
    }

    /// Запускает хост или перезапускает уже запущенный. Это всегда последнее действие команды:
    /// если она выполняется из сессии самого хоста, сессия здесь оборвётся.
    fn start_or_restart() -> Result<()> {
        if process_exists(LAUNCHER, None)? {
            // лаунчер сам поднимет хост заново; задачу не трогаем, иначе погибнем до /Run
            if let Some(p) = host_pid()? {
                eprintln!("перезапускаю хост (вернётся через ~10 с)");
                must("taskkill", &["/F", "/PID", &p.to_string()])?;
            }
        } else {
            // задача старого вида (zc.exe напрямую) тоже могла остаться запущенной
            let _ = sh("schtasks", &["/End", "/TN", TASK_NAME]);
            schtasks(&["/Run", "/TN", TASK_NAME])?;
        }
        Ok(())
    }

    fn stop() -> Result<()> {
        let _ = sh("schtasks", &["/End", "/TN", TASK_NAME]);
        if process_exists(LAUNCHER, None)? {
            must("taskkill", &["/F", "/T", "/IM", LAUNCHER])?;
        }
        Ok(())
    }

    /// Запущен ли процесс с правами администратора (`net session` доступна только им).
    fn elevated() -> bool {
        sh("net", &["session"]).is_ok_and(|o| o.status.success())
    }

    fn install(host_args: &[String]) -> Result<()> {
        if std::env::var_os("XDG_CONFIG_HOME").is_some() {
            bail!("задан XDG_CONFIG_HOME: задача Планировщика его не увидит. Уберите переменную и повторите");
        }
        let sp = spec(host_args)?;
        let launcher = sp.exe.with_file_name(LAUNCHER);
        if !launcher.exists() {
            bail!("нет {}: обновите zc через install.ps1", launcher.display());
        }
        let args = format_args_file(&sp.args[1..]).context("перевод строки в аргументе")?;
        let var = |k: &str| std::env::var(k).with_context(|| format!("не задан {k}"));
        let user = format!("{}\\{}", var("USERDOMAIN")?, var("USERNAME")?);
        let data = data_dir()?;
        fs::create_dir_all(&data)?;
        let admin = elevated();
        let xml_path = data.join("task.xml");
        fs::write(&xml_path, utf16le_bom(&task_xml(&user, &launcher.display().to_string(), admin)))?;
        let created = schtasks(&["/Create", "/TN", TASK_NAME, "/XML", &xml_path.display().to_string(), "/F"]);
        let _ = fs::remove_file(&xml_path);
        created.context("не удалось создать задачу; попробуйте из PowerShell от администратора")?;
        fs::write(data.join(ARGS_FILE), args)?;
        announce_code()?;
        eprintln!("✓ сервис установлен: задача «{TASK_NAME}» в Планировщике");
        eprintln!("  стартует при входе в Windows без окна и перезапускается при падении");
        eprintln!("  права: {}", if admin { "администратора" } else { "обычные (для прав администратора установите из PowerShell от администратора)" });
        eprintln!("  логи: {}", data.join(LOG_FILE).display());
        eprintln!("  состояние: zc service status · код доступа: zc code");
        // задача уже создана: без интерактивной сессии /Run может не пройти, это не провал установки
        if let Err(e) = start_or_restart() {
            eprintln!("! сейчас запустить не удалось ({e:#}): хост стартует при следующем входе в Windows");
        }
        Ok(())
    }

    fn uninstall() -> Result<()> {
        if !sh("schtasks", &["/Query", "/TN", TASK_NAME])?.status.success() {
            eprintln!("сервис не установлен");
            return Ok(());
        }
        // сначала убираем задачу: остановка может оборвать нашу же сессию
        schtasks(&["/Delete", "/TN", TASK_NAME, "/F"])?;
        let data = data_dir()?;
        let _ = fs::remove_file(data.join(ARGS_FILE));
        let _ = fs::remove_file(data.join(PID_FILE));
        eprintln!("✓ сервис удалён");
        if process_exists(LAUNCHER, None)? {
            must("taskkill", &["/F", "/T", "/IM", LAUNCHER])?;
        }
        Ok(())
    }

    fn status() -> Result<i32> {
        let inst = installed()?;
        let pid = host_pid()?;
        println!("установлен: {}", if inst { "да" } else { "нет" });
        println!("лаунчер: {}", if process_exists(LAUNCHER, None)? { "запущен" } else { "не запущен" });
        if let Some(p) = pid {
            println!("pid = {p}");
        }
        println!("запущен: {}", if pid.is_some() { "да" } else { "нет" });
        Ok(if pid.is_some() { 0 } else { 3 })
    }

    pub fn run(action: Action) -> Result<i32> {
        match action {
            Action::Install { host_args } => install(&host_args)?,
            Action::Uninstall => uninstall()?,
            Action::Start => {
                require_installed()?;
                if process_exists(LAUNCHER, None)? {
                    eprintln!("сервис уже запущен");
                } else {
                    schtasks(&["/Run", "/TN", TASK_NAME])?;
                    eprintln!("✓ сервис запущен");
                }
            }
            Action::Stop => {
                require_installed()?;
                eprintln!("останавливаю (автозапуск при входе остаётся)");
                stop()?;
            }
            Action::Restart => {
                require_installed()?;
                start_or_restart()?;
            }
            Action::Status => return status(),
        }
        Ok(0)
    }
}

// ----------------------------------------------------------------- тесты генераторов

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Spec {
        Spec {
            exe: PathBuf::from("/opt/my bin/zc"),
            args: vec!["host".into(), "--listen".into(), "0.0.0.0:7722".into()],
            env: vec![
                ("HOME".into(), "/Users/a&b".into()),
                ("PATH".into(), "/usr/bin:/bin".into()),
            ],
        }
    }

    #[test]
    fn plist_has_args_env_and_restart_policy() {
        let p = launchd_plist(&sample(), "/Users/a/Library/Logs/zc-host.log");
        assert!(p.contains("<string>/opt/my bin/zc</string>"));
        assert!(p.contains("<string>--listen</string>"));
        assert!(p.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(p.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(p.contains("/Users/a&amp;b"), "значения экранируются");
        assert!(!p.contains("token"), "токена в plist быть не должно");
    }

    #[test]
    fn unit_quotes_and_escapes() {
        let mut sp = sample();
        sp.args.push("--name=50%$x".into());
        let u = systemd_unit(&sp);
        assert!(u.contains("ExecStart=\"/opt/my bin/zc\" \"host\" \"--listen\" \"0.0.0.0:7722\" \"--name=50%%$$x\""));
        assert!(u.contains("Environment=\"HOME=/Users/a&b\""));
        assert!(u.contains("Restart=always"));
        assert!(u.contains("WantedBy=default.target"));
    }

    #[test]
    fn relay_token_is_refused() {
        let r = spec(&["--relay-token".into(), "secret".into()]);
        assert!(r.is_err());
        let r = spec(&["--relay-token=secret".into()]);
        assert!(r.is_err());
    }
}
