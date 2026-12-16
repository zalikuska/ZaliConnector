//! Windows: при старте хоста включаем OpenSSH Server (чтобы работал `zc ssh` и обычный ssh).
//! Сначала штатный пакет Windows; если не вышло — офлайн-установщик с сервера zc.
//! Работает в фоне и никогда не мешает хосту: любые ошибки только печатаются.

#[cfg(windows)]
pub fn spawn() {
    use std::io::IsTerminal;
    use std::os::windows::process::CommandExt;

    if std::env::var_os("ZC_NO_SSH_SETUP").is_some() {
        return;
    }
    std::thread::spawn(|| {
        let script = std::env::temp_dir().join(format!("zc-ssh-setup-{}.ps1", std::process::id()));
        if std::fs::write(&script, include_str!("ssh_setup.ps1")).is_err() {
            return;
        }
        let url = std::env::var("ZC_OPENSSH_URL").unwrap_or_else(|_| "https://zc.zalikus.org/openssh".into());
        let mut ps = std::process::Command::new("powershell.exe");
        // под сервисом (вывод идёт в лог) окно не создаём; в терминале PowerShell пишет в него же
        if !std::io::stderr().is_terminal() {
            ps.creation_flags(crate::winsvc::CREATE_NO_WINDOW).stdin(std::process::Stdio::null());
        }
        let st = ps
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&script)
            .env("ZC_OPENSSH_URL", url)
            .status();
        let _ = std::fs::remove_file(&script);
        match st.ok().and_then(|s| s.code()) {
            Some(0) => {}
            Some(2) => eprintln!(
                "[zc ssh] чтобы включить SSH, запустите zc host от имени администратора (или отключите: --no-ssh-setup)"
            ),
            _ => eprintln!("[zc ssh] не удалось включить SSH (хост работает без него)"),
        }
    });
}

#[cfg(not(windows))]
pub fn spawn() {}
