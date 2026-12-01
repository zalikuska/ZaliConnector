//! `zc authorize`: добавить публичный ssh-ключ в authorized_keys этой машины.
//! Unix: ~/.ssh/authorized_keys. Windows: для пользователей группы «Администраторы» sshd читает
//! %ProgramData%\ssh\administrators_authorized_keys (с жёсткими правами), для остальных — ~/.ssh/authorized_keys.

use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::PathBuf;

const TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Проверяет, что строка — публичный ключ (без опций вроде command="..."), возвращает (строка, «тип blob»).
fn parse_key(line: &str) -> Result<(String, String)> {
    let line = line.trim();
    if line.contains("PRIVATE KEY") {
        bail!("это ПРИВАТНЫЙ ключ — его никому передавать нельзя. Нужен публичный (файл .pub)");
    }
    let mut it = line.split_whitespace();
    let ty = it.next().unwrap_or("");
    let blob = it.next().unwrap_or("");
    let ok_blob = blob.len() >= 16 && blob.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=');
    if !TYPES.contains(&ty) || !ok_blob {
        bail!("не похоже на публичный ssh-ключ (строка должна начинаться с ssh-ed25519, ssh-rsa, ecdsa-… и т.п.)");
    }
    let rest: Vec<&str> = it.collect();
    let mut norm = format!("{ty} {blob}");
    if !rest.is_empty() {
        norm.push(' ');
        norm.push_str(&rest.join(" "));
    }
    Ok((norm, format!("{ty} {blob}")))
}

#[cfg(windows)]
fn is_admin_user() -> bool {
    // sshd смотрит на членство в группе «Администраторы» (S-1-5-32-544), а не на повышение прав процесса
    std::process::Command::new("whoami")
        .arg("/groups")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("S-1-5-32-544"))
        .unwrap_or(false)
}

fn target_file() -> Result<PathBuf> {
    #[cfg(windows)]
    if is_admin_user() {
        let pd = std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into());
        return Ok(PathBuf::from(pd).join("ssh").join("administrators_authorized_keys"));
    }
    let home = crate::config::home_dir().context("не нашёл домашнюю папку")?;
    Ok(home.join(".ssh").join("authorized_keys"))
}

/// Добавляет ключи (по одному на строку). Возвращает файл и число реально добавленных.
pub fn add(text: &str) -> Result<(PathBuf, usize)> {
    let mut keys = Vec::new();
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        keys.push(parse_key(l)?);
    }
    if keys.is_empty() {
        bail!("ключ не указан");
    }
    let path = target_file()?;
    if let Some(dir) = path.parent() {
        let existed = dir.exists();
        std::fs::create_dir_all(dir).with_context(|| format!("не могу создать {}", dir.display()))?;
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let _ = existed;
    }
    let mut content = std::fs::read_to_string(&path).unwrap_or_default();
    let mut added = 0;
    for (line, id) in keys {
        let have = content.lines().any(|l| {
            let mut it = l.split_whitespace();
            matches!((it.next(), it.next()), (Some(t), Some(b)) if format!("{t} {b}") == id)
        });
        if !have {
            if !content.is_empty() && !content.ends_with('\n') {
                content.push('\n');
            }
            content.push_str(&line);
            content.push('\n');
            added += 1;
        }
    }
    if added > 0 {
        let mut f = std::fs::OpenOptions::new();
        f.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            f.mode(0o600);
        }
        let mut f = f
            .open(&path)
            .with_context(|| format!("не могу записать {} (на Windows для администраторов нужен запуск от имени администратора)", path.display()))?;
        f.write_all(content.as_bytes())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    if path.file_name().is_some_and(|n| n == "administrators_authorized_keys") {
        // sshd отвергает файл, если у кого-то кроме Администраторов и SYSTEM есть права
        let st = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/inheritance:r", "/grant", "*S-1-5-32-544:F", "/grant", "*S-1-5-18:F"])
            .output();
        if !st.map(|o| o.status.success()).unwrap_or(false) {
            bail!("не удалось выставить права на {}", path.display());
        }
    }
    Ok((path, added))
}
