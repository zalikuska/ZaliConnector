//! Хранение секрета хоста в ~/.config/zc/secret.

use crate::proto::Secret;
use anyhow::{Context, Result};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

fn dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("zc");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".config").join("zc")
}

/// Загружает секрет хоста; создаёт новый, если его нет (или `rotate`).
pub fn load_or_create_secret(rotate: bool) -> Result<Secret> {
    let path = dir().join("secret");
    if !rotate {
        if let Ok(s) = std::fs::read_to_string(&path) {
            return Secret::parse(&s).with_context(|| format!("битый файл {}", path.display()));
        }
    }
    let secret = Secret::generate()?;
    std::fs::create_dir_all(dir())?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("не могу записать {}", path.display()))?;
    writeln!(f, "{}", secret.code())?;
    Ok(secret)
}
