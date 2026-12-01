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

// ------------------------------------------------------------- настройки

/// Релей по умолчанию, если ничего не настроено.
pub const DEFAULT_RELAY: &str = "zc.zalikus.org";

/// Настройки клиента/хоста из ~/.config/zc/config (строки `relay=…`, `token=…`).
#[derive(Default, Clone)]
pub struct Settings {
    pub relay: Option<String>,
    pub token: Option<String>,
}

impl Settings {
    /// Релей, который используется, когда адрес не указан флагом.
    pub fn relay_or_default(&self) -> String {
        self.relay.clone().unwrap_or_else(|| DEFAULT_RELAY.to_string())
    }
}

fn settings_path() -> PathBuf {
    dir().join("config")
}

pub fn load_settings() -> Settings {
    let mut st = Settings::default();
    if let Ok(text) = std::fs::read_to_string(settings_path()) {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim();
                if v.is_empty() {
                    continue;
                }
                match k.trim() {
                    "relay" => st.relay = Some(v.to_string()),
                    "token" => st.token = Some(v.to_string()),
                    _ => {}
                }
            }
        }
    }
    st
}

pub fn save_settings(st: &Settings) -> Result<()> {
    std::fs::create_dir_all(dir())?;
    let path = settings_path();
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600) // внутри токен
        .open(&path)
        .with_context(|| format!("не могу записать {}", path.display()))?;
    if let Some(r) = &st.relay {
        writeln!(f, "relay={r}")?;
    }
    if let Some(t) = &st.token {
        writeln!(f, "token={t}")?;
    }
    Ok(())
}
