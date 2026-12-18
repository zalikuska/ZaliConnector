//! Хранение секрета хоста в ~/.config/zc/secret.

use crate::proto::Secret;
use anyhow::{Context, Result};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

/// Домашний каталог пользователя (HOME, на Windows — USERPROFILE).
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

pub fn dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("zc");
    }
    #[cfg(windows)]
    if let Some(x) = std::env::var_os("APPDATA") {
        return PathBuf::from(x).join("zc");
    }
    home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".config").join("zc")
}

/// Открывает файл для записи; на Unix с правами 600 (внутри секреты).
fn create_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path)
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
    let mut f = create_private(&path)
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
    /// auto | tcp | wss
    pub transport: Option<String>,
    /// не проверять сертификат TLS релея (транспорт wss): сеанс защищён сквозным Noise
    pub insecure_tls: bool,
    /// HTTP-прокси для выхода к релею (http://[логин:пароль@]хост:порт)
    pub proxy: Option<String>,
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
                    "transport" => st.transport = Some(v.to_string()),
                    "proxy" => st.proxy = Some(v.to_string()),
                    "insecure_tls" => st.insecure_tls = matches!(v, "1" | "on" | "true" | "yes"),
                    _ => {}
                }
            }
        }
    }
    st
}

/// Нужно ли пропускать проверку сертификата TLS релея: `ZC_TLS_INSECURE=1` или `zc config --insecure-tls on`.
pub fn insecure_tls() -> bool {
    match std::env::var("ZC_TLS_INSECURE") {
        Ok(v) if !v.trim().is_empty() => matches!(v.trim(), "1" | "on" | "true" | "yes"),
        _ => load_settings().insecure_tls,
    }
}

pub fn save_settings(st: &Settings) -> Result<()> {
    std::fs::create_dir_all(dir())?;
    let path = settings_path();
    let mut f = create_private(&path)
        .with_context(|| format!("не могу записать {}", path.display()))?;
    if let Some(r) = &st.relay {
        writeln!(f, "relay={r}")?;
    }
    if let Some(t) = &st.token {
        writeln!(f, "token={t}")?;
    }
    if let Some(t) = &st.transport {
        writeln!(f, "transport={t}")?;
    }
    if st.insecure_tls {
        writeln!(f, "insecure_tls=1")?;
    }
    if let Some(p) = &st.proxy {
        writeln!(f, "proxy={p}")?;
    }
    Ok(())
}
