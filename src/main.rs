mod client;
mod config;
mod host;
mod proto;
mod punch;
mod server;

use anyhow::{bail, Result};
use clap::Parser;
use proto::Secret;
use std::io::Write;

/// ZaliConnector (zc) — прямой терминальный доступ к другому компьютеру (напрямую, через релей или по ssh).
///
/// Три роли: `zc server` (релей), `zc host` (машина, к которой подключаются),
/// `zc connect` / `zc ssh` (клиент).
#[derive(Parser)]
#[command(name = "zc", version)]
enum Cmd {
    /// Релей-сервер: помогает соединиться, когда хост за NAT. Трафик он прочитать не может.
    Server {
        /// Адрес для прослушивания
        #[arg(short, long, default_value = "0.0.0.0:7777")]
        bind: String,
        /// Требовать токен от хостов и клиентов
        #[arg(long, env = "ZC_RELAY_TOKEN")]
        token: Option<String>,
        /// Не отвечать на UDP-запросы внешнего адреса (прямые соединения через NAT не заработают)
        #[arg(long)]
        no_udp: bool,
    },
    /// Хост: открывает шелл этой машины тем, кто знает код доступа.
    Host {
        /// Принимать прямые подключения (по умолчанию 0.0.0.0:7722, если не задан --relay)
        #[arg(short, long, num_args = 0..=1, default_missing_value = "0.0.0.0:7722")]
        listen: Option<String>,
        /// Подключиться к релею, чтобы клиенты нашли этот хост без проброса портов
        #[arg(short, long)]
        relay: Option<String>,
        /// Токен релея
        #[arg(long, env = "ZC_RELAY_TOKEN")]
        relay_token: Option<String>,
        /// Обслужить одну сессию через stdin/stdout (используется `zc ssh`)
        #[arg(long)]
        stdio: bool,
        /// Какой шелл запускать (по умолчанию — шелл пользователя)
        #[arg(long)]
        shell: Option<String>,
        /// Через релей не пытаться пробить NAT, всегда гнать трафик через релей
        #[arg(long)]
        no_direct: bool,
    },
    /// Клиент: подключиться к хосту напрямую (ХОСТ[:ПОРТ]) или через релей (--relay).
    Connect {
        /// Прямой режим: ХОСТ[:ПОРТ] или КОД@ХОСТ[:ПОРТ]. С --relay: код доступа.
        target: Option<String>,
        /// Подключаться через релей АДРЕС[:ПОРТ]
        #[arg(short, long)]
        relay: Option<String>,
        /// Токен релея
        #[arg(long, env = "ZC_RELAY_TOKEN")]
        relay_token: Option<String>,
        /// Код доступа хоста (zc1-...). Можно через ZC_CODE; иначе спросит.
        #[arg(short, long, env = "ZC_CODE")]
        code: Option<String>,
        /// Через релей не пытаться пробить NAT, всегда гнать трафик через релей
        #[arg(long)]
        no_direct: bool,
    },
    /// Клиент через ssh: запускает `zc host --stdio` на удалённой машине (нужен zc и там).
    Ssh {
        /// Путь к zc на удалённой машине
        #[arg(long, default_value = "zc")]
        remote_zc: String,
        /// пользователь@хост
        dest: String,
        /// Остальные аргументы отдаются ssh как есть (например: -p 2222 -i ~/.ssh/key)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        ssh_args: Vec<String>,
    },
    /// Показать код доступа этого хоста (или создать новый с --new).
    Code {
        #[arg(long)]
        new: bool,
    },
}

fn ask_code() -> Result<Secret> {
    eprint!("Код доступа: ");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Secret::parse(&s)
}

#[tokio::main]
async fn main() {
    let code = match real_main().await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("zc: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

async fn real_main() -> Result<i32> {
    match Cmd::parse() {
        Cmd::Server { bind, token, no_udp } => {
            server::run(&bind, token, no_udp).await?;
            Ok(0)
        }
        Cmd::Host { listen, relay, relay_token, stdio, shell, no_direct } => {
            let listen = match (&listen, &relay, stdio) {
                (None, None, false) => Some("0.0.0.0:7722".to_string()),
                _ => listen,
            };
            host::run(host::Opts { listen, relay, relay_token, stdio, shell, no_direct }).await?;
            Ok(0)
        }
        Cmd::Connect { target, relay, relay_token, code, no_direct } => {
            if let Some(relay) = relay {
                let secret = match code.or(target) {
                    Some(c) => Secret::parse(&c)?,
                    None => ask_code()?,
                };
                client::relay(&relay, relay_token.as_deref(), &secret, no_direct).await
            } else {
                let Some(mut target) = target else {
                    bail!("укажите хост: zc connect ХОСТ[:ПОРТ] -c КОД   (или --relay, или zc ssh)");
                };
                let mut code = code;
                if let Some((c, addr)) = target.clone().split_once('@') {
                    if c.starts_with("zc1-") {
                        code = Some(c.to_string());
                        target = addr.to_string();
                    }
                }
                let secret = match code {
                    Some(c) => Secret::parse(&c)?,
                    None => ask_code()?,
                };
                client::direct(&target, &secret).await
            }
        }
        Cmd::Ssh { remote_zc, dest, ssh_args } => client::ssh(&dest, &ssh_args, &remote_zc).await,
        Cmd::Code { new } => {
            println!("{}", config::load_or_create_secret(new)?.code());
            Ok(0)
        }
    }
}
