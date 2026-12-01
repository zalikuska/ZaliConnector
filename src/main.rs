mod authkey;
mod client;
mod config;
mod host;
mod proto;
mod punch;
mod server;
mod ssh_setup;
mod tunnel;
mod web;

use anyhow::{Context, Result};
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
        /// Включить HTTPS-вход (за nginx): `zc ssh --https` заходит на хосты по ssh от имени сервера
        #[arg(long, value_name = "АДРЕС")]
        http: Option<String>,
    },
    /// Хост: открывает шелл этой машины тем, кто знает код доступа. Без флагов — через релей по умолчанию.
    Host {
        /// Принимать прямые подключения на АДРЕС (по умолчанию 0.0.0.0:7722). Без --relay релей не используется.
        #[arg(short, long, num_args = 0..=1, default_missing_value = "0.0.0.0:7722")]
        listen: Option<String>,
        /// Релей АДРЕС[:ПОРТ] (по умолчанию — настроенный через `zc config`, иначе zc.zalikus.org)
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
        /// Не включать OpenSSH Server на Windows при старте
        #[arg(long)]
        no_ssh_setup: bool,
        /// Публичный ssh-ключ, который добавить в authorized_keys этой машины (или ZC_SSH_KEY)
        #[arg(long, env = "ZC_SSH_KEY")]
        ssh_key: Option<String>,
    },
    /// Клиент: `zc connect КОД` — через релей по умолчанию, `zc connect ХОСТ[:ПОРТ] -c КОД` — напрямую.
    Connect {
        /// КОД доступа (через релей) или ХОСТ[:ПОРТ] / КОД@ХОСТ[:ПОРТ] (напрямую)
        target: Option<String>,
        /// Другой релей АДРЕС[:ПОРТ] вместо настроенного по умолчанию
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
        /// Проброс порта вместо шелла: ЛОКАЛЬНЫЙ:ПОРТ_НА_ХОСТЕ (можно несколько), напр. -L 2222:22
        #[arg(short = 'L', long = "forward", value_name = "ЛОКАЛЬНЫЙ:УДАЛЁННЫЙ")]
        forward: Vec<String>,
    },
    /// Разрешить вход по ssh-ключу: добавляет публичный ключ в authorized_keys этой машины.
    Authorize {
        /// Публичный ключ целиком (строка из ~/.ssh/id_ed25519.pub)
        key: Option<String>,
        /// Или файл с публичным ключом (можно несколько строк)
        #[arg(short, long)]
        file: Option<String>,
    },
    /// ssh. `zc ssh пользователь@КОД` — через туннель zc (хост за NAT, ключ ставится сам);
    /// `zc ssh пользователь@хост` — обычный ssh до машины, где запускается `zc host --stdio` (нужен zc и там).
    Ssh {
        /// Путь к zc на удалённой машине (только для обычного ssh)
        #[arg(long, default_value = "zc")]
        remote_zc: String,
        /// Релей АДРЕС[:ПОРТ] (для режима с КОДом)
        #[arg(short, long)]
        relay: Option<String>,
        /// Токен релея (для режима с КОДом)
        #[arg(long, env = "ZC_RELAY_TOKEN")]
        relay_token: Option<String>,
        /// Не пробивать NAT, гнать через релей (для режима с КОДом)
        #[arg(long)]
        no_direct: bool,
        /// Подключаться через HTTPS до сервера: сервер сам заходит на хост по ssh (видит сессию целиком)
        #[arg(long)]
        https: bool,
        /// Порт sshd на хосте (для режима с КОДом)
        #[arg(long, default_value_t = 22)]
        remote_port: u16,
        /// пользователь@КОД (через zc) или пользователь@хост
        dest: String,
        /// Остальные аргументы отдаются ssh как есть (например: -p 2222 -i ~/.ssh/key)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        ssh_args: Vec<String>,
    },
    /// Настройки по умолчанию: релей и его токен (хранятся в ~/.config/zc/config).
    Config {
        /// Релей по умолчанию (иначе zc.zalikus.org)
        #[arg(long)]
        relay: Option<String>,
        /// Токен релея
        #[arg(long)]
        token: Option<String>,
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
        Cmd::Server { bind, token, no_udp, http } => {
            server::run(&bind, token, no_udp, http).await?;
            Ok(0)
        }
        Cmd::Host { listen, relay, relay_token, stdio, shell, no_direct, no_ssh_setup, ssh_key } => {
            if let (Some(k), false) = (&ssh_key, stdio) {
                match authkey::add(k) {
                    Ok((p, n)) => eprintln!("ZaliConnector: ssh-ключ {} ({})", if n > 0 { "добавлен" } else { "уже был" }, p.display()),
                    Err(e) => eprintln!("ZaliConnector: ssh-ключ не добавлен: {e:#}"),
                }
            }
            let st = config::load_settings();
            // без флагов — релей по умолчанию; `--listen` отдельно — только прямой режим
            let relay = match (&listen, &relay, stdio) {
                (None, None, false) => Some(st.relay_or_default()),
                _ => relay,
            };
            let relay_token = relay_token.or(st.token);
            if !stdio && !no_ssh_setup {
                ssh_setup::spawn();
            }
            host::run(host::Opts { listen, relay, relay_token, stdio, shell, no_direct }).await?;
            Ok(0)
        }
        Cmd::Connect { target, relay, relay_token, code, no_direct, forward } => {
            let fwd = forward.iter().map(|f| tunnel::parse_forward(f)).collect::<Result<Vec<_>>>()?;
            let mode = if fwd.is_empty() { client::Mode::Shell } else { client::Mode::Forward(fwd) };
            let st = config::load_settings();
            let is_code = |t: &str| t.starts_with("zc1-") && !t.contains('@');
            let use_relay = relay.is_some() || target.as_deref().is_none_or(is_code);
            if use_relay {
                let relay = relay.unwrap_or_else(|| st.relay_or_default());
                let token = relay_token.or(st.token);
                let secret = match code.or(target) {
                    Some(c) => Secret::parse(&c)?,
                    None => ask_code()?,
                };
                client::relay(&relay, token.as_deref(), &secret, no_direct, &mode).await
            } else {
                let mut target = target.unwrap();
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
                client::direct(&target, &secret, &mode).await
            }
        }
        Cmd::Authorize { key, file } => {
            let text = match (key, file) {
                (Some(k), None) => k,
                (None, Some(f)) => std::fs::read_to_string(&f).with_context(|| format!("не могу прочитать {f}"))?,
                (None, None) if !std::io::IsTerminal::is_terminal(&std::io::stdin()) => {
                    let mut t = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut t)?;
                    t
                }
                (None, None) => anyhow::bail!("укажите ключ: zc authorize \"ssh-ed25519 AAAA…\" или zc authorize -f ~/.ssh/id_ed25519.pub"),
                (Some(_), Some(_)) => anyhow::bail!("нужно что-то одно: ключ или --file"),
            };
            let (p, n) = authkey::add(&text)?;
            if n > 0 {
                println!("добавлено ключей: {n} → {}", p.display());
            } else {
                println!("такой ключ уже есть → {}", p.display());
            }
            Ok(0)
        }
        Cmd::Ssh { remote_zc, relay, relay_token, no_direct, https, remote_port, dest, ssh_args } => {
            let (user, host) = match dest.rsplit_once('@') {
                Some((u, h)) => (u.to_string(), h.to_string()),
                None => (String::new(), dest.clone()),
            };
            if host.starts_with("zc1-") {
                if user.is_empty() {
                    anyhow::bail!("укажите пользователя на хосте: zc ssh пользователь@{host}");
                }
                let st = config::load_settings();
                let relay = relay.unwrap_or_else(|| st.relay_or_default());
                let token = relay_token.or(st.token);
                let secret = Secret::parse(&host)?;
                if https {
                    return client::web(&user, remote_port, &host, token.as_deref(), &relay).await;
                }
                let mode = client::Mode::Ssh(tunnel::SshJob {
                    user,
                    alias: format!("zc-{}", &secret.room()[..8]),
                    // `zc ssh user@КОД -i key -- команда`: до `--` опции ssh, после — команда на хосте
                    extra: ssh_args.iter().take_while(|a| *a != "--").cloned().collect(),
                    cmd: ssh_args.iter().skip_while(|a| *a != "--").skip(1).cloned().collect(),
                    remote_port,
                });
                client::relay(&relay, token.as_deref(), &secret, no_direct, &mode).await
            } else {
                client::ssh(&dest, &ssh_args, &remote_zc).await
            }
        }
        Cmd::Config { relay, token } => {
            let mut st = config::load_settings();
            if relay.is_some() || token.is_some() {
                if relay.is_some() {
                    st.relay = relay;
                }
                if token.is_some() {
                    st.token = token;
                }
                config::save_settings(&st)?;
                println!("сохранено");
            }
            println!("релей: {}{}", st.relay_or_default(), if st.relay.is_none() { " (по умолчанию)" } else { "" });
            println!("токен: {}", if st.token.is_some() { "задан" } else { "не задан" });
            Ok(0)
        }
        Cmd::Code { new } => {
            println!("{}", config::load_or_create_secret(new)?.code());
            Ok(0)
        }
    }
}
