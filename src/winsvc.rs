//! Общее для `zc service` на Windows и лаунчера `zcw.exe`: имена файлов, задача Планировщика,
//! файл аргументов. Здесь только чистые функции: тесты идут на любой ОС.

// zc и zcw используют разные части, а вне Windows — только тесты.
#![allow(dead_code)]

/// Имя задачи в Планировщике (совпадает с прежней ручной инструкцией: установка её заменяет).
pub const TASK_NAME: &str = "zc-host";
/// Лаунчер без окна консоли, лежит рядом с zc.exe.
pub const LAUNCHER: &str = "zcw.exe";
/// Файлы в `%LOCALAPPDATA%\zc`: аргументы `zc host`, лог (в нём код доступа) и PID хоста.
pub const ARGS_FILE: &str = "service.args";
pub const LOG_FILE: &str = "zc-host.log";
pub const PID_FILE: &str = "zc-host.pid";
/// Флаг CreateProcess: консольный процесс без окна.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Аргументы по одному в строке.
pub fn format_args_file(args: &[String]) -> Option<String> {
    if args.iter().any(|a| a.contains(['\r', '\n'])) {
        return None;
    }
    Some(args.iter().map(|a| format!("{a}\n")).collect())
}

pub fn parse_args_file(s: &str) -> Vec<String> {
    s.lines().map(str::to_string).collect()
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Задача: при входе пользователя, без ограничения по времени и от батареи, одна копия.
pub fn task_xml(user: &str, launcher: &str, elevated: bool) -> String {
    let user = xml(user);
    let launcher = xml(launcher);
    let level = if elevated { "HighestAvailable" } else { "LeastPrivilege" };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>ZaliConnector: zc host</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>{level}</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{launcher}</Command>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// schtasks читает XML в UTF-16LE с BOM: так не портятся русские имена и пути.
pub fn utf16le_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    out.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_file_round_trip() {
        let a = vec!["--listen".to_string(), "0.0.0.0:7722".to_string(), "C:\\my dir\\sh.exe".to_string()];
        assert_eq!(parse_args_file(&format_args_file(&a).unwrap()), a);
        assert!(format_args_file(&["a\nb".to_string()]).is_none());
        assert!(parse_args_file("").is_empty());
    }

    #[test]
    fn task_runs_at_logon_without_limits() {
        let x = task_xml("PC\\Иван & Co", "C:\\a b\\zcw.exe", false);
        assert!(x.contains("<LogonTrigger>"));
        assert!(x.contains("<UserId>PC\\Иван &amp; Co</UserId>"));
        assert!(x.contains("<Command>C:\\a b\\zcw.exe</Command>"));
        assert!(x.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(x.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(task_xml("u", "z", true).contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert_eq!(&utf16le_bom("A")[..], [0xFF, 0xFE, b'A', 0]);
    }
}
