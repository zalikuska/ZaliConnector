//! `zcw.exe` — запуск `zc host` на Windows без окна консоли (его запускает Планировщик).
//! Держит хост запущенным, пишет его вывод в лог. Сборка под GUI-подсистему: окна нет вовсе.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
#[path = "../winsvc.rs"]
mod winsvc;

#[cfg(windows)]
fn main() {
    use std::fs;
    use std::io::Write;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use windows_sys::Win32::System::JobObjects::*;

    let Some(data) = std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("zc")) else {
        return;
    };
    let Ok(me) = std::env::current_exe() else { return };
    let zc = me.with_file_name("zc.exe");
    let _ = fs::create_dir_all(&data);
    let log_path = data.join(winsvc::LOG_FILE);

    // Job с kill-on-close: при остановке задачи хост и его шеллы не остаются сиротами.
    // SAFETY: структура из нулей допустима, размер передаётся верный.
    let job = unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        );
        job
    };

    loop {
        // лог не растёт бесконечно
        if fs::metadata(&log_path).is_ok_and(|m| m.len() > 1 << 20) {
            let _ = fs::remove_file(&log_path);
        }
        let Ok(mut log) = fs::OpenOptions::new().create(true).append(true).open(&log_path) else {
            return;
        };
        // аргументы читаются перед каждым запуском: `zc service install` меняет их на ходу
        let args = winsvc::parse_args_file(&fs::read_to_string(data.join(winsvc::ARGS_FILE)).unwrap_or_default());
        let spawned = log.try_clone().and_then(|out| {
            Command::new(&zc)
                .arg("host")
                .args(&args)
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(log.try_clone()?)
                .creation_flags(winsvc::CREATE_NO_WINDOW)
                .spawn()
        });
        match spawned {
            Ok(mut child) => {
                // SAFETY: оба хэндла живы на время вызова.
                if unsafe { AssignProcessToJobObject(job, child.as_raw_handle().cast()) } == 0 {
                    let e = std::io::Error::last_os_error();
                    let _ = writeln!(log, "[zcw] хост не добавлен в job (может пережить остановку): {e}");
                }
                let _ = fs::write(data.join(winsvc::PID_FILE), child.id().to_string());
                let status = child.wait();
                let _ = fs::remove_file(data.join(winsvc::PID_FILE));
                let _ = writeln!(log, "[zcw] zc host завершился: {status:?}; перезапуск через 10 с");
            }
            Err(e) => {
                let _ = writeln!(log, "[zcw] не могу запустить {}: {e}", zc.display());
            }
        }
        std::thread::sleep(Duration::from_secs(10));
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("zcw нужен только на Windows");
}
