//! Manual, independent Windows service. Only reads the admin-owned snapshot next to its exe.
use crate::{Profile, core, guard, storage, system};
use anyhow::{Result, ensure};
use std::{
    fs,
    io::Write,
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};
use windows_sys::{
    Win32::System::{Services::*, Threading::CREATE_NO_WINDOW},
    core::w,
};

static STOP: AtomicBool = AtomicBool::new(false);
const NAME: *const u16 = w!("ZapTunnel");

pub fn snapshot() -> Result<()> {
    ensure!(unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 });
    let exe = std::env::current_exe()?;
    let dir = std::path::PathBuf::from(
        std::env::var_os("ProgramFiles").ok_or_else(|| anyhow::anyhow!("ProgramFiles"))?,
    )
    .join("ZapTunnel");
    ensure!(exe.parent() == Some(dir.as_path()));
    let p = Profile::load()?;
    ensure!(p.servers.iter().all(|s| s.valid_for_service()));
    let config = p.connection(p.selected)?;
    let mut test = Command::new(exe.with_file_name("xray.exe"))
        .args(["run", "-test", "-config", "stdin:"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    test.stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&config)?)?;
    ensure!(test.wait()?.success());
    let bytes = storage::machine(&serde_json::to_vec(&(config, p.network.kill_switch))?, true)?;
    let tmp = exe.with_file_name("tunnel.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, exe.with_file_name("tunnel.bin"))?;
    Ok(())
}

pub fn dispatch() {
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: NAME.cast_mut(),
            lpServiceProc: Some(run),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe {
        StartServiceCtrlDispatcherW(table.as_ptr());
    }
}
unsafe extern "system" fn control(code: u32) {
    if matches!(code, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN) {
        STOP.store(true, Ordering::Release)
    }
}
unsafe extern "system" fn run(_: u32, _: *mut *mut u16) {
    let h = unsafe { RegisterServiceCtrlHandlerW(NAME, Some(control)) };
    if h.is_null() {
        return;
    }
    let report = |state, code| {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: code,
            dwWaitHint: if state == SERVICE_START_PENDING {
                30000
            } else {
                0
            },
            ..Default::default()
        };
        unsafe { SetServiceStatus(h, &status) != 0 }
    };
    report(SERVICE_START_PENDING, 0);
    let result = serve(|| report(SERVICE_RUNNING, 0));
    report(SERVICE_STOPPED, if result.is_err() { 1067 } else { 0 });
}
fn serve(ready: impl FnOnce() -> bool) -> Result<()> {
    ensure!(system::adapter().is_none());
    let bytes = fs::read(std::env::current_exe()?.with_file_name("tunnel.bin"))?;
    let (mut cfg, lock): (serde_json::Value, bool) =
        serde_json::from_slice(&storage::machine(&bytes, false)?)?;
    core::prepare(&mut cfg)?;
    let session = core::Session::start(&cfg)?;
    supervise(&cfg, session, lock, ready)
}

fn supervise(
    cfg: &serde_json::Value,
    mut session: core::Session,
    lock: bool,
    ready: impl FnOnce() -> bool,
) -> Result<()> {
    let mut protection = lock.then(guard::protect).transpose()?;
    ensure!(ready());
    while !STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(500));
        if session.exit()?.is_some() {
            // The previous filter remains in place until the replacement TUN is ready.
            while !STOP.load(Ordering::Acquire) {
                for _ in 0..10 {
                    if STOP.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                if let Ok(next) = core::Session::start(cfg) {
                    if lock {
                        let Ok(g) = guard::protect() else { continue };
                        protection = Some(g)
                    }
                    session = next;
                    break;
                }
            }
        }
    }
    drop(session);
    drop(protection);
    Ok(())
}
#[test]
#[ignore = "Exercises the five-second service retry on loopback without registering a service"]
fn local_service_recovery() -> Result<()> {
    use std::{
        io::Read,
        net::{TcpListener, TcpStream},
        time::Instant,
    };
    let address = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let cfg = serde_json::json!({
        "inbounds":[{"listen":"127.0.0.1","port":address.port(),"protocol":"socks","settings":{"auth":"noauth"}}],
        "outbounds":[{"protocol":"blackhole"}]
    });
    let handshake = || -> std::io::Result<[u8; 2]> {
        let mut socket = TcpStream::connect_timeout(&address, Duration::from_millis(150))?;
        socket.set_read_timeout(Some(Duration::from_secs(1)))?;
        socket.write_all(&[5, 1, 0])?;
        let mut response = [0; 2];
        socket.read_exact(&mut response)?;
        Ok(response)
    };
    let mut session = core::Session::start(&cfg)?;
    assert_eq!(handshake()?, [5, 0]);
    session.interrupt_test_child()?;
    assert!(handshake().is_err());
    let worker = thread::spawn(move || supervise(&cfg, session, false, || true));
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut recovered = false;
    while !worker.is_finished() && Instant::now() < deadline {
        if matches!(handshake(), Ok([5, 0])) {
            recovered = true;
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    STOP.store(true, Ordering::Release);
    let result = worker.join().unwrap();
    STOP.store(false, Ordering::Release);
    result?;
    assert!(recovered, "Xray did not recover");
    assert!(handshake().is_err());
    Ok(())
}

#[test]
fn service_snapshot_roundtrip() {
    let plain = b"test snapshot";
    let encrypted = storage::machine(plain, true).unwrap();
    assert_ne!(encrypted, plain);
    assert_eq!(storage::machine(&encrypted, false).unwrap(), plain);
}
