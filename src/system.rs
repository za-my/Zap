use std::{io, time::Instant};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    NetworkManagement::IpHelper::*,
    System::{ProcessStatus::K32EnumProcesses, Threading::*},
};

pub fn latest_release() -> Option<String> {
    use std::{os::windows::process::CommandExt, process::Command};
    let gh = std::path::PathBuf::from(std::env::var_os("ProgramFiles")?).join("GitHub CLI/gh.exe");
    let result = Command::new(gh)
        .args([
            "release",
            "list",
            "--repo",
            "github.com/za-my/Zap",
            "--exclude-drafts",
            "--limit",
            "1",
            "--json",
            "tagName",
            "--jq",
            ".[0].tagName",
        ])
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let tag = std::str::from_utf8(&result.stdout)
        .ok()?
        .trim()
        .trim_start_matches('v');
    if result.status.success() && tag.is_empty() {
        return Some(String::new());
    }
    (result.status.success()
        && tag.len() < 32
        && tag.split('.').count() == 3
        && tag.split('.').all(|part| part.parse::<u32>().is_ok()))
    .then(|| tag.to_string())
}

pub fn elevate() -> bool {
    use std::{
        os::windows::ffi::OsStrExt,
        ptr::{null, null_mut},
    };
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let path: Vec<_> = exe.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            null_mut(),
            windows_sys::core::w!("runas"),
            path.as_ptr(),
            windows_sys::core::w!("--connect"),
            null(),
            1,
        ) as isize
            > 32
    }
}

pub fn processes() -> io::Result<Vec<String>> {
    let mut ids = vec![0; 1024];
    loop {
        let mut size = 0;
        let capacity = (ids.len() * 4) as u32;
        if unsafe { K32EnumProcesses(ids.as_mut_ptr(), capacity, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if size < capacity {
            ids.truncate(size as usize / 4);
            break;
        }
        ids.resize(ids.len() * 2, 0);
    }
    let mut buf = vec![0u16; 32768];
    let mut paths = Vec::new();
    for pid in ids {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                continue;
            }
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
            CloseHandle(handle);
            if ok != 0
                && let Ok(path) = String::from_utf16(&buf[..size as usize])
                && path.to_ascii_lowercase().ends_with(".exe")
            {
                paths.push(path)
            }
        }
    }
    paths.sort_unstable();
    paths.dedup();
    paths.sort_by_cached_key(|s| s.rsplit('\\').next().unwrap().to_lowercase());
    Ok(paths)
}

pub fn adapter() -> Option<MIB_IF_ROW2> {
    let mut row = MIB_IF_ROW2::default();
    unsafe {
        if ConvertInterfaceAliasToLuid(windows_sys::core::w!("Zap"), &mut row.InterfaceLuid) != 0
            || GetIfEntry2(&mut row) != 0
            || row.OperStatus != 1
        {
            return None;
        }
    }
    Some(row)
}

#[derive(Default)]
pub struct Traffic {
    sample: Option<(Instant, [u64; 2])>,
    pub rate: Option<[u64; 2]>,
    pub total: [u64; 2],
}
impl Traffic {
    pub fn tick(&mut self) {
        // Wintun receives downloads from Xray and sends uploads to it.
        self.record(Instant::now(), adapter().map(|r| [r.InOctets, r.OutOctets]))
    }
    fn record(&mut self, now: Instant, bytes: Option<[u64; 2]>) {
        self.rate = None;
        let Some(next) = bytes else {
            self.sample = None;
            return;
        };
        if let Some((then, prev)) = self.sample.replace((now, next)) {
            let seconds = now.duration_since(then).as_secs_f64();
            if seconds > 0. && next[0] >= prev[0] && next[1] >= prev[1] {
                self.rate = Some(std::array::from_fn(|i| {
                    let diff = next[i] - prev[i];
                    self.total[i] += diff;
                    (diff as f64 / seconds) as u64
                }))
            }
        }
    }
}
#[test]
fn process_picker_and_traffic() {
    let own = std::env::current_exe().unwrap();
    assert!(
        processes()
            .unwrap()
            .iter()
            .any(|p| std::path::Path::new(p) == own)
    );
    let t = Instant::now();
    let mut meter = Traffic::default();
    meter.record(t, Some([20, 30]));
    meter.record(t + std::time::Duration::from_secs(2), Some([120, 50]));
    assert_eq!(meter.total, [100, 20]);
    assert_eq!(meter.rate, Some([50, 10]));
    meter.record(t + std::time::Duration::from_secs(3), Some([1, 1]));
    assert_eq!(meter.rate, None);
    if let Some(a) = adapter() {
        assert!(a.InterfaceIndex > 0)
    }
}
