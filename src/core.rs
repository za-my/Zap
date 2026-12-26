use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Command, Stdio},
    ptr::null,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};
use windows_sys::Win32::System::{
    Console::{AttachConsole, CTRL_BREAK_EVENT, FreeConsole, GenerateConsoleCtrlEvent},
    JobObjects::*,
    Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, WaitForSingleObject},
};

pub fn normalize(input: &str) -> Result<String> {
    let input = input.trim();
    let path = input
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(input)
        .replace('\\', "/");
    let absolute = path.contains('/');
    let parts = if absolute {
        ensure!(
            path.as_bytes()[0].is_ascii_alphabetic() && path.get(1..3) == Some(":/"),
            "Укажите полный путь с буквой диска"
        );
        &path[3..]
    } else {
        &path
    };
    ensure!(
        parts.split('/').all(|part| !part.is_empty()
            && !part.ends_with([' ', '.'])
            && !part.contains([':', '*', '?', '"', '<', '>', '|'])
            && !part.chars().any(char::is_control)),
        "Укажите имя процесса или полный путь к .exe"
    );
    let file = parts.rsplit('/').next().unwrap();
    if file.to_ascii_lowercase().ends_with(".exe") {
        ensure!(file.len() > 4, "Введите имя файла");
        // Xray compares QueryFullProcessImageName output case-sensitively.
        if absolute
            && let Ok(real) = std::fs::canonicalize(&path)
            && let Some(local) = real.to_str().and_then(|s| s.strip_prefix(r"\\?\"))
            && local.get(1..3) == Some(r":\")
        {
            return Ok(local.replace('\\', "/"));
        }
        Ok(path)
    } else {
        ensure!(!absolute && !file.contains('.'), "Ожидается файл .exe");
        Ok(format!("{path}.exe"))
    }
}

pub const DNS: [(&str, [&str; 2]); 3] = [
    ("Cloudflare", ["1.1.1.1", "1.0.0.1"]),
    ("Quad9", ["9.9.9.9", "149.112.112.112"]),
    ("Google", ["8.8.8.8", "8.8.4.4"]),
];
pub fn config(outbound: &Value, mode: u8, rules: &[String], dns: usize) -> Result<Value> {
    let (_, resolvers) = DNS.get(dns).context("DNS")?;
    ensure!(
        mode <= 2 && (mode == 0 || !rules.is_empty()),
        "Добавьте приложение в список"
    );
    ensure!(
        crate::import::supported(outbound) && outbound["tag"] == "vpn",
        "Нет сервера"
    );
    // Windows DNS Client shares lookups across apps, so always tunnel its queries.
    let mut routes = vec![json!({"type":"field","port":53,"outboundTag":"vpn"})];
    if mode != 0 {
        let processes = rules
            .iter()
            .map(|s| normalize(s))
            .collect::<Result<Vec<_>>>()?;
        routes.push(json!({"type":"field","process":processes,"outboundTag": if mode==1 {"vpn"} else {"direct"}}));
    }
    routes.push(json!({"type":"field","network":"tcp,udp","outboundTag": if mode==1 {"direct"} else {"vpn"}}));
    Ok(json!({
        "log":{"loglevel":"warning","access":"none"},
        "inbounds":[{"protocol":"tun","settings":{
            "name":"Zap","mtu":1500,
            "gateway":["10.213.72.1/30","fd8a:932c:cc75::1/126"],
            "dns":resolvers,
            "autoSystemRoutingTable":["0.0.0.0/0","::/0"],
            "autoOutboundsInterface":"auto",
            "autoSystemWfpBlockLeak":["dns","misconfigtun"]
        }}],
        "outbounds":[outbound,{"protocol":"freedom","tag":"direct"}],
        "routing":{"rules":routes}
    }))
}

#[derive(Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Action {
    Vpn,
    Direct,
    Block,
}

pub fn destination(raw: &str) -> Option<String> {
    use std::net::IpAddr;
    let input = raw.trim();
    if let Some((kind, group)) = input.split_once(':')
        && matches!(kind, "geoip" | "geosite")
    {
        return (!group.is_empty()
            && group.len() <= 80
            && group
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'))
        .then(|| input.to_ascii_lowercase());
    }
    if let Some((addr, bits)) = input.split_once('/') {
        let ip = addr.parse::<IpAddr>().ok()?;
        let bits = bits.parse::<u8>().ok()?;
        return (bits <= if ip.is_ipv4() { 32 } else { 128 }).then(|| format!("{ip}/{bits}"));
    }
    if let Ok(ip) = input.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let name = input.strip_suffix('.').unwrap_or(input);
    let name = name.strip_prefix("*.").unwrap_or(name);
    let url::Host::Domain(host) = url::Host::parse(name).ok()? else {
        return None;
    };
    (host.len() <= 253
        && !host.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        }))
    .then_some(host)
}

pub fn connection_config(
    server: &crate::import::Server,
    mode: u8,
    rules: &[String],
    dns: usize,
    provider: bool,
    destinations: &[(String, Action)],
) -> Result<Value> {
    let mut cfg = server_config(server, mode, rules, dns)?;
    let mut extra = Vec::new();
    for (address, action) in destinations {
        let target = destination(address).context("Неверный адрес")?;
        let mut rule = match action {
            Action::Vpn if !server.alternatives.is_empty() => json!({"balancerTag":"auto"}),
            Action::Vpn => json!({"outboundTag":"vpn"}),
            Action::Direct => json!({"outboundTag":"direct"}),
            Action::Block => json!({"outboundTag":"block"}),
        };
        if target.starts_with("geosite:") {
            rule["domain"] = json!([target])
        } else if target.starts_with("geoip:")
            || target.contains('/')
            || target.parse::<std::net::IpAddr>().is_ok()
        {
            rule["ip"] = json!([target])
        } else {
            rule["domain"] = json!([format!("domain:{target}")])
        }
        extra.push(rule)
    }
    if provider {
        extra.extend_from_slice(&server.routes)
    }
    if !extra.is_empty() {
        cfg["inbounds"][0]["sniffing"] =
            json!({"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true});

        if extra.iter().any(|r| r["outboundTag"] == "block") {
            cfg["outbounds"]
                .as_array_mut()
                .unwrap()
                .push(json!({"tag":"block","protocol":"blackhole"}));
        }
        let routes = cfg["routing"]["rules"].as_array_mut().unwrap();
        if mode == 1 {
            for r in &mut extra {
                r["process"] = routes[1]["process"].clone()
            }
        }
        // DNS always uses the tunnel. Explicit process exclusions precede provider rules.
        let at = if mode == 2 { 2 } else { 1 };
        routes.splice(at..at, extra);
    }
    Ok(cfg)
}

pub fn server_config(
    server: &crate::import::Server,
    mode: u8,
    rules: &[String],
    dns: usize,
) -> Result<Value> {
    let mut cfg = config(&server.outbound, mode, rules, dns)?;
    if server.alternatives.is_empty() {
        return Ok(cfg);
    }
    let mut nodes = Vec::new();
    for (i, node) in server.nodes().enumerate() {
        ensure!(crate::import::supported(node), "Нет сервера");
        let mut outbound = node.clone();
        outbound["tag"] = json!(format!("proxy-{i}"));
        nodes.push(outbound);
    }
    ensure!(server.preferred < nodes.len(), "Нет сервера");
    let (settings, interval, sampling, timeout) = if server.wl {
        (
            json!({"maxRTT":"5s","expected":1,"baselines":["500ms","1000ms"],
            "costs":[{"match":"proxy-1","value":10}]}),
            "5m",
            1,
            "7s",
        )
    } else {
        (
            json!({"maxRTT":"1500ms","expected":nodes.len().min(7),
            "baselines":["200ms","500ms"]}),
            "2m",
            3,
            "3s",
        )
    };
    nodes.push(cfg["outbounds"][1].take());
    cfg["outbounds"] = Value::Array(nodes);
    for rule in cfg["routing"]["rules"].as_array_mut().unwrap() {
        if rule["outboundTag"] == "vpn" {
            rule.as_object_mut().unwrap().remove("outboundTag");
            rule["balancerTag"] = json!("auto");
        }
    }
    cfg["routing"]["balancers"] = json!([{
        "tag":"auto","selector":["proxy-"],"fallbackTag":format!("proxy-{}",server.preferred),
        "strategy":{"type":"leastLoad","settings":settings}
    }]);
    cfg["burstObservatory"] = json!({
        "subjectSelector":["proxy-"],
        "pingConfig":{"destination":"https://www.gstatic.com/generate_204",
            "interval":interval,"sampling":sampling,"timeout":timeout}
    });
    Ok(cfg)
}

// Resolve before TUN changes Windows DNS. Otherwise resolving the VLESS
// endpoint itself can require a working connection to that same endpoint.
pub fn prepare(config: &mut Value) -> Result<()> {
    if config["routing"]["balancers"].is_null() {
        return resolve_node(&mut config["outbounds"][0]);
    }
    // Only drop failed members from the temporary connection, never the saved profile.
    let fallback = config["routing"]["balancers"][0]["fallbackTag"].clone();
    let nodes = config["outbounds"].as_array_mut().context("Нет сервера")?;
    nodes.retain_mut(|node| !crate::import::supported(node) || resolve_node(node).is_ok());
    let first = nodes
        .iter()
        .find(|node| crate::import::supported(node))
        .context("Не удалось определить IP сервера до подключения")?;
    let replacement = first["tag"].clone();
    let missing = !nodes.iter().any(|node| node["tag"] == fallback);
    let count = nodes
        .iter()
        .filter(|node| crate::import::supported(node))
        .count();
    let balance = &mut config["routing"]["balancers"][0];
    if missing {
        balance["fallbackTag"] = replacement;
    }
    if let Some(expected) = balance.pointer_mut("/strategy/settings/expected")
        && expected.as_u64().is_some_and(|n| n > count as u64)
    {
        *expected = json!(count);
    }
    Ok(())
}

fn resolve_node(node: &mut Value) -> Result<()> {
    use std::net::{IpAddr, ToSocketAddrs};
    let host = node["settings"]["address"]
        .as_str()
        .context("Нет адреса сервера")?
        .to_owned();
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let ip = (host.as_str(), 0)
        .to_socket_addrs()
        .context("Не удалось определить IP сервера до подключения")?
        .map(|s| s.ip())
        .min_by_key(IpAddr::is_ipv6)
        .context("DNS не вернул адрес сервера")?;
    let stream = &mut node["streamSettings"];
    let mut defaults = Vec::new();
    match stream["security"].as_str() {
        Some("tls") => defaults.push(("tlsSettings", "serverName")),
        Some("reality") => defaults.push(("realitySettings", "serverName")),
        _ => {}
    }
    match stream["network"].as_str() {
        Some("xhttp") => defaults.push(("xhttpSettings", "host")),
        Some("ws") => defaults.push(("wsSettings", "host")),
        Some("grpc") => defaults.push(("grpcSettings", "authority")),
        _ => {}
    }
    for (group, key) in defaults {
        if stream[group][key].as_str().unwrap_or_default().is_empty() {
            stream[group][key] = json!(host);
        }
    }
    node["settings"]["address"] = json!(ip.to_string());
    Ok(())
}

pub struct Session {
    child: Child,
    _job: OwnedHandle,
    reason: Arc<Mutex<&'static str>>,
}

// Only retain fixed categories. Raw logs can contain destinations and credentials.
fn category(line: &str) -> Option<&'static str> {
    if line.contains("panic:") || line.contains("fatal error:") {
        Some("panic")
    } else if line.contains("Failed to start") {
        Some("startup")
    } else if line.contains("Access is denied") {
        Some("access denied")
    } else if line.contains("[Error]") && line.to_ascii_lowercase().contains("wintun") {
        Some("Wintun")
    } else {
        None
    }
}

fn drain(
    pipe: impl std::io::Read + Send + 'static,
    reason: Arc<Mutex<&'static str>>,
    ready: Option<mpsc::Sender<()>>,
) -> std::io::Result<()> {
    thread::Builder::new().spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut buf = Vec::new();
        while let Ok(1..) = reader.read_until(b'\n', &mut buf) {
            let line = String::from_utf8_lossy(&buf);
            if let Some(kind) = category(&line) {
                *reason.lock().unwrap() = kind;
            }
            if let Some(tx) = &ready
                && line.contains("[Warning] core: Xray ")
                && line.trim_end().ends_with(" started")
            {
                let _ = tx.send(());
            }
            buf.clear();
        }
    })?;
    Ok(())
}

impl Session {
    pub fn switch(
        old: Option<Self>,
        previous: Option<Value>,
        next: Value,
    ) -> (Option<Self>, Result<Value>) {
        let mut prepared = next;
        if let Err(e) = prepare(&mut prepared) {
            return (old, Err(e));
        }
        drop(old);
        match Self::start(&prepared) {
            Ok(child) => (Some(child), Ok(prepared)),
            Err(e) => (
                previous.as_ref().and_then(|cfg| Self::start(cfg).ok()),
                Err(e),
            ),
        }
    }
    #[cfg(test)]
    pub fn interrupt_test_child(&mut self) -> std::io::Result<()> {
        self.child.kill()?;
        self.child.wait()?;
        Ok(())
    }
    pub fn start(config: &Value) -> Result<Self> {
        let mut config = config.clone();
        if config["inbounds"][0]["protocol"] == "tun" {
            prepare(&mut config)?;
        }
        let exe = if cfg!(test) {
            std::fs::canonicalize("dist/xray.exe")?
        } else {
            std::env::current_exe()?.with_file_name("xray.exe")
        };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // The non-inherited job handle ties Xray's lifetime to Zap even on a GUI crash.
        let job = unsafe {
            let handle = CreateJobObjectW(null(), null());
            if handle.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            let job = OwnedHandle::from_raw_handle(handle);
            if SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of_val(&limits) as u32,
            ) == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            job
        };
        let mut child = Command::new(&exe)
            .current_dir(exe.parent().unwrap())
            .args(["run", "-config", "stdin:"])
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Не удалось запустить xray.exe")?;
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
            let error = std::io::Error::last_os_error();
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
        let reason = Arc::new(Mutex::new(""));
        let mut session = Self {
            child,
            _job: job,
            reason: reason.clone(),
        };
        let stdout = session.child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        drain(stdout, reason.clone(), Some(tx))?;
        drain(session.child.stderr.take().unwrap(), reason, None)?;
        session
            .child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&config)?)?;
        rx.recv_timeout(Duration::from_secs(15))
            .context("Xray не запустился. Проверьте права администратора и wintun.dll")?;
        Ok(session)
    }
    pub fn exit(&mut self) -> std::io::Result<Option<String>> {
        Ok(self.child.try_wait()?.map(|s| {
            format!(
                "Xray 0x{:08X} {}",
                s.code().unwrap_or(-1) as u32,
                *self.reason.lock().unwrap()
            )
            .trim_end()
            .to_owned()
        }))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        // Signal just our child group so Xray can undo adapter changes before job closure.
        unsafe {
            let id = self.child.id();
            if AttachConsole(id) != 0 {
                if GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, id) != 0 {
                    WaitForSingleObject(self.child.as_raw_handle(), 2000);
                }
                FreeConsole();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unexpected_exit_is_reported() {
        let cfg = json!({"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"protocol":"freedom"}]});
        let mut child = Session::start(&cfg).unwrap();
        assert_eq!(child.exit().unwrap(), None);
        child.interrupt_test_child().unwrap();
        assert!(child.exit().unwrap().unwrap().starts_with("Xray 0x"));
        let mut replacement = Session::start(&cfg).unwrap();
        assert!(replacement.exit().unwrap().is_none());
    }
    #[test]
    fn tun_bootstrap_preserves_transport_names() {
        for (security, group, sni) in [
            ("tls", "tlsSettings", ""),
            ("reality", "realitySettings", "front.example"),
        ] {
            let node = json!({"protocol":"vless","tag":"vpn","settings":{"address":"localhost"},
                "streamSettings":{"security":security,"network":"ws",(group):{"serverName":sni}}});
            let mut c = config(&node, 0, &[], 0).unwrap();
            prepare(&mut c).unwrap();
            let out = &c["outbounds"][0];
            assert!(
                out["settings"]["address"]
                    .as_str()
                    .unwrap()
                    .parse::<std::net::IpAddr>()
                    .unwrap()
                    .is_loopback()
            );
            assert_eq!(
                out["streamSettings"][group]["serverName"],
                if sni.is_empty() { "localhost" } else { sni }
            );
            assert_eq!(out["streamSettings"]["wsSettings"]["host"], "localhost");
            assert_eq!(node["settings"]["address"], "localhost");
        }
    }
    #[test]
    fn exact_process_rules() {
        assert_eq!(normalize("firefox").unwrap(), "firefox.exe");
        assert_eq!(
            normalize(r#""C:\My Apps\Тест.exe""#).unwrap(),
            "C:/My Apps/Тест.exe"
        );
        for bad in [
            "",
            "*.exe",
            "self/",
            "dir/app.exe",
            "D:/a/../b.exe",
            "C:/tmp/",
            ".exe",
            "a.cmd",
        ] {
            assert!(normalize(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bundled_xray_accepts_all_modes() {
        let server = json!({
            "protocol":"vless", "tag":"vpn",
            "settings":{"address":"example.org","port":443,"id":"12345678-1234-1234-1234-123456789012","encryption":"none"},
            "streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.org"}}
        });
        for mode in 0..=2 {
            let config = config(
                &server,
                mode,
                &["foo.exe".into(), "C:/Apps/bar.exe".into()],
                mode as usize,
            )
            .unwrap();
            let mut child = Command::new("dist/xray.exe")
                .args(["run", "-test", "-config", "stdin:"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&config).unwrap())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }

    #[test]
    fn bundled_geo_rules() {
        let node = crate::import::parse(
            "vless://12345678-1234-1234-1234-123456789abc@example.org:443?security=tls",
        )
        .unwrap()
        .remove(0);
        let config = connection_config(
            &node,
            2,
            &["app.exe".into()],
            0,
            false,
            &[
                ("geoip:RU".into(), Action::Direct),
                ("geosite:category-ru".into(), Action::Block),
            ],
        )
        .unwrap();
        let routes = &config["routing"]["rules"];
        assert_eq!(routes[2]["ip"][0], "geoip:ru");
        assert_eq!(routes[3]["domain"][0], "geosite:category-ru");
        assert!(destination("geoip:ext:file").is_none());
        assert!(destination("geosite:../foo").is_none());
        let mut child = Command::new("dist/xray.exe")
            .args(["run", "-test", "-config", "stdin:"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&config).unwrap())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
    #[test]
    fn groups_keep_direct_routes_and_survive_a_failed_member() {
        let node = json!({"protocol":"vless","tag":"vpn","settings":{"address":"localhost"},
            "streamSettings":{"network":"xhttp","security":"tls"}});
        for wl in [false, true] {
            let server = crate::import::Server {
                routes: Vec::new(),
                name: "Auto".into(),
                outbound: node.clone(),
                alternatives: vec![node.clone()],
                preferred: 1,
                wl,
            };
            for mode in [1, 2] {
                let mut cfg = server_config(&server, mode, &["foo.exe".into()], 0).unwrap();
                let rules = &cfg["routing"]["rules"];
                for i in [0, mode as usize] {
                    assert_eq!(rules[i]["balancerTag"], "auto");
                    assert!(rules[i]["outboundTag"].is_null());
                }
                assert_eq!(rules[3 - mode as usize]["outboundTag"], "direct");
                assert_eq!(cfg["routing"]["balancers"][0]["fallbackTag"], "proxy-1");
                cfg["outbounds"][1]["settings"]["address"] = Value::Null;
                prepare(&mut cfg).unwrap();
                assert_eq!(cfg["routing"]["balancers"][0]["fallbackTag"], "proxy-0");
                assert_eq!(
                    cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["host"],
                    "localhost"
                );
                let before = cfg.clone();
                prepare(&mut cfg).unwrap();
                assert_eq!(cfg, before);
                cfg["outbounds"][0]["settings"]["address"] = Value::Null;
                assert!(prepare(&mut cfg).is_err());
            }
        }
    }

    #[test]
    fn split_modes() {
        let server = json!({"protocol":"vless","tag":"vpn"});
        assert!(config(&server, 1, &[], 0).is_err());
        let all = config(&server, 0, &[], 0).unwrap();
        assert_eq!(all["routing"]["rules"][1]["outboundTag"], "vpn");
        for (mode, hit, miss) in [(1, "vpn", "direct"), (2, "direct", "vpn")] {
            let c = config(
                &server,
                mode,
                &["foo.exe".into(), r"C:\app\bar.exe".into()],
                0,
            )
            .unwrap();
            let r = &c["routing"]["rules"];
            assert_eq!(r[1]["process"], json!(["foo.exe", "C:/app/bar.exe"]));
            assert_eq!(r[1]["outboundTag"], hit);
            assert_eq!(r[2]["outboundTag"], miss);
        }
    }
}
