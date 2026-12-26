use super::{core, import};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[test]
#[ignore = "Real profile, loopback SOCKS only"]
fn saved_server() -> anyhow::Result<()> {
    run_probes(false)
}

#[test]
#[ignore = "Admin, temporary TUN for one IPv4 only"]
fn scoped_tun() -> anyhow::Result<()> {
    run_probes(true)
}

fn run_probes(tun: bool) -> anyhow::Result<()> {
    use anyhow::ensure;
    use std::net::ToSocketAddrs;
    use std::{fs, net::Ipv4Addr, path::Path, thread, time::Duration};
    let dest = ("checkip.amazonaws.com", 443)
        .to_socket_addrs()?
        .find(|s| s.is_ipv4())
        .unwrap()
        .ip();
    let root = std::env::current_dir()?.join(format!("target/probes-{}", std::process::id()));
    fs::create_dir(&root)?;
    let mut log = fs::File::create_new(root.join("report.txt"))?;
    macro_rules! record { ($($arg:tt)*) => {{writeln!(log,$($arg)*)?;log.flush()?;}} }
    let data = super::Profile::load()?;
    let curl =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/curl.exe");
    let probe = |exe: &Path, proxy: Option<u16>| -> Option<Ipv4Addr> {
        let mut cmd = Command::new(exe);
        cmd.creation_flags(CREATE_NO_WINDOW).args([
            "-q",
            "-4",
            "-fsS",
            "--max-time",
            "7",
            "--noproxy",
            "",
        ]);
        cmd.arg("--proxy").arg(
            proxy
                .map(|p| format!("socks5://127.0.0.1:{p}"))
                .unwrap_or_default(),
        );
        let result = cmd
            .args([
                "--resolve",
                &format!("checkip.amazonaws.com:443:{dest}"),
                "https://checkip.amazonaws.com/",
            ])
            .output()
            .ok()?;
        if !result.status.success() {
            return None;
        }
        String::from_utf8(result.stdout).ok()?.trim().parse().ok()
    };
    let admin = unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0;
    record!(
        "admin={admin} profile={} selected={}",
        data.servers.len(),
        data.selected
    );
    ensure!(!tun || admin);
    if tun {
        unsafe {
            windows_sys::Win32::System::Console::FreeConsole();
        }
    }
    let baseline = probe(&curl, None);
    record!("baseline={}", baseline.is_some());
    ensure!(baseline.is_some(), "baseline unavailable");
    let via_proxy = |mut config: serde_json::Value| -> anyhow::Result<Option<Ipv4Addr>> {
        let port = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        config["inbounds"] = serde_json::json!([{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth"}}]);
        if tun {
            config["outbounds"][0]["streamSettings"]["sockopt"]["interface"] =
                serde_json::json!("Ethernet");
        }
        let _session = core::Session::start(&config)?;
        Ok(probe(&curl, Some(port)))
    };
    let direct = if tun {
        via_proxy(
            serde_json::json!({"log":{"loglevel":"warning"},"outbounds":[{"protocol":"freedom"}]}),
        )?
    } else {
        baseline
    };
    record!("direct={}", direct.is_some());
    ensure!(direct.is_some());
    let mut chosen = None;
    for i in std::iter::once(data.selected)
        .chain((0..data.servers.len()).filter(|i| *i != data.selected))
        .take(4)
    {
        let server = &data.servers[i];
        let mut config = core::server_config(server, 0, &[], 0)?;
        core::prepare(&mut config)?;
        let vpn = via_proxy(config)?;
        record!(
            "server={i} HTTPS={} distinct={}",
            vpn.is_some(),
            vpn.is_some() && vpn != direct
        );
        if vpn.is_some() && (!tun || vpn != direct) {
            chosen = Some((server, vpn));
            break;
        }
    }
    let (server, vpn) = chosen.ok_or_else(|| anyhow::anyhow!("no distinct exit"))?;
    if !tun {
        return Ok(());
    }
    let a = root.join("A/ZapProbe.exe");
    let b = root.join("B/ZapProbe.exe");
    for file in [&a, &b] {
        fs::create_dir(file.parent().unwrap())?;
        fs::copy(&curl, file)?;
    }
    let mut pass = true;
    for (mode, rule, expect) in [
        (0, "", [true, true, true]),
        (1, "ZapProbe.exe", [true, true, false]),
        (1, a.to_str().unwrap(), [true, false, false]),
        (2, b.to_str().unwrap(), [true, false, true]),
        (2, "ZapProbe.exe", [false, false, true]),
    ] {
        let kind = if mode == 0 {
            "all"
        } else if rule.contains('\\') {
            "path"
        } else {
            "name"
        };
        record!("starting {mode} {kind}");
        let mut config = core::server_config(server, mode, &[rule.to_string()], 0)?;
        config["inbounds"][0]["settings"] = serde_json::json!({
            "name":"ZapCheck","mtu":1500,"gateway":["10.213.72.1/30"],
            "autoSystemRoutingTable":[format!("{dest}/32")],"autoOutboundsInterface":"Ethernet"
        });
        let mut session = match core::Session::start(&config) {
            Ok(s) => s,
            Err(e) => {
                record!("start error {e}");
                return Err(e);
            }
        };
        thread::sleep(Duration::from_millis(1200));
        let routes = Command::new(curl.with_file_name("route.exe"))
            .creation_flags(CREATE_NO_WINDOW)
            .args(["print", "-4"])
            .output()?;
        let routed = String::from_utf8_lossy(&routes.stdout).lines().any(|s| {
            s.contains("10.213.72.1")
                && s.contains(&dest.to_string())
                && s.contains("255.255.255.255")
        });
        let ips = thread::scope(|scope| {
            [&a, &b, &curl]
                .map(|p| scope.spawn(|| probe(p, None)))
                .map(|h| h.join().unwrap())
        });
        let classify = |ip: Option<Ipv4Addr>| {
            if ip == vpn {
                "VPN"
            } else if ip == direct {
                "direct"
            } else if ip.is_none() {
                "failed"
            } else {
                "other"
            }
        };
        let ok = ips == expect.map(|v| if v { vpn } else { direct })
            && session.exit()?.is_none()
            && routed;
        record!(
            "route={routed} A B control={:?} match={ok}",
            ips.map(classify)
        );
        drop(session);
        thread::sleep(Duration::from_secs(1));
        pass &= ok;
        if !routed || ips.iter().all(Option::is_none) {
            break;
        }
    }
    let restored = probe(&curl, None) == baseline;
    record!("restored={restored} PASS={}", pass && restored);
    ensure!(pass && restored);
    Ok(())
}

#[test]
#[ignore = "Requires ZAP_SUB and network"]
fn subscription() {
    let list = import::fetch(
        &std::env::var("ZAP_SUB").unwrap_or_else(|_| super::Profile::load().unwrap().url),
    )
    .unwrap();
    println!(
        "groups={} wl={}",
        list.iter().filter(|s| !s.alternatives.is_empty()).count(),
        list.iter().filter(|s| s.wl).count()
    );
    println!(
        "{} total, {} Hysteria 2",
        list.len(),
        list.iter().filter(|s| s.hysteria()).count()
    );
    println!(
        "{} Shadowsocks",
        list.iter()
            .filter(|s| s.outbound["protocol"] == "shadowsocks")
            .count()
    );
    for (i, server) in list.iter().enumerate() {
        assert!(server.valid_for_service(), "service snapshot {i}");
        let c = core::connection_config(
            server,
            (i % 3) as u8,
            &["firefox.exe".into(), r"C:\Apps\Chat.exe".into()],
            0,
            true,
            &[
                ("example.org".into(), core::Action::Vpn),
                ("192.0.2.0/24".into(), core::Action::Block),
                ("2001:db8::1".into(), core::Action::Direct),
            ],
        )
        .unwrap();
        let mut resolved = c.clone();
        if core::prepare(&mut resolved).is_err() {
            println!("DNS unavailable for index {i}")
        } else {
            assert!(
                resolved["outbounds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|n| import::supported(n))
                    .all(|n| n["settings"]["address"]
                        .as_str()
                        .unwrap()
                        .parse::<std::net::IpAddr>()
                        .is_ok())
            )
        }
        let mut child = Command::new("dist/xray.exe")
            .args(["run", "-test", "-config", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&c).unwrap())
            .unwrap();
        let status = child.wait().unwrap();
        assert!(status.success(), "server {i} {status:?}");
    }
}
#[test]
#[ignore = "Requires a saved subscription and internet, loopback only"]
fn live_groups() -> anyhow::Result<()> {
    let list = import::fetch(&super::Profile::load()?.url)?;
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let mut session = None;
    let mut previous = None;
    let mut success = 0;
    for (i, server) in list
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.alternatives.is_empty())
    {
        let mut c = core::connection_config(server, 0, &[], 0, true, &[])?;
        c["inbounds"][0]["protocol"] = serde_json::json!("socks");
        c["inbounds"][0]["settings"] = serde_json::json!({"auth":"noauth"});
        c["inbounds"][0]["listen"] = serde_json::json!("127.0.0.1");
        c["inbounds"][0]["port"] = serde_json::json!(port);
        let (next, result) = core::Session::switch(session, previous, c);
        session = next;
        previous = Some(result?);
        let probe = |host: &str| {
            Command::new("curl.exe")
                .args([
                    "-q",
                    "-fsS",
                    "--max-time",
                    "10",
                    "--noproxy",
                    "",
                    "--proxy",
                    &format!("socks5h://127.0.0.1:{port}"),
                    host,
                ])
                .output()
                .is_ok_and(|r| r.status.success())
        };
        let first = probe("https://www.gstatic.com/generate_204");
        std::thread::sleep(std::time::Duration::from_secs(4));
        let warm = probe("https://www.gstatic.com/generate_204");
        println!(
            "index={i} {} rules={} first={first} warm={warm}",
            server.name,
            server.routes.len()
        );
        if warm {
            success += 1
        }
    }
    anyhow::ensure!(
        success > 0 && success == list.iter().filter(|s| !s.alternatives.is_empty()).count()
    );
    Ok(())
}
#[test]
fn provider_routing() {
    let node = serde_json::json!({"protocol":"vless","tag":"vpn","settings":{"address":"127.0.0.1","port":443,"id":"test"}});
    let body = serde_json::json!({"outbounds":[node],"routing":{"rules":[
        {"type":"field","network":"udp","port":"443","outboundTag":"block"},
        {"type":"field","domain":["domain:ru","geosite:category-ru","ext:untrusted.dat:test"],"outboundTag":"direct"},
        {"type":"field","protocol":["bittorrent"],"outboundTag":"direct"},
        {"type":"field","network":"tcp,udp","outboundTag":"direct"}
    ]}});
    let s = import::parse(&body.to_string()).unwrap().remove(0);
    assert_eq!(s.routes.len(), 3);
    assert_eq!(s.routes[1]["domain"].as_array().unwrap().len(), 2);
    for mode in 0..3 {
        let c = core::connection_config(&s, mode, &["test.exe".into()], 0, true, &[]).unwrap();
        let rules = &c["routing"]["rules"];
        assert_eq!(rules[0]["port"], 53);
        let k = if mode == 2 { 2 } else { 1 };
        assert_eq!(rules[k]["outboundTag"], "block");
        assert_eq!(rules[k]["process"].is_array(), mode == 1);
        assert_eq!(rules[k + 1]["outboundTag"], "direct");
        if mode == 2 {
            assert_eq!(rules[1]["outboundTag"], "direct")
        }
        assert_eq!(c["inbounds"][0]["sniffing"]["routeOnly"], true);
        let disabled =
            core::connection_config(&s, mode, &["test.exe".into()], 0, false, &[]).unwrap();
        assert_eq!(disabled["outbounds"].as_array().unwrap().len(), 2);
        let custom = core::connection_config(
            &s,
            mode,
            &["test.exe".into()],
            0,
            true,
            &[
                ("*.Example.org".into(), core::Action::Direct),
                ("2001:db8::/32".into(), core::Action::Block),
                ("192.0.2.1".into(), core::Action::Vpn),
            ],
        )
        .unwrap();
        let routes = &custom["routing"]["rules"];
        assert_eq!(routes[k]["domain"][0], "domain:example.org");
        assert_eq!(routes[k]["process"].is_array(), mode == 1);
        assert_eq!(routes[k + 1]["ip"][0], "2001:db8::/32");
        assert_eq!(routes[k + 2]["outboundTag"], "vpn");
        assert_eq!(routes[k + 3]["outboundTag"], "block");
        for bad in [
            "https://example.org",
            "ext:bad",
            "127.0.0.1/33",
            "::/129",
            "bad name",
            "1.2.999.999",
            "",
        ] {
            assert!(core::destination(bad).is_none())
        }
    }
}
#[test]
fn local_vless_process_routing() {
    use serde_json::json;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
    let port = |l: &TcpListener| l.local_addr().unwrap().port();
    let http = bind();
    let dest = port(&http);
    let vless = port(&bind());
    let id = "12345678-1234-1234-1234-123456789abc";
    let _server=core::Session::start(&json!({
 "log":{"loglevel":"warning"},
 "inbounds":[{"listen":"127.0.0.1","port":vless,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":id}]}}],
 "outbounds":[{"protocol":"freedom","settings":{"firewall":[{"network":"tcp","ip":["127.0.0.1"],"port":dest,"action":"allow"}]}}]
 })).unwrap();
    let direct = bind();
    let redirect = format!("127.0.0.1:{}", port(&direct));
    for (listener, body, count) in [(http, "VPN", 3), (direct, "LAN", 2)] {
        std::thread::spawn(move || {
            for conn in listener.incoming().take(count) {
                let mut conn = conn.unwrap();
                for line in BufReader::new(&conn).lines() {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n{body}"
                );
                conn.write_all(reply.as_bytes()).unwrap();
            }
        });
    }
    let vpn = json!({"tag":"vpn","protocol":"vless","settings":{"address":"127.0.0.1","port":vless,"id":id,"encryption":"none"}});
    let curl = format!(
        r"{}\System32\curl.exe",
        std::env::var("SystemRoot").unwrap()
    );
    for (rule, mode, expected) in [
        ("curl.exe", 1, true),
        (curl.as_str(), 1, true),
        ("C:/wrong/curl.exe", 1, false),
        ("curl.exe", 2, false),
        ("other.exe", 2, true),
    ] {
        let mut c = core::config(&vpn, mode, &[rule.into()], 0).unwrap();
        let proxy = port(&bind());
        c["inbounds"] = json!([{"listen":"127.0.0.1","port":proxy,"protocol":"socks","settings":{"auth":"noauth"}}]);
        c["outbounds"][1]["settings"] = json!({"redirect":redirect});
        let _client = core::Session::start(&c).unwrap();
        let result = Command::new(&curl)
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-q",
                "-sS",
                "--max-time",
                "3",
                "--noproxy",
                "",
                "--proxy",
                &format!("socks5://127.0.0.1:{proxy}"),
                &format!("http://127.0.0.1:{dest}/"),
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{rule} {mode}: {:?} {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            result.stdout,
            if expected { b"VPN" } else { b"LAN" },
            "{rule}, mode {mode}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
#[ignore = "Requires temporary target/h.pem and target/h.key for localhost"]
fn local_hysteria() {
    use serde_json::json;
    use std::net::{TcpListener, UdpSocket};
    let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
    let http = bind();
    let dest = http.local_addr().unwrap().port();
    let port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let proxy = bind().local_addr().unwrap().port();
    let lines = |path| {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect::<Vec<_>>()
    };
    let cert = lines("target/h.pem");
    let key = lines("target/h.key");
    let _server=core::Session::start(&json!({
        "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"hysteria","settings":{"version":2,"users":[{"auth":"local-test"}]},
        "streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2},"security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificate":cert,"key":key}]}}}],
        "outbounds":[{"protocol":"freedom","settings":{"redirect":format!("127.0.0.1:{dest}"),"firewall":[{"network":"tcp","ip":["127.0.0.1"],"port":dest,"action":"allow"}]}}]
    })).unwrap();
    let node = import::parse(&format!("hy2://local-test@127.0.0.1:{port}?sni=localhost"))
        .unwrap()
        .remove(0);
    let mut cfg = core::connection_config(
        &node,
        0,
        &[],
        0,
        false,
        &[("example.org".into(), core::Action::Vpn)],
    )
    .unwrap();
    cfg["inbounds"][0] = json!({"listen":"127.0.0.1","port":proxy,"protocol":"socks"});
    cfg["outbounds"][0]["streamSettings"]["tlsSettings"]["certificates"] =
        json!([{"usage":"verify","certificate":cert}]);
    let _client = core::Session::start(&cfg).unwrap();
    std::thread::spawn(move || {
        use std::io::Read;
        let (mut socket, _) = http.accept().unwrap();
        let mut buf = [0; 1024];
        assert!(socket.read(&mut buf).unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nHY2")
            .unwrap();
    });
    let result = Command::new("curl.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-q",
            "-sS",
            "--max-time",
            "6",
            "--noproxy",
            "",
            "--proxy",
            &format!("socks5://127.0.0.1:{proxy}"),
            "http://127.0.0.1:1/",
        ])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&result.stdout),
        "HY2",
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn pooled_favorites() {
    let servers=import::parse("vless://12345678-1234-1234-1234-123456789abc@127.0.0.1:8080#A\nss://aes-256-gcm:test@127.0.0.1:8888#B").unwrap();
    let mut profile = super::Profile {
        servers,
        favorites: vec!["B".into()],
        ..Default::default()
    };
    assert!(profile.connection(0).unwrap()["observatory"].is_null());
    profile.network.failover = true;
    profile
        .network
        .destinations
        .push(("example.org".into(), core::Action::Vpn));
    let mut cfg = profile.connection(0).unwrap();
    core::prepare(&mut cfg).unwrap();
    assert_eq!(cfg["outbounds"][1]["protocol"], "shadowsocks");
    assert_eq!(cfg["routing"]["rules"][1]["balancerTag"], "auto");
    assert_eq!(
        cfg["routing"]["balancers"][0]["strategy"]["type"],
        "leastPing"
    );
    assert!(cfg["burstObservatory"].is_null());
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
        .write_all(&serde_json::to_vec(&cfg).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}
#[test]
fn upgrade_profile() {
    let mut profile:super::Profile=serde_json::from_value(serde_json::json!({"url":"","servers":[],"selected":0,"mode":2,"rules":["app.exe"],"dns":1,"provider_routes":true})).unwrap();
    assert!(profile.network.destinations.is_empty());
    assert!(!profile.network.kill_switch && !profile.network.failover);
    assert!(profile.presets.is_empty() && profile.favorites.is_empty());
    profile
        .presets
        .push(("Work".into(), profile.network.clone()));
    let active = profile.network.clone();
    profile
        .network
        .destinations
        .push(("example.org".into(), core::Action::Block));
    let loaded: super::Profile =
        serde_json::from_slice(&serde_json::to_vec(&profile).unwrap()).unwrap();
    assert!(loaded.network == profile.network && active != loaded.network);
    assert!(loaded.presets.len() == 1 && loaded.presets[0].1 == active);
    assert!(
        loaded.network.mode == 2
            && loaded.network.provider_routes
            && loaded.network.dns == 1
            && loaded.network.rules == ["app.exe"]
    );
}

#[test]
fn offline_primary_uses_live_favorite() {
    use serde_json::json;
    use std::{
        io::Read,
        net::TcpListener,
        thread,
        time::{Duration, Instant},
    };
    let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
    let port = |l: &TcpListener| l.local_addr().unwrap().port();
    let web = bind();
    let dest = port(&web);
    let backup = port(&bind());
    let id = "12345678-1234-1234-1234-123456789abc";
    let _server=core::Session::start(&json!({
        "inbounds":[{"listen":"127.0.0.1","port":backup,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":id}]}}],
        "outbounds":[{"protocol":"freedom","settings":{"redirect":format!("127.0.0.1:{dest}"),"firewall":[{"network":"tcp","ip":["127.0.0.1"],"port":dest,"action":"allow"}]}}]
    })).unwrap();
    let mut profile = super::Profile {
        servers: import::parse(&format!(
            "vless://{id}@127.0.0.1:1#offline\nvless://{id}@127.0.0.1:{backup}#backup"
        ))
        .unwrap(),
        favorites: vec!["backup".into()],
        ..Default::default()
    };
    profile.network.failover = true;
    let socks = port(&bind());
    let mut cfg = profile.connection(0).unwrap();
    cfg["inbounds"] = json!([{"listen":"127.0.0.1","port":socks,"protocol":"socks","settings":{"auth":"noauth"}}]);
    cfg["observatory"]["probeURL"] = json!("http://127.0.0.1:1/health");
    cfg["observatory"]["probeInterval"] = json!("1s");
    let deadline = Instant::now() + Duration::from_secs(12);
    web.set_nonblocking(true).unwrap();
    let responder = thread::spawn(move || {
        while Instant::now() < deadline {
            let Ok((mut stream, _)) = web.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut buf = [0; 1024];
            if stream.read(&mut buf).is_ok_and(|n| n > 0) {
                if buf.starts_with(b"GET /verify ") {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbackup").unwrap();
                    return true;
                }
                let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            }
        }
        false
    });
    let _client = core::Session::start(&cfg).unwrap();
    let curl = format!(
        r"{}\System32\curl.exe",
        std::env::var("SystemRoot").unwrap()
    );
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(400));
        let result = Command::new(&curl)
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-q",
                "-fsS",
                "--max-time",
                "2",
                "--noproxy",
                "",
                "--proxy",
                &format!("socks5h://127.0.0.1:{socks}"),
                "http://127.0.0.1:1/verify",
            ])
            .output()
            .unwrap();
        if result.status.success() && result.stdout == b"backup" {
            assert!(responder.join().unwrap());
            return;
        }
    }
    panic!("No response through favorite");
}
