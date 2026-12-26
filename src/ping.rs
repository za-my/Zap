use crate::{core, import::Server};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::Write,
    net::{IpAddr, TcpListener, ToSocketAddrs},
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const WORKERS: usize = 6;
const TIMEOUT: Duration = Duration::from_millis(2500);

fn endpoint(node: &Value) -> Option<(&str, u16)> {
    let settings = &node["settings"];
    let host = settings["address"].as_str()?;
    let port = u16::try_from(settings["port"].as_u64()?).ok()?;
    (matches!(node["protocol"].as_str(), Some("vless" | "shadowsocks"))
        && !host.is_empty()
        && port != 0)
        .then_some((host, port))
}

use socket2::{Domain, Socket, Type};
use std::os::windows::io::AsRawSocket;
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};

// A TUN may acknowledge TCP locally. Only the explicit ping command uses these sockets.
fn physical(family: u16) -> Option<u32> {
    let mut table = std::ptr::null_mut();
    unsafe {
        if GetIpForwardTable2(family, &mut table) != 0 {
            return None;
        }
        let routes =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let best = routes
            .iter()
            .filter(|r| r.DestinationPrefix.PrefixLength == 0)
            .filter_map(|r| {
                let mut nic = MIB_IF_ROW2 {
                    InterfaceIndex: r.InterfaceIndex,
                    ..Default::default()
                };
                if GetIfEntry2(&mut nic) != 0
                    || nic.OperStatus != 1
                    || nic.InterfaceAndOperStatusFlags._bitfield & 1 == 0
                {
                    return None;
                }
                let mut ip = MIB_IPINTERFACE_ROW {
                    Family: family,
                    InterfaceIndex: r.InterfaceIndex,
                    ..Default::default()
                };
                if GetIpInterfaceEntry(&mut ip) != 0 {
                    return None;
                }
                Some((r.Metric.saturating_add(ip.Metric), r.InterfaceIndex))
            })
            .min();
        FreeMibTable(table.cast());
        best.map(|(_, i)| i)
    }
}
fn handshake(target: (&str, u16), interfaces: [Option<u32>; 2]) -> Option<u64> {
    // DNS uses the system resolver; only time the successful TCP handshake.
    let mut addresses: Vec<_> = target.to_socket_addrs().ok()?.collect();
    addresses.sort_by_key(|addr| addr.is_ipv6());
    let deadline = Instant::now() + TIMEOUT;
    for addr in addresses {
        if addr.ip().is_unspecified() || addr.ip().is_multicast() {
            continue;
        }
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None).ok()?;
        if !addr.ip().is_loopback() {
            let Some(i) = interfaces[addr.is_ipv6() as usize] else {
                continue;
            };
            let (level, opt, index) = if addr.is_ipv4() {
                (IPPROTO_IP, IP_UNICAST_IF, i.to_be())
            } else {
                (IPPROTO_IPV6, IPV6_UNICAST_IF, i)
            };
            if unsafe {
                setsockopt(
                    socket.as_raw_socket() as usize,
                    level,
                    opt,
                    (&index as *const u32).cast(),
                    4,
                )
            } != 0
            {
                continue;
            }
        }
        let start = Instant::now();
        let budget = deadline.checked_duration_since(start)?;
        if socket.connect_timeout(&addr.into(), budget).is_ok() {
            return Some(start.elapsed().as_millis().max(1) as u64);
        }
    }
    None
}

#[derive(Clone, Default)]
pub struct Timing {
    pub best: Option<u64>,
    pub left: usize,
}
impl Timing {
    pub fn new(server: &Server) -> Self {
        Self {
            left: server.nodes().filter_map(endpoint).count(),
            best: None,
        }
    }
    pub fn record(&mut self, ms: Option<u64>) {
        self.left -= 1;
        if let Some(t) = ms {
            self.best = Some(self.best.map_or(t, |prev| prev.min(t)))
        }
    }
}
pub type Update = (usize, Option<u64>);

pub fn measure(servers: &[Server], tx: std::sync::mpsc::Sender<Update>) {
    let interfaces = [physical(AF_INET), physical(AF_INET6)];
    let mut jobs = HashMap::<_, Vec<usize>>::new();
    for (i, s) in servers.iter().enumerate() {
        for target in s.nodes().filter_map(endpoint) {
            jobs.entry(target).or_default().push(i);
        }
    }
    let jobs: Vec<_> = jobs.into_iter().collect();
    thread::scope(|scope| {
        for chunk in jobs.chunks(jobs.len().div_ceil(WORKERS).max(1)) {
            let tx = &tx;
            scope.spawn(move || {
                for (target, rows) in chunk {
                    let time = handshake(*target, interfaces);
                    for i in rows {
                        if tx.send((*i, time)).is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
}

// A probe only uses the chosen VPN outbound. Never change TUN or apply bypass rules.
fn request(server: &Server, url: &str, status: &str) -> Option<(u64, String)> {
    use windows_sys::Win32::{
        Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
        System::Threading::CREATE_NO_WINDOW,
    };
    let mut config = core::server_config(server, 0, &[], 0).ok()?;
    let mut token = [0u8; 16];
    if unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            token.as_mut_ptr(),
            token.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return None;
    }
    let pass = format!("{:032x}", u128::from_le_bytes(token));
    let port = TcpListener::bind("127.0.0.1:0")
        .ok()?
        .local_addr()
        .ok()?
        .port();
    config["inbounds"] = json!([{
        "listen":"127.0.0.1","port":port,"protocol":"socks",
        "settings":{"auth":"password","accounts":[{"user":"zap","pass":pass}]}
    }]);
    let _proxy = core::Session::start(&config).ok()?;
    let curl = std::path::PathBuf::from(std::env::var_os("SystemRoot")?).join("System32/curl.exe");
    let mut child = Command::new(curl)
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-q",
            "--silent",
            "--max-time",
            "8",
            "--max-filesize",
            "128",
            "--noproxy",
            "",
            "--proxy",
            &format!("socks5h://127.0.0.1:{port}"),
            "--write-out",
            "\n%{http_code} %{time_total}",
            "--config",
            "-",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let sent = writeln!(child.stdin.take()?, "proxy-user = \"zap:{pass}\"");
    let result = child.wait_with_output().ok()?;
    if sent.is_err() || !result.status.success() {
        return None;
    }
    let output = String::from_utf8(result.stdout).ok()?;
    let (body, info) = output.rsplit_once('\n')?;
    let (code, seconds) = info.split_once(' ')?;
    let ms = (seconds.parse::<f64>().ok()? * 1000.).round() as u64;
    (code == status).then(|| (ms.max(1), body.trim().to_owned()))
}

pub fn exit_ip(server: &Server) -> Option<IpAddr> {
    request(server, "https://api64.ipify.org/", "200")?
        .1
        .parse()
        .ok()
}

pub fn measure_url(servers: &[Server], tx: std::sync::mpsc::Sender<Update>) {
    const PARALLEL: usize = 3;
    thread::scope(|scope| {
        for start in 0..servers.len().min(PARALLEL) {
            let tx = &tx;
            scope.spawn(move || {
                for i in (start..servers.len()).step_by(PARALLEL) {
                    let ms = request(&servers[i], "https://www.gstatic.com/generate_204", "204")
                        .map(|r| r.0);
                    if tx.send((i, ms)).is_err() {
                        break;
                    }
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_url_probe_uses_xray_and_checks_status() {
        use std::io::Read;
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let http = bind();
        let dest = http.local_addr().unwrap().port();
        let port = bind().local_addr().unwrap().port();
        let id = "12345678-1234-1234-1234-123456789abc";
        let ss_port = bind().local_addr().unwrap().port();
        let _server = core::Session::start(&json!({
            "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":id}]}},
            {"listen":"127.0.0.1","port":ss_port,"protocol":"shadowsocks","settings":{"method":"aes-256-gcm","password":"probe","network":"tcp"}}],
            "outbounds":[{"protocol":"freedom","settings":{"redirect":format!("127.0.0.1:{dest}"),"firewall":[{"network":"tcp","ip":["127.0.0.1"],"port":dest,"action":"allow"}]}}]
        })).unwrap();
        let node = crate::import::parse(&format!("vless://{id}@127.0.0.1:{port}"))
            .unwrap()
            .remove(0);
        let ss = crate::import::parse(&format!("ss://aes-256-gcm:probe@127.0.0.1:{ss_port}"))
            .unwrap()
            .remove(0);
        let web = thread::spawn(move || {
            for mut conn in http.incoming().take(3).map(Result::unwrap) {
                assert!(conn.read(&mut [0; 1024]).unwrap() > 0);
                conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n192.0.2.1",
                )
                .unwrap();
            }
        });
        let url = "http://127.0.0.1:1/";
        let (ms, body) = request(&node, url, "200").unwrap();
        assert!(ms > 0);
        assert_eq!(body, "192.0.2.1");
        assert_eq!(request(&node, url, "204"), None);
        assert_eq!(request(&ss, url, "200").unwrap().1, "192.0.2.1");
        let deadline = Instant::now() + TIMEOUT;
        while !web.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(web.is_finished());
        web.join().unwrap();
    }

    #[test]
    fn tcp_supports_shadowsocks_but_skips_hysteria() {
        let mut node =
            json!({"protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":443}});
        assert_eq!(endpoint(&node), Some(("127.0.0.1", 443)));
        node["protocol"] = json!("hysteria");
        assert!(endpoint(&node).is_none());
    }

    #[test]
    fn invalid_rows_finish_one_url_check_each() {
        let node: Server = serde_json::from_value(json!({"name":"broken","outbound":{}})).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        measure_url(&vec![node.clone(); 5], tx);
        let mut results: Vec<_> = rx.into_iter().collect();
        results.sort_unstable();
        assert_eq!(results, (0..5).map(|i| (i, None)).collect::<Vec<_>>());
        assert_eq!(exit_ip(&node), None);
    }

    #[test]
    fn repeated_endpoint_is_probed_once_across_groups() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let node = json!({"protocol":"vless","settings":{"address":"127.0.0.1","port":port}});
        let servers: Vec<Server> = serde_json::from_value(json!([
            {"name":"single","outbound":node},
            {"name":"group","outbound":{},"alternatives":[node,node]},
            {"name":"invalid","outbound":{}}
        ]))
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        measure(&servers, tx);
        let mut times: Vec<_> = servers.iter().map(Timing::new).collect();
        let updates: Vec<_> = rx.into_iter().collect();
        assert_eq!(updates.len(), 3);
        for (i, time) in updates {
            times[i].record(time);
        }
        assert!(times.iter().all(|v| v.left == 0));
        let values: Vec<_> = times.iter().map(|t| t.best).collect();
        assert!(values[0].is_some());
        assert_eq!(values, vec![values[0], values[0], None]);
        listener.accept().unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
