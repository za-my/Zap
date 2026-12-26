use anyhow::{Result, anyhow, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Server {
    pub name: String,
    pub outbound: Value,
    #[serde(default)]
    pub alternatives: Vec<Value>,
    #[serde(default)]
    pub preferred: usize,
    #[serde(default)]
    pub wl: bool,
    #[serde(default)]
    pub routes: Vec<Value>,
}

pub fn supported(node: &Value) -> bool {
    matches!(
        node["protocol"].as_str(),
        Some("vless" | "hysteria" | "shadowsocks")
    )
}
impl Server {
    // A user-scoped profile can be modified before an administrator exports it to the service.
    pub fn valid_for_service(&self) -> bool {
        if !self
            .nodes()
            .all(|node| supported(node) && outbound(node).as_ref() == Some(node))
        {
            return false;
        }
        let mut routes = self.routes.clone();
        for rule in &mut routes {
            let Some(obj) = rule.as_object_mut() else {
                return false;
            };
            obj.insert("type".into(), json!("field"));
        }
        profile(&json!({"outbounds":[self.outbound],"routing":{"rules":routes}}))
            .is_some_and(|s| s.routes == self.routes)
    }
    pub fn hysteria(&self) -> bool {
        self.outbound["protocol"] == "hysteria"
    }
    pub fn nodes(&self) -> impl Iterator<Item = &Value> {
        std::iter::once(&self.outbound).chain(&self.alternatives)
    }
}

const LIMIT: usize = 4 * 1024 * 1024;

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Info {
    pub used: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
    pub updated: u64,
}

impl Info {
    fn from_header(header: &str) -> Self {
        let bytes = |field: &str| {
            header.split(';').find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                if key.trim().eq_ignore_ascii_case(field) {
                    value.trim().parse::<u64>().ok()
                } else {
                    None
                }
            })
        };
        Self {
            used: bytes("upload")
                .zip(bytes("download"))
                .and_then(|(u, d)| u.checked_add(d)),
            total: bytes("total").filter(|&n| n > 0),
            expire: bytes("expire").filter(|&n| n > 0),
            updated: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }
}

#[cfg(test)]
pub fn fetch(url: &str) -> Result<Vec<Server>> {
    Ok(fetch_with_info(url)?.0)
}

pub fn fetch_with_info(url: &str) -> Result<(Vec<Server>, Info)> {
    let url = Url::parse(url.trim()).map_err(|_| anyhow!("Неверная ссылка подписки"))?;
    ensure!(
        url.scheme() == "https" && url.username().is_empty() && url.password().is_none(),
        "Нужна HTTPS-ссылка подписки без логина и пароля"
    );
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .new_agent();
    let mut response = agent
        .get(url.as_str())
        .header("User-Agent", "Happ/4.8.17")
        .call()
        .map_err(|_| anyhow!("Не удалось загрузить подписку"))?;
    ensure!(
        response.status().is_success(),
        "Проверьте конечный адрес подписки"
    );
    let info = Info::from_header(
        response
            .headers()
            .get("subscription-userinfo")
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default(),
    );
    let body = response
        .body_mut()
        .with_config()
        .limit(LIMIT as u64)
        .read_to_string()
        .map_err(|_| anyhow!("Ошибка чтения подписки или размер больше 4 МБ"))?;
    Ok((parse(&body)?, info))
}

fn decode64(value: &str) -> Option<String> {
    let b64 = value.replace('-', "+").replace('_', "/");
    let bytes = STANDARD
        .decode(&b64)
        .or_else(|_| STANDARD_NO_PAD.decode(&b64))
        .ok()?;
    String::from_utf8(bytes).ok()
}

pub fn parse(body: &str) -> Result<Vec<Server>> {
    ensure!(body.len() <= LIMIT, "Подписка больше 4 МБ");
    let body = body.trim().trim_start_matches('\u{feff}').trim();
    let decoded;
    let body = if !body.starts_with(['[', '{']) && !body.contains("://") {
        decoded = decode64(&body.split_whitespace().collect::<String>())
            .ok_or_else(|| anyhow!("Неизвестный формат подписки"))?;
        decoded.trim()
    } else {
        body
    };
    let servers: Vec<_> = if body.starts_with(['[', '{']) {
        let root: Value =
            serde_json::from_str(body).map_err(|_| anyhow!("Повреждён JSON подписки"))?;
        root.as_array()
            .map(Vec::as_slice)
            .unwrap_or(std::slice::from_ref(&root))
            .iter()
            .filter_map(profile)
            .collect()
    } else {
        body.lines().filter_map(|line| link(line.trim())).collect()
    };
    ensure!(
        !servers.is_empty(),
        "В подписке нет поддерживаемых серверов VLESS, Hysteria 2 или Shadowsocks"
    );
    Ok(servers)
}

fn link(line: &str) -> Option<Server> {
    let url = Url::parse(line).ok()?;

    let params = url.query_pairs().collect::<HashMap<_, _>>();
    let param = |key: &str, default: &str| {
        params
            .get(key)
            .map(|s| s.to_string())
            .unwrap_or_else(|| default.to_owned())
    };
    let name = percent_decode_str(url.fragment().unwrap_or(""))
        .decode_utf8()
        .ok()?;
    let id = percent_decode_str(url.username()).decode_utf8().ok()?;
    if url.scheme() == "ss" {
        if params.contains_key("plugin") || !matches!(url.path(), "" | "/") {
            return None;
        }
        let credentials = match url.password() {
            Some(password) => format!("{id}:{}", percent_decode_str(password).decode_utf8().ok()?),
            None => decode64(&id)?,
        };
        let (method, password) = credentials.split_once(':')?;
        return profile(&json!({"remarks":name,"outbounds":[{
            "protocol":"shadowsocks",
            "settings":{"address":url.host_str()?,"port":url.port()?,"method":method,"password":password}
        }]}));
    }
    let sni = param("sni", "");
    if matches!(url.scheme(), "hysteria2" | "hy2") {
        if params
            .keys()
            .any(|k| !matches!(k.as_ref(), "sni" | "insecure" | "alpn"))
            || !matches!(param("insecure", "0").as_str(), "0" | "false")
            || param("alpn", "h3") != "h3"
        {
            return None;
        }
        let mut auth = id.into_owned();
        if let Some(password) = url.password() {
            auth.push(':');
            auth.push_str(&percent_decode_str(password).decode_utf8().ok()?);
        }
        let host = url.host_str()?.trim_matches(['[', ']']);
        return profile(&json!({"remarks":name,"outbounds":[{
            "protocol":"hysteria","settings":{"version":2,"address":host,"port":url.port().unwrap_or(443)},
            "streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":if sni.is_empty(){host}else{&sni}},"hysteriaSettings":{"version":2,"auth":auth}}
        }]}));
    }
    if url.scheme() != "vless" || url.password().is_some() {
        return None;
    }
    let fp = param("fp", "chrome");
    profile(&json!({"remarks":name,"outbounds":[{
        "protocol":"vless",
        "settings":{"vnext":[{"address":url.host_str()?,"port":url.port()?,
            "users":[{"id":id,"flow":param("flow",""),"encryption":param("encryption","none")}]}]},
        "streamSettings":{
            "network":param("type","tcp"),"security":param("security","none"),
            "tcpSettings":{"header":{"type":param("headerType","none")}},
            "wsSettings":{"host":param("host",""),"path":param("path","/")},
            "xhttpSettings":{"host":param("host",""),"path":param("path","/"),"mode":param("mode","auto")},
            "grpcSettings":{"serviceName":param("serviceName",""),"authority":param("authority","")},
            "tlsSettings":{"serverName":sni,"fingerprint":fp},
            "realitySettings":{"serverName":sni,"fingerprint":fp,"publicKey":param("pbk",""),
              "shortId":param("sid",""),"spiderX":param("spx","")}
        }
    }]}))
}

fn strings(src: &Value, keys: &[&str]) -> Value {
    let mut out = json!({});
    for key in keys {
        if let Some(s) = src[*key].as_str() {
            out[*key] = json!(s);
        }
    }
    out
}

fn profile(p: &Value) -> Option<Server> {
    let nodes: Vec<_> = p["outbounds"]
        .as_array()?
        .iter()
        .filter(|v| supported(v))
        .collect();
    let protocol = nodes.first()?["protocol"].as_str()?;
    if nodes.iter().any(|n| n["protocol"] != protocol) {
        return None;
    }
    let mut preferred = 0;
    let mut wl = false;
    if nodes.len() > 1 {
        // Import membership only. Zap owns routing, probe destinations and local listeners.
        let [balancer] = p["routing"]["balancers"].as_array()?.as_slice() else {
            return None;
        };
        if nodes.len() > 64
            || balancer["strategy"]["type"] != "leastLoad"
            || balancer["selector"] != json!(["proxy"])
            || !nodes.iter().all(|node| {
                node["tag"]
                    .as_str()
                    .is_some_and(|tag| tag.starts_with("proxy"))
            })
        {
            return None;
        }
        wl = balancer["tag"] == "WL_Balancer";
        if let Some(tag) = balancer["fallbackTag"].as_str() {
            preferred = nodes.iter().position(|n| n["tag"] == tag)?;
        }
    }
    let name: String = p["remarks"]
        .as_str()
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect();
    let mut nodes = nodes.into_iter().map(outbound);
    // Accept only the provider's narrow direct and QUIC rules. Never import listeners or arbitrary destinations.
    let mut routes = Vec::new();
    for r in p["routing"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .take(32)
    {
        let Some(obj) = r.as_object() else { continue };
        if r["type"] != "field" {
            continue;
        }
        if obj.len() == 4
            && r["network"] == "udp"
            && (r["port"] == "443" || r["port"] == 443)
            && r["outboundTag"] == "block"
        {
            routes.push(json!({"network":"udp","port":443,"outboundTag":"block"}))
        } else if obj.len() == 3 && r["outboundTag"] == "direct" {
            if let Some(domains) = r["domain"].as_array() {
                let safe: Vec<_> = domains
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|d| {
                        *d == "geosite:category-ru"
                            || d.strip_prefix("domain:").is_some_and(|s| {
                                !s.is_empty()
                                    && s.len() <= 253
                                    && s.split('.').all(|label| {
                                        !label.is_empty()
                                            && label
                                                .bytes()
                                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                                    })
                            })
                    })
                    .take(512)
                    .collect();
                if !safe.is_empty() {
                    routes.push(json!({"domain":safe,"outboundTag":"direct"}))
                }
            } else if r["protocol"] == json!(["bittorrent"]) {
                routes.push(json!({"protocol":["bittorrent"],"outboundTag":"direct"}))
            }
        }
    }
    Some(Server {
        routes,
        name: if name.is_empty() {
            match protocol {
                "hysteria" => "Hysteria 2",
                "shadowsocks" => "Shadowsocks",
                _ => "VLESS",
            }
            .into()
        } else {
            name
        },
        outbound: nodes.next()??,
        alternatives: nodes.collect::<Option<_>>()?,
        preferred,
        wl,
    })
}

fn shadowsocks(target: &Value) -> Option<Value> {
    let method = target["method"].as_str()?;
    let password = target["password"].as_str()?;
    if password.is_empty() || !target["plugin"].is_null() {
        return None;
    }
    match method {
        "aes-128-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "chacha20-poly1305"
        | "xchacha20-ietf-poly1305"
        | "xchacha20-poly1305" => {}
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => {
            let size = if method == "2022-blake3-aes-128-gcm" {
                16
            } else {
                32
            };
            if password
                .split(':')
                .any(|key| STANDARD.decode(key).map_or(true, |v| v.len() != size))
            {
                return None;
            }
        }
        _ => return None,
    }
    Some(json!({"method":method,"password":password}))
}

// Rebuild each outbound so a subscription cannot supply listeners, file paths or socket options.
fn outbound(node: &Value) -> Option<Value> {
    if !node["proxySettings"].is_null()
        || !node["streamSettings"]["sockopt"]["dialerProxy"].is_null()
    {
        return None;
    }
    let settings = &node["settings"];
    if node["protocol"] == "hysteria" {
        let st = &node["streamSettings"];
        let h = &st["hysteriaSettings"];
        let tls = &st["tlsSettings"];
        let address = settings["address"].as_str()?;
        let port = u16::try_from(settings["port"].as_u64()?).ok()?;
        let auth = h["auth"].as_str()?;
        if settings["version"] != 2
            || h["version"] != 2
            || st["network"] != "hysteria"
            || st["security"] != "tls"
            || tls["allowInsecure"] == true
            || !tls["pinnedPeerCertificateChainSha256"].is_null()
            || !tls["pinnedPeerCertSha256"].is_null()
            || !st["finalmask"]["udp"].is_null()
            || port == 0
            || auth.is_empty()
            || address.is_empty()
            || address.contains(['/', '\\'])
            || address.contains(char::is_whitespace)
        {
            return None;
        }
        let mut clean = strings(tls, &["serverName", "fingerprint"]);
        clean["alpn"] = json!(["h3"]);
        let mut stream = json!({"network":"hysteria","security":"tls","tlsSettings":clean,"hysteriaSettings":{"version":2,"auth":auth}});
        if let Some(c @ ("brutal" | "bbr" | "reno" | "force-brutal" | "auto")) =
            st["finalmask"]["quicParams"]["congestion"].as_str()
        {
            stream["finalmask"] = json!({"quicParams":{"congestion":c}});
        }
        return Some(
            json!({"protocol":"hysteria","tag":"vpn","settings":{"version":2,"address":address,"port":port},"streamSettings":stream}),
        );
    }
    let (target, mut account) = if node["protocol"] == "shadowsocks" {
        let target = match &settings["servers"] {
            Value::Null => settings,
            Value::Array(list) if list.len() == 1 => &list[0],
            _ => return None,
        };
        (target, shadowsocks(target)?)
    } else {
        let (target, user) = if settings["vnext"].is_null() {
            (settings, settings)
        } else {
            let [target] = settings["vnext"].as_array()?.as_slice() else {
                return None;
            };
            let [user] = target["users"].as_array()?.as_slice() else {
                return None;
            };
            (target, user)
        };
        if user["id"].as_str()?.is_empty() {
            return None;
        }
        let mut account = strings(user, &["id", "flow", "encryption"]);
        if account["encryption"].is_null() {
            account["encryption"] = json!("none");
        }
        (target, account)
    };
    let address = target["address"].as_str()?.trim_matches(['[', ']']);
    let port = u16::try_from(target["port"].as_u64()?).ok()?;
    if port == 0
        || address.is_empty()
        || address.contains(['/', '\\'])
        || address.contains(char::is_whitespace)
    {
        return None;
    }
    let src = &node["streamSettings"];
    let mut stream = json!({});
    let network = src["network"].as_str().unwrap_or("tcp");
    match network {
        "tcp" | "raw" => {
            if !matches!(
                src["tcpSettings"]["header"]["type"].as_str(),
                None | Some("none")
            ) {
                return None;
            }
        }
        "ws" => {
            let ws = &src["wsSettings"];
            stream["wsSettings"] = strings(ws, &["host", "path"]);
            if let Some(host) = ws["headers"]["Host"].as_str() {
                stream["wsSettings"]["host"] = json!(host);
            }
        }
        "xhttp" => {
            let x = &src["xhttpSettings"];
            let mut options = strings(x, &["mode", "host", "path"]);
            let extra = &x["extra"];
            if !extra.is_null() {
                let mut settings = strings(extra, &["xPaddingBytes"]);
                let xmux = &extra["xmux"];
                if !xmux.is_null() {
                    let mut limits = json!({});
                    for field in [
                        "cMaxReuseTimes",
                        "maxConcurrency",
                        "maxConnections",
                        "hKeepAlivePeriod",
                        "hMaxReusableSecs",
                    ] {
                        let v = &xmux[field];
                        if v.is_string() || v.is_u64() {
                            limits[field] = v.clone()
                        }
                    }
                    settings["xmux"] = limits;
                }
                options["extra"] = settings;
            }
            stream["xhttpSettings"] = options;
        }
        "grpc" => {
            stream["grpcSettings"] = strings(&src["grpcSettings"], &["serviceName", "authority"])
        }
        _ => return None,
    }
    stream["network"] = json!(network);
    let security = src["security"].as_str().unwrap_or("none");
    match security {
        "reality" => {
            let reality = &src["realitySettings"];
            let key = reality["password"]
                .as_str()
                .or_else(|| reality["publicKey"].as_str())?;
            if key.is_empty() {
                return None;
            }
            stream["realitySettings"] = strings(
                reality,
                &[
                    "serverName",
                    "fingerprint",
                    "shortId",
                    "spiderX",
                    "mldsa65Verify",
                ],
            );
            stream["realitySettings"]["password"] = json!(key);
        }
        "tls" => {
            let tls = &src["tlsSettings"];
            stream["tlsSettings"] =
                strings(tls, &["serverName", "fingerprint", "verifyPeerCertByName"]);
            if let Some(alpn) = tls["alpn"].as_array() {
                stream["tlsSettings"]["alpn"] =
                    json!(alpn.iter().filter_map(Value::as_str).collect::<Vec<_>>());
            }
        }
        "none" => {}
        _ => return None,
    }
    stream["security"] = json!(security);
    if !src["finalmask"].is_null() {
        let [mask] = src["finalmask"]["tcp"].as_array()?.as_slice() else {
            return None;
        };
        if mask["type"] != "fragment" {
            return None;
        }
        stream["finalmask"] = json!({"tcp":[{"type":"fragment","settings":strings(&mask["settings"],&["delay","length","packets"])}]});
    }
    account["address"] = json!(address);
    account["port"] = json!(port);
    Some(
        json!({"protocol":node["protocol"],"tag":"vpn","settings":account,"streamSettings":stream}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const URI: &str = "vless://12345678-1234-1234-1234-123456789abc@example.org:443?security=reality&pbk=example&sid=ab&flow=xtls-rprx-vision#Test%20VPN";
    #[test]
    fn service_rechecks_saved_outbounds() {
        let mut s = parse(URI).unwrap().remove(0);
        assert!(s.valid_for_service());
        s.routes
            .push(json!({"domain":["domain:ru"],"outboundTag":"direct"}));
        assert!(s.valid_for_service());
        s.routes[0]["domain"] = json!(["ext:untrusted.dat:rules"]);
        assert!(!s.valid_for_service());
        s.routes.clear();
        s.outbound["streamSettings"]["sockopt"] = json!({"interface":"other"});
        assert!(!s.valid_for_service());
    }
    #[test]
    fn subscription_usage() {
        let info = Info::from_header("upload=8; Download = 10;total=100; expire=1800000000");
        assert_eq!(info.used, Some(18));
        assert_eq!(info.total, Some(100));
        assert_eq!(info.expire, Some(1800000000));
        assert!(info.updated > 0);
        for header in [
            "",
            "upload=5;expire=0;total=0",
            "upload=18446744073709551615;download=2;total=abc",
        ] {
            let info = Info::from_header(header);
            assert_eq!((info.used, info.total, info.expire), (None, None, None));
        }
    }
    #[test]
    fn shadowsocks_subscription() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let encoded =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:p@ss:word");
        let ss = link(&format!("ss://{encoded}@[::1]:8388/#SS%20test")).unwrap();
        assert_eq!(ss.name, "SS test");
        let target =
            json!({"address":"::1","port":8388,"method":"aes-256-gcm","password":"p@ss:word"});
        assert_eq!(ss.outbound["settings"], target);
        let k = STANDARD.encode([1; 32]);
        assert!(
            shadowsocks(&json!({"method":"2022-blake3-aes-256-gcm","password":format!("{k}:{k}")}))
                .is_some()
        );
        assert!(
            shadowsocks(&json!({"method":"2022-blake3-aes-256-gcm","password":format!("{k}:")}))
                .is_none()
        );
        let p = json!({"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[target]},
            "streamSettings":{"sockopt":{"interface":"other"}}}]});
        assert_eq!(profile(&p).unwrap().outbound, ss.outbound);
        for bad in [
            "ss://none:pass@localhost:80",
            "ss://2022-blake3-aes-128-gcm:short@localhost:80",
            "ss://aes-256-gcm:x@localhost:80/?plugin=obfs-local",
            "ss://aes-256-gcm:x@localhost:0",
        ] {
            assert!(link(bad).is_none());
        }
        let modern =
            link("ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@127.0.0.1:8388")
                .unwrap();
        for node in [ss, modern] {
            let config = crate::core::server_config(&node, 0, &[], 0).unwrap();
            let mut child = Command::new("dist/xray.exe")
                .args(["run", "-test", "-config", "stdin:"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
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
    }
    #[test]
    fn hysteria_subscription() {
        let server = &parse("hy2://user:p%40ss@example.org?sni=test.org#Game").unwrap()[0];
        assert!(server.hysteria());
        assert_eq!(
            server.outbound["streamSettings"]["hysteriaSettings"]["auth"],
            "user:p@ss"
        );
        assert_eq!(server.outbound["settings"]["port"], 443);
        assert!(parse("hysteria2://secret@example.org?insecure=1").is_err());
        assert!(parse("hy2://example.org").is_err());
    }
    #[test]
    fn encoded_and_plain() {
        for text in [
            URI.to_string(),
            STANDARD.encode(URI),
            STANDARD_NO_PAD.encode(URI),
        ] {
            let servers = parse(&text).unwrap();
            assert_eq!(servers[0].name, "Test VPN");
            assert_eq!(
                servers[0].outbound["streamSettings"]["realitySettings"]["shortId"],
                "ab"
            );
        }
    }
    #[test]
    fn rebuilds_only_single_vless() {
        let mut v = link(URI).unwrap().outbound;
        v["streamSettings"]["sockopt"] = json!({"interface":"other"});
        v["sendThrough"] = json!("127.0.0.1");
        let profiles =
            json!([{"outbounds":[v,v]},{"remarks":"Node","outbounds":[{"protocol":"freedom"},v]}]);
        let servers = parse(&profiles.to_string()).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].outbound, link(URI).unwrap().outbound);
    }
    #[test]
    fn imports_balancer_without_inheriting_its_routing() {
        let mut first = link(URI).unwrap().outbound;
        first["tag"] = json!("proxy-a");
        let mut second = first.clone();
        second["tag"] = json!("proxy-b");
        second["streamSettings"]["network"] = json!("xhttp");
        second["streamSettings"]["xhttpSettings"] = json!({"mode":"stream-one","extra":{"xmux":{"maxConnections":0},"downloadSettings":{"address":"test.invalid"}}});
        let mut p = json!({"outbounds":[first,second],"routing":{"balancers":[{
            "tag":"WL_Balancer","selector":["proxy"],"fallbackTag":"proxy-b","strategy":{"type":"leastLoad"}
        }]}});
        let server = profile(&p).unwrap();
        assert!(server.wl);
        assert_eq!(server.nodes().count(), 2);
        assert_eq!(server.preferred, 1);
        let extra = &server.alternatives[0]["streamSettings"]["xhttpSettings"]["extra"];
        assert_eq!(extra, &json!({"xmux":{"maxConnections":0}}));
        p["outbounds"][1]["streamSettings"]["sockopt"] = json!({"dialerProxy":"external"});
        assert!(profile(&p).is_none());
    }
    #[test]
    fn rejects_invalid() {
        assert!(fetch("http://example.org/secret").is_err());
        for body in [
            "{}",
            "[]",
            "not a subscription",
            "vless://@example.org:443",
            "vless://id@example.org:0",
        ] {
            assert!(parse(body).is_err());
        }
    }
}
