#![windows_subsystem = "windows"]
#[cfg(test)]
mod check;
mod core;
mod gravity;
mod guard;
mod import;
mod ping;
mod service;
mod storage;
mod system;
mod tray;
mod ui;
use gpui::{prelude::*, *};
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Profile {
    url: String,
    servers: Vec<import::Server>,
    #[serde(default)]
    info: import::Info,
    #[serde(default)]
    favorites: Vec<String>,
    #[serde(default)]
    presets: Vec<(String, Network)>,
    selected: usize,
    #[serde(flatten)]
    network: Network,
    #[serde(default)]
    english: bool,
    #[serde(default)]
    exit_on_close: bool,

    #[serde(default)]
    accent: usize,
    #[serde(default)]
    dots: usize,
    #[serde(default)]
    no_gravity: bool,
}
#[derive(Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct Network {
    mode: u8,
    #[serde(default)]
    failover: bool,
    #[serde(default)]
    kill_switch: bool,
    rules: Vec<String>,
    #[serde(default)]
    dns: usize,
    #[serde(default)]
    provider_routes: bool,
    #[serde(default)]
    destinations: Vec<(String, core::Action)>,
}

impl Profile {
    fn connection(&self, index: usize) -> anyhow::Result<serde_json::Value> {
        let network = &self.network;
        let mut server = self
            .servers
            .get(index)
            .ok_or_else(|| anyhow::anyhow!("Нет сервера"))?
            .clone();
        if network.failover {
            for (i, s) in self.servers.iter().enumerate() {
                if index != i && self.favorites.contains(&s.name) {
                    for node in s.nodes() {
                        if server.nodes().all(|n| n != node) {
                            server.alternatives.push(node.clone())
                        }
                    }
                }
            }
        }
        let mut cfg = core::connection_config(
            &server,
            network.mode,
            &network.rules,
            network.dns,
            network.provider_routes,
            &network.destinations,
        )?;
        if network.failover && !server.alternatives.is_empty() {
            cfg["routing"]["balancers"][0]["strategy"] = serde_json::json!({"type":"leastPing"});
            cfg.as_object_mut().unwrap().remove("burstObservatory");
            cfg["observatory"] = serde_json::json!({"subjectSelector":["proxy-"],"probeURL":"https://www.gstatic.com/generate_204","probeInterval":"30s","enableConcurrency":true});
        }
        Ok(cfg)
    }
    fn refresh(&mut self, url: String, servers: Vec<import::Server>, info: import::Info) {
        if self.url != url {
            self.favorites.clear();
        }
        let old = self.servers.get(self.selected);
        self.selected = servers
            .iter()
            .position(|v| old.is_some_and(|o| o.name == v.name))
            .unwrap_or(0);
        self.favorites
            .retain(|n| servers.iter().any(|s| &s.name == n));
        self.servers = servers;
        self.info = info;
        self.url = url;
    }
    fn load() -> anyhow::Result<Self> {
        let Some(bytes) = storage::load()? else {
            return Ok(Self::default());
        };
        let p: Self = serde_json::from_slice(&bytes)?;
        anyhow::ensure!(
            std::iter::once(&p.network)
                .chain(p.presets.iter().map(|(_, n)| n))
                .all(|n| n.mode <= 2 && n.dns < core::DNS.len())
                && p.selected < p.servers.len().max(1)
        );
        Ok(p)
    }
    fn save(&self) -> anyhow::Result<()> {
        storage::save(&serde_json::to_vec(self)?)
    }
}
fn main() {
    match std::env::args_os()
        .nth(1)
        .and_then(|a| a.into_string().ok())
        .as_deref()
    {
        Some("--service") => return service::dispatch(),
        Some("--snapshot") => std::process::exit(i32::from(service::snapshot().is_err())),
        _ => {}
    }
    gpui_platform::application().run(|cx| {
        cx.on_window_closed(|cx, _| cx.quit()).detach();
        let bounds = Bounds::centered(None, size(px(920.), px(600.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(820.), px(536.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Zap".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| ui::Zap::new(window, cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
