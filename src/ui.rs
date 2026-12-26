use super::*;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::time::{Duration, Instant};
use tray::{Action, Tray};

const BASE: u32 = 0x141415;
const SIDE: u32 = 0x101011;
const LINE: u32 = 0x29292c;
const TEXT: u32 = 0xededed;
const DIM: u32 = 0xa7a7ae;
const MUTED: u32 = 0x929299;
const COLORS: [u32; 8] = [
    0x6ee7b7, 0x68def5, 0x89b4ff, 0xb7a0ff, 0xff95cd, 0xff937d, 0xffcf70, 0xededef,
];
fn color(i: usize) -> u32 {
    COLORS.get(i).copied().unwrap_or(COLORS[0])
}
const SELECT: u32 = 0x232325;
const BACKOFF: [u64; 3] = [2, 5, 12];

#[derive(Default)]
struct Retry {
    attempt: usize,
    deadline: Option<Instant>,
}
impl Retry {
    fn schedule(&mut self, now: Instant) {
        self.deadline = BACKOFF
            .get(self.attempt)
            .map(|d| now + Duration::from_secs(*d));
        self.attempt += 1;
    }
}

pub struct Zap {
    active: Network,
    data: Profile,
    tray: Option<Tray>,
    settings: Option<usize>,
    adding: bool,
    probes: Option<std::sync::mpsc::Receiver<ping::Update>>,
    times: Vec<ping::Timing>,
    url_ping: bool,
    query: Option<String>,
    starred: bool,
    sort: usize,
    ip: String,
    checking_ip: bool,
    update: String,
    traffic: system::Traffic,
    processes: Vec<String>,
    session: Option<core::Session>,
    guard: Option<guard::Guard>,
    pool: Vec<String>,
    since: Instant,
    busy: Option<&'static str>,
    retry: Retry,
    config: Option<serde_json::Value>,
    error: String,
    last_exit: String,
    focus: FocusHandle,
}

fn row() -> Div {
    div().flex().items_center().gap_2()
}
fn col() -> Div {
    div().flex().flex_col()
}
fn text(s: impl IntoElement, color: u32, size: f32) -> Div {
    div().text_color(rgb(color)).text_size(px(size)).child(s)
}
fn meta(s: impl IntoElement) -> Div {
    text(s, DIM, 13.)
}
fn heading(s: impl IntoElement) -> Div {
    text(s, TEXT, 20.)
}
fn button(id: impl Into<ElementId>, label: impl IntoElement) -> Stateful<Div> {
    row()
        .id(id)
        .cursor_pointer()
        .border_1()
        .bg(rgb(0x212123))
        .border_color(rgb(0x414145))
        .rounded(px(8.))
        .h(px(36.))
        .justify_center()
        .px_2()
        .text_size(px(14.))
        .hover(|s| s.bg(rgb(0x333337)).border_color(rgb(MUTED)))
        .active(|s| s.bg(rgb(0x151517)))
        .child(label)
}
fn choice(
    accent: u32,
    id: impl Into<ElementId>,
    selected: bool,
    label: impl IntoElement,
) -> Stateful<Div> {
    row()
        .id(id)
        .cursor_pointer()
        .h(px(36.))
        .flex_shrink_0()
        .px_2()
        .rounded(px(6.))
        .text_color(rgb(DIM))
        .when(selected, |s| s.bg(rgb(SELECT)).text_color(rgb(TEXT)))
        .hover(|s| s.bg(rgb(0x29292b)).text_color(rgb(TEXT)))
        .child(text(if selected { "›" } else { " " }, accent, 20.).w(px(12.)))
        .child(label)
}
fn name(value: &str) -> &str {
    let v = value.trim_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '🇦'..='🇿' | '⚡' | '🚀' | '🎮' | '💳' | '️' | '⬇' | '⚪' | '☁'
            )
    });
    if v == "Обходы белых списков" {
        return "Авто | Белые списки";
    }
    if v.is_empty() { value } else { v }
}
fn clipboard(cx: &App) -> String {
    cx.read_from_clipboard()
        .and_then(|i| i.text())
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn visible(
    data: &Profile,
    times: &[ping::Timing],
    query: &str,
    starred: bool,
    sort: usize,
) -> Vec<usize> {
    let query = query.trim().to_lowercase();
    let mut ids: Vec<_> = data
        .servers
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            (!starred || data.favorites.contains(&s.name))
                && name(&s.name).to_lowercase().contains(&query)
        })
        .map(|(i, _)| i)
        .collect();
    match sort {
        1 => ids.sort_by_key(|&i| times.get(i).and_then(|t| t.best).unwrap_or(u64::MAX)),
        2 => ids.sort_by_cached_key(|&i| name(&data.servers[i].name).to_lowercase()),
        _ => {}
    }
    ids
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
impl Zap {
    fn usage(&self) -> String {
        let info = &self.data.info;
        let mut parts = Vec::new();
        if let Some(used) = info.used {
            let gb = |n: u64| n as f64 / 1073741824.;
            let mut s = format!("{:.1}", gb(used));
            if let Some(total) = info.total {
                s.push_str(&format!(" / {:.1}", gb(total)))
            }
            parts.push(format!("{} {}", s, self.tr("ГиБ", "GiB")));
        }
        if let Some(expire) = info.expire {
            let days = expire.saturating_sub(now()).div_ceil(86400);
            parts.push(if days == 0 {
                self.tr("Истекла", "Expired").into()
            } else {
                format!("{days} {}", self.tr("дн. осталось", "days left"))
            });
        }
        parts.join(" · ")
    }
    fn check_release(&mut self, cx: &mut Context<Self>) {
        if self.update == "…" {
            return;
        }
        self.update = "…".into();
        cx.notify();
        let task = cx.background_spawn(async { system::latest_release() });
        cx.spawn(async move |this, cx| {
            let latest = task.await;
            let _ = this.update(cx, |s, cx| {
                s.update = match latest {
                    Some(tag) if tag.is_empty() => s.tr("Нет релизов", "No releases").into(),
                    Some(tag) if tag == env!("CARGO_PKG_VERSION") => {
                        s.tr("Уже установлена", "Up to date").into()
                    }
                    Some(tag) => format!("{} v{tag}", s.tr("Последняя", "Latest")),
                    None => s.tr("Нет данных · gh", "Unavailable · gh").into(),
                };
                cx.notify()
            });
        })
        .detach()
    }
    fn check_ip(&mut self, cx: &mut Context<Self>) {
        if self.checking_ip || self.busy.is_some() {
            return;
        }
        let i = self.data.selected;
        let Some(server) = self.data.servers.get(i).cloned() else {
            return;
        };
        self.ip.clear();
        self.checking_ip = true;
        cx.notify();
        let task = cx.background_spawn(async move { ping::exit_ip(&server) });
        cx.spawn(async move |this, cx| {
            let ip = task.await;
            let _ = this.update(cx, |s, cx| {
                s.checking_ip = false;
                if s.data.selected == i && s.busy.is_none() {
                    s.ip = ip
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| s.tr("Нет ответа", "No response").into());
                }
                cx.notify()
            });
        })
        .detach()
    }
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut error = String::new();
        let data = Profile::load().unwrap_or_else(|_| {
            error = "Не удалось прочитать профиль Windows".into();
            Profile::default()
        });
        let tray = match HasWindowHandle::window_handle(window).map(|h| h.as_raw()) {
            Ok(RawWindowHandle::Win32(w)) => Tray::new(w.hwnd.get()).ok(),
            _ => None,
        };
        if tray.is_none() {
            error = "Трей недоступен. Закрытие окна завершит Zap".into()
        }
        let weak = cx.weak_entity();
        window.on_window_should_close(cx, move |_, cx| {
            weak.update(cx, |s, _| {
                if !s.data.exit_on_close
                    && let Some(t) = &s.tray
                {
                    t.hide();
                    return false;
                }
                true
            })
            .unwrap_or(true)
        });
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        cx.spawn(async move |this, cx| {
            let mut tick = 0;
            let mut startup = std::env::args_os().nth(1);
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(200))
                    .await;
                tick = (tick + 1) % 5;
                if this
                    .update(cx, |s, cx| {
                        if let Some(arg) = startup.take() {
                            if arg == "--tray"
                                && let Some(t) = &s.tray
                            {
                                t.hide()
                            }
                            if arg == "--connect"
                                && unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
                            {
                                s.connect(cx)
                            }
                        }
                        s.receive_pings(cx);
                        if let Some(t) = &s.tray {
                            t.update(
                                s.data.english,
                                s.session.is_some(),
                                s.busy.is_some(),
                                s.retry.deadline.is_some()
                                    || s.guard.is_some() && s.session.is_none(),
                            );
                            match t.poll() {
                                Some(Action::Show) => t.show(),
                                Some(Action::Quit) => {
                                    s.session.take();
                                    cx.quit();
                                    return;
                                }
                                Some(Action::Toggle) => s.power(cx),
                                None => {}
                            }
                        }
                        if tick == 0 {
                            s.watch(cx)
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
        Self {
            active: data.network.clone(),
            data,
            tray,
            settings: None,
            adding: false,
            probes: None,
            times: Vec::new(),
            url_ping: false,
            query: None,
            starred: false,
            sort: 0,
            ip: String::new(),
            checking_ip: false,
            update: String::new(),
            traffic: Default::default(),
            processes: Vec::new(),
            session: None,
            guard: None,
            pool: Vec::new(),
            since: Instant::now(),
            busy: None,
            retry: Retry::default(),
            config: None,
            error,
            last_exit: String::new(),
            focus,
        }
    }
    fn tr(&self, ru: &'static str, en: &'static str) -> &'static str {
        if self.data.english { en } else { ru }
    }
    fn intent(&self) -> bool {
        self.session.is_some() || self.retry.deadline.is_some() || self.guard.is_some()
    }
    fn pending(&self) -> bool {
        self.intent()
            && (self.active != self.data.network
                || self.active.failover && self.pool != self.data.favorites)
    }
    fn editable(&mut self, cx: &mut Context<Self>) -> bool {
        self.error.clear();
        cx.notify();
        self.busy.is_none()
    }
    fn can_import(&mut self, cx: &mut Context<Self>) -> bool {
        cx.notify();
        self.error.clear();
        if self.intent() {
            self.error = "Обновление подписки доступно после отключения".into()
        }
        !self.intent() && self.busy.is_none()
    }
    fn save(&mut self, cx: &mut Context<Self>) {
        if self.data.save().is_err() {
            self.error = "Изменения не сохранены на диске".into()
        }
        cx.notify()
    }
    fn import(&mut self, url: String, cx: &mut Context<Self>) {
        if self.probes.is_some() || self.checking_ip {
            self.error = self
                .tr(
                    "Дождитесь завершения проверки",
                    "Wait for the probe to finish",
                )
                .into();
            cx.notify();
            return;
        }
        if !self.can_import(cx) {
            return;
        }
        self.busy = Some("Загрузка подписки…");
        let task = cx.background_spawn(async move {
            let result = import::fetch_with_info(&url);
            (url, result)
        });
        cx.spawn(async move |this, cx| {
            let (url, result) = task.await;
            let _ = this.update(cx, |s, cx| {
                s.busy = None;
                match result {
                    Ok((servers, info)) => {
                        s.data.refresh(url, servers, info);
                        s.query = None;
                        s.starred = false;
                        s.times.clear();
                        s.url_ping = false;
                        s.ip.clear();
                        s.adding = false;
                        s.save(cx)
                    }
                    Err(e) => s.error = e.to_string(),
                }
                cx.notify()
            });
        })
        .detach()
    }

    fn power(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        cx.notify();
        self.error.clear();
        let waiting = self.retry.deadline.is_some();
        self.retry = Retry::default();
        self.config = None;
        let guard = self.guard.take();
        if waiting || (guard.is_some() && self.session.is_none()) {
            return;
        }
        if let Some(session) = self.session.take() {
            self.busy = Some("Отключение…");
            let task = cx.background_spawn(async move {
                drop(session);
                drop(guard)
            });
            cx.spawn(async move |this, cx| {
                task.await;
                let _ = this.update(cx, |s, cx| {
                    s.busy = None;
                    cx.notify()
                });
            })
            .detach();
        } else {
            self.connect(cx)
        }
    }
    fn connect(&mut self, cx: &mut Context<Self>) {
        if self.data.servers.is_empty() {
            self.settings = None;
            return;
        };
        let config = match self.data.connection(self.data.selected) {
            Ok(v) => v,
            Err(e) => {
                self.settings = Some(1);
                self.error = e.to_string();
                return;
            }
        };
        if system::adapter().is_some() {
            self.error = self
                .tr(
                    "Адаптер Zap уже занят. Проверьте службу и другие окна.",
                    "Zap adapter in use. Check the service and other windows.",
                )
                .into();
            if let Some(t) = &self.tray {
                t.show()
            }
            return;
        }
        if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } == 0 {
            if system::elevate() {
                cx.quit();
                return;
            }
            self.error = "Для TUN запустите Zap от имени администратора".into();
            if let Some(t) = &self.tray {
                t.show()
            }
            return;
        }
        self.pool = self.data.favorites.clone();
        self.active = self.data.network.clone();
        self.config = Some(config);
        self.launch(cx)
    }
    fn ping(&mut self, url: bool, cx: &mut Context<Self>) {
        if !url && self.guard.is_some() {
            self.error = self
                .tr(
                    "Прямой TCP-пинг заблокирован. Используйте URL.",
                    "Direct TCP blocked. Use URL.",
                )
                .into();
            cx.notify();
            return;
        }
        if self.busy.is_some() {
            return;
        }
        if self.probes.is_some() {
            if self.url_ping == url {
                self.probes = None;
                self.times.clear();
                self.url_ping = false;
                cx.notify()
            }
            return;
        }
        self.error.clear();
        let servers = self.data.servers.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.probes = Some(rx);
        self.url_ping = url;
        self.times = servers
            .iter()
            .map(|s| {
                if url {
                    ping::Timing {
                        left: 1,
                        best: None,
                    }
                } else {
                    ping::Timing::new(s)
                }
            })
            .collect();
        cx.background_spawn(async move {
            if url {
                ping::measure_url(&servers, tx)
            } else {
                ping::measure(&servers, tx)
            }
        })
        .detach();
        cx.notify();
    }
    fn receive_pings(&mut self, cx: &mut Context<Self>) {
        use std::sync::mpsc::TryRecvError;
        let Some(rx) = &self.probes else { return };
        loop {
            match rx.try_recv() {
                Ok((i, ms)) => {
                    self.times[i].record(ms);
                    cx.notify()
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.probes = None;
                    cx.notify();
                    break;
                }
            }
        }
    }
    fn select(&mut self, i: usize, cx: &mut Context<Self>) {
        if i == self.data.selected || self.busy.is_some() {
            return;
        }
        self.error.clear();
        cx.notify();
        self.ip.clear();
        if !self.intent() {
            self.data.selected = i;
            self.save(cx);
            return;
        }
        let next = match self.data.connection(i) {
            Ok(c) => c,
            Err(e) => {
                self.error = e.to_string();
                return;
            }
        };
        self.busy = Some("Переключение…");
        self.retry = Retry::default();
        let old = self.session.take();
        let previous = self.config.clone();
        let task = cx.background_spawn(async move { core::Session::switch(old, previous, next) });
        cx.spawn(async move |this, cx| {
            let (session, result) = task.await;
            let _ = this.update(cx, |s, cx| {
                s.busy = None;
                s.session = session;
                s.traffic = Default::default();
                match result {
                    Ok(config) => {
                        s.pool = s.data.favorites.clone();
                        s.active = s.data.network.clone();
                        s.config = Some(config);
                        s.since = Instant::now();
                        s.data.selected = i;
                        s.protect();
                        s.save(cx)
                    }
                    Err(e) => {
                        s.error = e.to_string();
                        if s.session.is_none() {
                            s.retry.schedule(Instant::now())
                        } else if s.guard.is_some() {
                            s.protect()
                        }
                    }
                }
                cx.notify()
            });
        })
        .detach()
    }
    fn protect(&mut self) {
        if !self.active.kill_switch {
            self.guard = None;
            return;
        }
        match guard::protect() {
            Ok(g) => self.guard = Some(g),
            Err(_) => {
                self.session.take();
                self.retry = Retry::default();
                self.error = self
                    .tr(
                        "Не удалось включить Kill Switch. VPN остановлен.",
                        "Could not enable Kill Switch. VPN stopped.",
                    )
                    .into();
                if let Some(t) = &self.tray {
                    t.show()
                }
            }
        }
    }
    fn launch(&mut self, cx: &mut Context<Self>) {
        let Some(config) = self.config.clone() else {
            return;
        };
        self.busy = Some("Подключение…");
        let start = cx.background_spawn(async move {
            let mut cfg = config;
            if cfg["inbounds"][0]["protocol"] == "tun" {
                core::prepare(&mut cfg)?
            }
            core::Session::start(&cfg).map(|child| (child, cfg))
        });
        cx.spawn(async move |this, cx| {
            let result = start.await;
            let _ = this.update(cx, |s, cx| {
                s.busy = None;
                match result {
                    Ok((session, cfg)) => {
                        s.config = Some(cfg);
                        s.traffic = Default::default();
                        s.session = Some(session);
                        s.since = Instant::now();
                        s.error.clear();
                        s.protect()
                    }
                    Err(e) => {
                        s.error = e.to_string();
                        if s.retry.attempt > 0 {
                            s.retry.schedule(Instant::now())
                        }
                        if s.retry.deadline.is_none()
                            && let Some(t) = &s.tray
                        {
                            t.show()
                        }
                    }
                }
                cx.notify()
            });
        })
        .detach()
    }
    fn watch(&mut self, cx: &mut Context<Self>) {
        let now = Instant::now();
        if let Some(at) = self.retry.deadline {
            if now >= at {
                self.retry.deadline = None;
                self.launch(cx)
            }
            cx.notify();
            return;
        }
        let Some(session) = &mut self.session else {
            return;
        };
        match session.exit() {
            Ok(None) => {
                self.traffic.tick();
                if self.error == "Не удалось проверить состояние Xray" {
                    self.error.clear()
                }
                if self.since.elapsed().as_secs() >= 120 {
                    self.retry = Retry::default()
                }
            }
            Err(_) => self.error = "Не удалось проверить состояние Xray".into(),
            Ok(Some(reason)) => {
                self.session = None;
                self.last_exit = reason;
                self.retry.schedule(now);
                self.error = "Соединение прервано".into();
                if self.retry.deadline.is_none()
                    && let Some(t) = &self.tray
                {
                    t.show()
                }
            }
        }
        cx.notify();
    }
    fn rule(&mut self, value: String, cx: &mut Context<Self>) {
        if !self.editable(cx) {
            return;
        }
        match core::normalize(&value) {
            Err(e) => self.error = e.to_string(),
            Ok(rule) if self.data.network.rules.contains(&rule) => {
                self.error = "Уже в списке".into()
            }
            Ok(rule) => {
                self.data.network.rules.push(rule);
                self.save(cx)
            }
        }
    }
    fn browse(&mut self, by_name: bool, cx: &mut Context<Self>) {
        if !self.editable(cx) {
            return;
        }
        let files = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Выбрать .exe".into()),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = files.await
                && let Some(p) = paths.first()
            {
                let _ = this.update(cx, |s, cx| {
                    if !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
                        s.error = "Выберите файл .exe".into();
                        cx.notify();
                        return;
                    }
                    let value = if by_name {
                        p.file_name().unwrap()
                    } else {
                        p.as_os_str()
                    };
                    s.rule(value.to_string_lossy().to_string(), cx)
                });
            }
        })
        .detach()
    }

    fn modes(&self) -> [&'static str; 3] {
        if self.data.english {
            ["All apps", "Only listed", "Except listed"]
        } else {
            ["Все приложения", "Только выбранные", "Кроме выбранных"]
        }
    }
    fn sections(&self) -> [&'static str; 9] {
        if self.data.english {
            [
                "General",
                "Routing",
                "DNS",
                "Appearance",
                "Address rules",
                "Diagnostics",
                "Profiles",
                "Running apps",
                "Protection",
            ]
        } else {
            [
                "Основные",
                "Маршрутизация",
                "DNS",
                "Оформление",
                "Правила адресов",
                "Диагностика",
                "Профили",
                "Запущенные приложения",
                "Защита",
            ]
        }
    }
    fn servers(&self, cx: &Context<Self>) -> Div {
        let empty = self.data.servers.is_empty();
        let title = if self.data.url.starts_with("https://sub.conn-liberty.net/") {
            "Liberty VPN"
        } else {
            self.tr("Подписка", "Subscription")
        };
        let ids = visible(
            &self.data,
            &self.times,
            self.query.as_deref().unwrap_or_default(),
            self.starred,
            self.sort,
        );
        let usage = self.usage();
        let mut list = col()
            .size_full()
            .p_4()
            .gap_2()
            .child(
                row()
                    .px_2()
                    .h(px(36.))
                    .flex_shrink_0()
                    .child(div().flex_1().truncate().child(title))
                    .when(!empty, |h| {
                        h.child(meta(format!("{}/{}", ids.len(), self.data.servers.len())))
                    }),
            )
            .when(!usage.is_empty(), |v| {
                v.child(meta(usage).px_2().truncate())
            })
            .when(!empty, |h| {
                h.child(
                    row()
                        .gap_1()
                        .flex_shrink_0()
                        .child(
                            button(
                                "ping",
                                if self.probes.is_some() && !self.url_ping {
                                    "TCP ×"
                                } else {
                                    "TCP"
                                },
                            )
                            .on_click(cx.listener(|s, _, _, cx| s.ping(false, cx))),
                        )
                        .child(
                            button(
                                "url",
                                if self.probes.is_some() && self.url_ping {
                                    "URL ×"
                                } else {
                                    "URL"
                                },
                            )
                            .on_click(cx.listener(|s, _, _, cx| s.ping(true, cx))),
                        )
                        .child(
                            button("refresh", self.tr("Обновить", "Refresh")).on_click(
                                cx.listener(|s, _, _, cx| s.import(s.data.url.clone(), cx)),
                            ),
                        )
                        .child(
                            button(
                                "replace",
                                if self.adding {
                                    self.tr("Отмена", "Cancel")
                                } else {
                                    self.tr("Заменить", "Replace")
                                },
                            )
                            .on_click(cx.listener(|s, _, _, cx| {
                                if s.can_import(cx) {
                                    s.adding = !s.adding
                                }
                            })),
                        ),
                )
            });
        if !empty && !self.adding {
            let search = self
                .query
                .as_ref()
                .map(|q| format!("{q}▏"))
                .unwrap_or_else(|| self.tr("Поиск  Ctrl+F", "Find  Ctrl+F").into());
            list = list.child(
                row()
                    .gap_1()
                    .flex_shrink_0()
                    .child(
                        button("find", div().truncate().flex_1().child(search))
                            .min_w_0()
                            .flex_1()
                            .on_click(cx.listener(|s, _, _, cx| {
                                s.query.get_or_insert_default();
                                cx.notify()
                            })),
                    )
                    .when(self.query.is_some(), |r| {
                        r.child(button("clear", "×").on_click(cx.listener(|s, _, _, cx| {
                            s.query = None;
                            cx.notify()
                        })))
                    })
                    .child(
                        button(
                            "favorites",
                            text(
                                if self.starred { "★" } else { "☆" },
                                if self.starred {
                                    color(self.data.accent)
                                } else {
                                    TEXT
                                },
                                19.,
                            ),
                        )
                        .on_click(cx.listener(|s, _, _, cx| {
                            s.starred = !s.starred;
                            cx.notify()
                        })),
                    )
                    .child(
                        button(
                            "sort",
                            [
                                self.tr("Порядок", "Original"),
                                self.tr("Пинг ↑", "Ping ↑"),
                                self.tr("Имя ↑", "Name ↑"),
                            ][self.sort],
                        )
                        .on_click(cx.listener(|s, _, _, cx| {
                            s.sort = (s.sort + 1) % 3;
                            cx.notify()
                        })),
                    ),
            );
            if ids.is_empty() {
                list = list.child(meta(self.tr("Нет совпадений", "No matches")).p_2())
            }
        }
        if empty || self.adding {
            list = list.child(
                col()
                    .p_2()
                    .gap_3()
                    .child(meta(if empty {
                        self.tr(
                            "Скопируйте HTTPS-ссылку подписки",
                            "Copy your HTTPS subscription link",
                        )
                    } else {
                        self.tr(
                            "Новая подписка заменит текущую",
                            "The new subscription replaces the current one",
                        )
                    }))
                    .child(
                        button(
                            "import",
                            self.tr("Вставить из буфера", "Paste from clipboard"),
                        )
                        .on_click(cx.listener(|s, _, _, cx| s.import(clipboard(cx), cx))),
                    ),
            );
        }
        list.when(!empty, |v| {
            v.child(
                col()
                    .id("servers")
                    .gap_1()
                    .min_h_0()
                    .flex_1()
                    .overflow_y_scroll()
                    .children(ids.into_iter().map(|i| {
                        let node = &self.data.servers[i];
                        let on = self.data.favorites.contains(&node.name);
                        row()
                            .gap_1()
                            .flex_shrink_0()
                            .child(
                                text(
                                    if on { "★" } else { "☆" },
                                    if on { color(self.data.accent) } else { MUTED },
                                    19.,
                                )
                                .id(("star", i))
                                .px_1()
                                .cursor_pointer()
                                .hover(|v| v.text_color(rgb(TEXT)))
                                .on_click(cx.listener(
                                    move |s, _, _, cx| {
                                        if !s.editable(cx) {
                                            return;
                                        }
                                        let name = &s.data.servers[i].name;
                                        if s.data.favorites.contains(name) {
                                            s.data.favorites.retain(|v| v != name)
                                        } else {
                                            s.data.favorites.push(name.clone())
                                        }
                                        s.save(cx)
                                    },
                                )),
                            )
                            .child(
                                choice(
                                    color(self.data.accent),
                                    ("server", i),
                                    i == self.data.selected,
                                    div()
                                        .truncate()
                                        .flex_1()
                                        .child(name(&node.name).to_string()),
                                )
                                .min_w_0()
                                .flex_1()
                                .when(!node.alternatives.is_empty(), |v| {
                                    v.child(meta(format!("×{}", node.alternatives.len() + 1)))
                                })
                                .when(node.hysteria() && !self.url_ping, |v| v.child(meta("UDP")))
                                .when_some(
                                    self.times
                                        .get(i)
                                        .filter(|_| self.url_ping || !node.hysteria()),
                                    |v, time| {
                                        v.child(meta(match time.best {
                                            Some(t) => format!("{} {}", t, self.tr("мс", "ms")),
                                            None if time.left > 0 => "…".into(),
                                            None => self.tr("нет", "n/a").to_owned(),
                                        }))
                                    },
                                )
                                .on_click(cx.listener(move |s, _, _, cx| s.select(i, cx))),
                            )
                    })),
            )
        })
    }
    fn line(&self, label: &'static str, value: impl IntoElement) -> Div {
        row()
            .min_h(px(36.))
            .child(meta(label).w(px(128.)))
            .child(value)
    }
    fn connection(&self, cx: &Context<Self>) -> Div {
        let server = self.data.servers.get(self.data.selected);
        let elapsed = self.since.elapsed().as_secs();
        let active = self.session.is_some();
        let network = if self.intent() {
            &self.active
        } else {
            &self.data.network
        };
        let status = if let Some(b) = self.busy {
            self.message(b).to_owned()
        } else if let Some(at) = self.retry.deadline {
            format!(
                "{} {}s · {}/3",
                self.tr("Повтор через", "Retry in"),
                at.saturating_duration_since(Instant::now()).as_secs() + 1,
                self.retry.attempt
            )
        } else if active {
            let mut label = self.tr("Туннель активен", "Tunnel active").to_owned();
            if self.guard.is_some() {
                label.push_str(" · Kill Switch")
            }
            if self
                .config
                .as_ref()
                .is_some_and(|c| c["observatory"].is_object())
            {
                label.push_str(" · Auto")
            }
            label
        } else if self.guard.is_some() {
            self.tr(
                "Kill Switch · сеть заблокирована",
                "Kill Switch · network blocked",
            )
            .into()
        } else {
            self.tr("Отключено", "Disconnected").to_owned()
        };
        let action = if self.busy.is_some() {
            self.tr("Подождите…", "Working…")
        } else if self.retry.deadline.is_some() {
            self.tr("Отменить повтор", "Cancel retry")
        } else if active {
            self.tr("Отключить", "Disconnect")
        } else if self.guard.is_some() {
            self.tr("Снять блокировку", "Release lock")
        } else if server.is_none() {
            self.tr("Вставить подписку", "Paste subscription")
        } else {
            if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() == 0 } {
                self.tr("Подключить · UAC", "Connect · UAC")
            } else {
                self.tr("Подключить", "Connect")
            }
        };
        col()
            .p_5()
            .size_full()
            .gap_2()
            .child(
                row()
                    .h_8()
                    .child(text(
                        if active { "●" } else { "○" },
                        if active { color(self.data.accent) } else { DIM },
                        16.,
                    ))
                    .child(status)
                    .child(div().flex_1())
                    .when(active, |v| {
                        v.child(meta(format!(
                            "{:02}:{:02}:{:02}",
                            elapsed / 3600,
                            elapsed / 60 % 60,
                            elapsed % 60
                        )))
                    }),
            )
            .child(
                col()
                    .py_3()
                    .gap_2()
                    .border_y_1()
                    .border_color(rgb(LINE))
                    .child(
                        row().child(text("›", color(self.data.accent), 28.)).child(
                            text(
                                server
                                    .map(|s| name(&s.name))
                                    .unwrap_or(self.tr("Нет сервера", "No server"))
                                    .to_owned(),
                                TEXT,
                                24.,
                            )
                            .truncate()
                            .flex_1(),
                        ),
                    )
                    .child(meta(
                        server
                            .map(|s| {
                                if s.outbound["protocol"] == "shadowsocks" {
                                    return format!(
                                        "  Shadowsocks / {}",
                                        s.outbound["settings"]["method"].as_str().unwrap_or("AEAD")
                                    );
                                }
                                if s.hysteria() {
                                    return "  Hysteria 2 / QUIC / TLS".into();
                                }
                                if !s.alternatives.is_empty() {
                                    return format!(
                                        "  VLESS / {} / {} {}",
                                        self.tr("Автовыбор", "Auto"),
                                        s.alternatives.len() + 1,
                                        self.tr("узл.", "nodes")
                                    );
                                }
                                let st = &s.outbound["streamSettings"];
                                format!(
                                    "  VLESS / {} / {}",
                                    st["network"].as_str().unwrap_or("tcp").to_uppercase(),
                                    st["security"].as_str().unwrap_or("none").to_uppercase()
                                )
                            })
                            .unwrap_or_else(|| {
                                self.tr("Добавьте подписку слева", "Add a subscription on the left")
                                    .to_owned()
                            }),
                    )),
            )
            .child(
                col()
                    .child(self.line(
                        self.tr("Маршрут", "Route"),
                        self.modes()[network.mode as usize],
                    ))
                    .child(self.line("DNS", core::DNS[network.dns].0))
                    .when_some(self.traffic.rate.filter(|_| active), |v, [down, up]| {
                        v.child(self.line(
                            self.tr("Трафик TUN", "TUN traffic"),
                            format!(
                                "↓ {:.1}  ↑ {:.1} {}",
                                down as f64 / 1048576.,
                                up as f64 / 1048576.,
                                self.tr("МиБ/с", "MiB/s")
                            ),
                        ))
                    })
                    .when(server.is_some(), |v| {
                        v.child(
                            row()
                                .h_10()
                                .child(
                                    button(
                                        "ip",
                                        if self.checking_ip {
                                            "IP…"
                                        } else {
                                            self.tr("Проверить IP", "Server exit IP")
                                        },
                                    )
                                    .on_click(cx.listener(|s, _, _, cx| s.check_ip(cx))),
                                )
                                .child(meta(self.ip.clone()).min_w_0().flex_1().truncate()),
                        )
                    })
                    .when(network.provider_routes, |v| {
                        v.child(self.line(
                            self.tr("Провайдер", "Provider"),
                            if server.is_some_and(|s| !s.routes.is_empty()) {
                                self.tr("Правила включены", "Rules enabled")
                            } else {
                                self.tr("Нет правил", "No rules")
                            },
                        ))
                    }),
            )
            .child(div().flex_1())
            .when(!self.last_exit.is_empty(), |v| {
                v.child(meta(format!(
                    "{}  {}",
                    self.tr("Последний сбой", "Last exit"),
                    self.last_exit
                )))
            })
            .child(
                row()
                    .id("connect")
                    .cursor_pointer()
                    .rounded(px(8.))
                    .h(px(44.))
                    .flex_shrink_0()
                    .px_4()
                    .bg(rgb(if self.busy.is_some() {
                        DIM
                    } else {
                        color(self.data.accent)
                    }))
                    .text_color(rgb(BASE))
                    .hover(|s| s.opacity(0.86))
                    .child(div().flex_1().child(action))
                    .child("↵ Enter")
                    .on_click(cx.listener(|s, _, _, cx| s.primary(cx))),
            )
    }
    fn primary(&mut self, cx: &mut Context<Self>) {
        if self.data.servers.is_empty() {
            self.import(clipboard(cx), cx)
        } else {
            self.power(cx)
        }
    }
    fn palette(&self, dots: bool, cx: &Context<Self>) -> Div {
        let selected = color(if dots {
            self.data.dots
        } else {
            self.data.accent
        });
        row()
            .gap_2()
            .children(COLORS.into_iter().enumerate().map(|(i, c)| {
                div()
                    .id((if dots { "dots" } else { "accent" }, i))
                    .size(px(32.))
                    .rounded_full()
                    .border_1()
                    .border_color(rgb(if selected == c { TEXT } else { LINE }))
                    .p_1()
                    .cursor_pointer()
                    .hover(|s| s.border_color(rgb(TEXT)))
                    .child(
                        div()
                            .size_full()
                            .rounded_full()
                            .bg(rgb(c))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(text(if selected == c { "✓" } else { "" }, BASE, 14.)),
                    )
                    .on_click(cx.listener(move |s, _, _, cx| {
                        if dots {
                            s.data.dots = i
                        } else {
                            s.data.accent = i
                        }
                        s.save(cx)
                    }))
            }))
            .child(meta(format!("#{:06X}", selected)))
    }
    fn action_label(&self, action: core::Action) -> &'static str {
        match action {
            core::Action::Vpn => self.tr("Через VPN", "Via VPN"),
            core::Action::Direct => self.tr("Напрямую", "Direct"),
            core::Action::Block => self.tr("Блокировать", "Block"),
        }
    }

    fn running(&mut self, cx: &mut Context<Self>) {
        self.processes.clear();
        let task = cx.background_spawn(async { system::processes() });
        cx.spawn(async move |this, cx| {
            let list = task.await;
            let _ = this.update(cx, |s, cx| {
                if s.settings != Some(7) {
                    return;
                }
                match list {
                    Ok(p) => s.processes = p,
                    Err(_) => {
                        s.error = s
                            .tr("Нет списка процессов", "Process list unavailable")
                            .into()
                    }
                }
                cx.notify()
            });
        })
        .detach()
    }
    fn preferences(&self, i: usize, cx: &Context<Self>) -> Div {
        let mut panel = col()
            .p_6()
            .gap_3()
            .size_full()
            .child(heading(self.sections()[i]));
        match i {
            0 => {
                panel = panel
                    .child(meta(self.tr("Язык интерфейса", "Language")))
                    .child(
                        row().children(["Русский", "English"].into_iter().enumerate().map(
                            |(i, l)| {
                                choice(
                                    color(self.data.accent),
                                    ("lang", i),
                                    self.data.english == (i == 1),
                                    l,
                                )
                                .on_click(cx.listener(
                                    move |s, _, _, cx| {
                                        s.data.english = i == 1;
                                        s.error.clear();
                                        s.save(cx)
                                    },
                                ))
                            },
                        )),
                    )
                    .child(meta(self.tr("При закрытии окна", "When closing the window")).mt_4())
                    .children(
                        [
                            self.tr("Свернуть в трей", "Hide in tray"),
                            self.tr("Завершить Zap", "Quit Zap"),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(i, l)| {
                            choice(
                                color(self.data.accent),
                                ("close", i),
                                self.data.exit_on_close == (i == 1),
                                l,
                            )
                            .on_click(cx.listener(
                                move |s, _, _, cx| {
                                    s.data.exit_on_close = i == 1;
                                    s.save(cx)
                                },
                            ))
                        }),
                    )
                    .child(meta(self.tr(
                        "Полный выход из меню трея отключает VPN",
                        "Quit from the tray menu to disconnect and exit",
                    )));
            }
            1 => {
                panel = panel
                    .child(
                        col()
                            .gap_1()
                            .children(self.modes().into_iter().enumerate().map(|(i, m)| {
                                choice(
                                    color(self.data.accent),
                                    ("mode", i),
                                    self.data.network.mode == i as u8,
                                    m,
                                )
                                .on_click(cx.listener(
                                    move |s, _, _, cx| {
                                        if s.editable(cx) {
                                            s.data.network.mode = i as u8;
                                            s.save(cx)
                                        }
                                    },
                                ))
                            })),
                    )
                    .child(
                        button(
                            "provider",
                            format!(
                                "{} {}",
                                if self.data.network.provider_routes {
                                    "[x]"
                                } else {
                                    "[ ]"
                                },
                                self.tr("Правила провайдера", "Provider rules")
                            ),
                        )
                        .on_click(cx.listener(|s, _, _, cx| {
                            if s.editable(cx) {
                                s.data.network.provider_routes = !s.data.network.provider_routes;
                                s.save(cx)
                            }
                        })),
                    )
                    .child(meta(self.tr(
                        "Выберите .exe или вставьте имя либо путь",
                        "Pick an .exe or paste a name or path",
                    )))
                    .child(
                        row()
                            .gap_2()
                            .child(
                                button("byname", self.tr("По имени", "By name"))
                                    .on_click(cx.listener(|s, _, _, cx| s.browse(true, cx))),
                            )
                            .child(
                                button("bypath", self.tr("По пути", "By path"))
                                    .on_click(cx.listener(|s, _, _, cx| s.browse(false, cx))),
                            )
                            .child(
                                button("paste", self.tr("Вставить", "Paste"))
                                    .on_click(cx.listener(|s, _, _, cx| s.rule(clipboard(cx), cx))),
                            ),
                    )
                    .child(
                        col()
                            .id("rules")
                            .min_h_0()
                            .flex_1()
                            .overflow_y_scroll()
                            .children(self.data.network.rules.iter().enumerate().map(|(i, r)| {
                                row()
                                    .py_2()
                                    .flex_shrink_0()
                                    .border_t_1()
                                    .border_color(rgb(LINE))
                                    .child(
                                        col()
                                            .min_w_0()
                                            .flex_1()
                                            .child(
                                                div().truncate().child(
                                                    r.rsplit('/').next().unwrap().to_owned(),
                                                ),
                                            )
                                            .when(r.contains('/'), |v| {
                                                v.child(meta(r.replace('/', "\\")).truncate())
                                            }),
                                    )
                                    .child(
                                        button(("del", i), self.tr("Удалить", "Remove")).on_click(
                                            cx.listener(move |s, _, _, cx| {
                                                if s.editable(cx) {
                                                    s.data.network.rules.remove(i);
                                                    s.save(cx)
                                                }
                                            }),
                                        ),
                                    )
                            })),
                    );
            }
            8 => {
                let net = &self.data.network;
                let toggle = |id: &'static str, enabled: bool, label: &'static str| {
                    choice(
                        color(self.data.accent),
                        id,
                        enabled,
                        format!("[{}] {label}", if enabled { "x" } else { " " }),
                    )
                };
                let pool = self.tr("Резерв из избранного", "Favorite server fallback");
                let info=self.tr(
                    "Xray выбирает самый быстрый доступный узел из выбранного сервера и избранного. Проверка через прокси каждые 30 с.",
                    "Xray picks the fastest available node among the selected server and favorites. Probes via proxy every 30 s."
                );
                let limits=self.tr(
                    "После запуска TUN блокирует новые соединения вне него, включая локальную сеть. Исключения — Xray и localhost. Прямые правила Xray сохраняются.",
                    "After TUN starts, blocks new connections outside it, including LAN. Xray and localhost are exempt. Xray bypass rules still apply."
                );
                let release=self.tr(
                    "Отключение и выход из Zap снимают защиту. После неудачных повторов нажмите «Снять блокировку».",
                    "Disconnecting or exiting Zap releases the lock. After failed retries use Release lock."
                );
                panel = panel
                    .child(toggle("failover", net.failover, pool).on_click(cx.listener(
                        |s, _, _, cx| {
                            if s.editable(cx) {
                                s.data.network.failover = !s.data.network.failover;
                                s.save(cx)
                            }
                        },
                    )))
                    .child(meta(info))
                    .child(
                        toggle("kill", net.kill_switch, "Kill Switch · beta").on_click(
                            cx.listener(|s, _, _, cx| {
                                if s.editable(cx) {
                                    s.data.network.kill_switch = !s.data.network.kill_switch;
                                    s.save(cx)
                                }
                            }),
                        ),
                    )
                    .child(meta(limits))
                    .child(meta(release));
            }
            6 => {
                panel = panel
                    .child(meta(self.tr(
                        "Скопируйте имя. Профиль хранит правила, DNS и защиту.",
                        "Copy a name to save routing, DNS and protection.",
                    )))
                    .child(
                        button(
                            "snapshot",
                            self.tr("Сохранить под именем из буфера", "Save with clipboard name"),
                        )
                        .on_click(cx.listener(|s, _, _, cx| {
                            if !s.editable(cx) {
                                return;
                            }
                            let n = clipboard(cx);
                            if n.is_empty()
                                || n.chars().count() > 40
                                || n.contains("://")
                                || n.chars().any(char::is_control)
                            {
                                s.error = s
                                    .tr(
                                        "Нужно имя до 40 символов",
                                        "Copy a name of up to 40 characters",
                                    )
                                    .into();
                            } else if s.data.presets.iter().any(|(label, _)| label == &n) {
                                s.error = s.tr("Имя занято", "Name already used").into();
                            } else {
                                s.data.presets.push((n, s.data.network.clone()));
                                s.save(cx)
                            }
                        })),
                    )
                    .child(
                        col()
                            .id("presets")
                            .min_h_0()
                            .flex_1()
                            .gap_2()
                            .overflow_y_scroll()
                            .children(self.data.presets.iter().enumerate().map(|(i, (n, p))| {
                                row()
                                    .flex_shrink_0()
                                    .child(div().truncate().flex_1().child(n.clone()))
                                    .child(
                                        button(
                                            ("apply", i),
                                            if p == &self.data.network {
                                                self.tr("Выбран", "Current")
                                            } else {
                                                self.tr("Применить", "Apply")
                                            },
                                        )
                                        .on_click(
                                            cx.listener(move |s, _, _, cx| {
                                                if s.editable(cx) {
                                                    s.data.network = s.data.presets[i].1.clone();
                                                    s.save(cx)
                                                }
                                            }),
                                        ),
                                    )
                                    .child(
                                        button(("remove-preset", i), self.tr("Удалить", "Remove"))
                                            .on_click(cx.listener(move |s, _, _, cx| {
                                                if s.editable(cx) {
                                                    s.data.presets.remove(i);
                                                    s.save(cx)
                                                }
                                            })),
                                    )
                            })),
                    );
            }
            7 => {
                panel = panel
                    .child(
                        row()
                            .child(
                                button("rescan", self.tr("Обновить", "Refresh"))
                                    .on_click(cx.listener(|s, _, _, cx| s.running(cx))),
                            )
                            .child(meta(self.tr(
                                "Добавить в правила приложений",
                                "Add to application rules",
                            ))),
                    )
                    .child(
                        col()
                            .id("processes")
                            .min_h_0()
                            .flex_1()
                            .overflow_y_scroll()
                            .children(self.processes.iter().enumerate().map(|(i, path)| {
                                let exe = path.rsplit('\\').next().unwrap();
                                let normalized = path.replace('\\', "/");
                                row()
                                    .flex_shrink_0()
                                    .py_2()
                                    .border_t_1()
                                    .border_color(rgb(LINE))
                                    .child(
                                        col()
                                            .min_w_0()
                                            .flex_1()
                                            .child(div().truncate().child(exe.to_owned()))
                                            .child(meta(path.clone()).truncate()),
                                    )
                                    .children(
                                        [self.tr("По имени", "Name"), self.tr("По пути", "Path")]
                                            .into_iter()
                                            .enumerate()
                                            .map(|(kind, label)| {
                                                let value = if kind == 0 {
                                                    exe
                                                } else {
                                                    normalized.as_str()
                                                }
                                                .to_owned();
                                                let added =
                                                    self.data.network.rules.contains(&value);
                                                button(
                                                    ("proc", i * 2 + kind),
                                                    if added { "✓" } else { label },
                                                )
                                                .on_click(cx.listener(move |s, _, _, cx| {
                                                    s.rule(value.clone(), cx)
                                                }))
                                            }),
                                    )
                            })),
                    );
            }
            5 => {
                let yes = |ok| {
                    if ok {
                        self.tr("Да", "Yes")
                    } else {
                        self.tr("Нет", "No")
                    }
                };
                let dir = std::env::current_exe().unwrap_or_default();
                let [down, up] = self.traffic.total;
                let minutes = now().saturating_sub(self.data.info.updated) / 60;
                let complete = ["xray.exe", "wintun.dll", "geoip.dat", "geosite.dat"]
                    .iter()
                    .all(|f| dir.with_file_name(f).is_file());
                let note=self.tr(
                    "URL — запрос через отдельный прокси. IP группы может отличаться от текущего выхода TUN.",
                    "URL uses a separate proxy. Group exit IP can differ from TUN."
                );
                let updates =
                    button("updates", "GitHub ↗").on_click(cx.listener(|_, _, _, cx| {
                        cx.open_url("https://github.com/za-my/Zap/releases")
                    }));
                let check = button("check-release", self.tr("Обновления", "Check updates"))
                    .on_click(cx.listener(|s, _, _, cx| s.check_release(cx)));
                panel = panel
                    .gap_1()
                    .child(self.line(
                        self.tr("Админ", "Elevated"),
                        yes(unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }),
                    ))
                    .child(self.line("TUN / Zap", yes(system::adapter().is_some())))
                    .child(self.line("Xray", yes(self.session.is_some())))
                    .child(self.line(
                        self.tr("Сеанс, МиБ", "Session MiB"),
                        format!(
                            "↓ {:.1}  ↑ {:.1}",
                            down as f64 / 1048576.,
                            up as f64 / 1048576.
                        ),
                    ))
                    .child(self.line(
                        self.tr("Файлы", "Assets"),
                        if complete {
                            "OK"
                        } else {
                            self.tr("Неполный комплект", "Missing files")
                        },
                    ))
                    .when(self.data.info.updated > 0, |v| {
                        v.child(self.line(
                            self.tr("Подписка", "Subscription"),
                            format!("{} {}", minutes, self.tr("мин. назад", "min ago")),
                        ))
                    })
                    .child(self.line(
                        self.tr("Сбой", "Last exit"),
                        if self.last_exit.is_empty() {
                            "—".to_string()
                        } else {
                            self.last_exit.clone()
                        },
                    ))
                    .child(meta(note))
                    .child(
                        row()
                            .child(check)
                            .child(updates)
                            .child(meta(self.update.clone()).truncate().min_w_0().flex_1()),
                    );
            }
            4 => {
                panel = panel
                    .child(meta(self.tr(
                        "Из буфера — домен, IP, CIDR, geoip:ru, geosite:google",
                        "Paste a domain, IP, CIDR, geoip:ru or geosite:google",
                    )))
                    .child(
                        row().gap_2().children(
                            [core::Action::Vpn, core::Action::Direct, core::Action::Block]
                                .into_iter()
                                .enumerate()
                                .map(|(i, a)| {
                                    button(("add-address", i), self.action_label(a)).on_click(
                                        cx.listener(move |s, _, _, cx| {
                                            if !s.editable(cx) {
                                                return;
                                            }
                                            let Some(target) = core::destination(&clipboard(cx))
                                            else {
                                                s.error = s
                                                    .tr(
                                                        "Нужен домен, IP, CIDR, GeoIP или GeoSite в буфере",
                                                        "Copy a domain, IP, CIDR, GeoIP or GeoSite first",
                                                    )
                                                    .into();
                                                return;
                                            };
                                            let rules = &mut s.data.network.destinations;
                                            if let Some(rule) =
                                                rules.iter_mut().find(|r| r.0 == target)
                                            {
                                                rule.1 = a
                                            } else {
                                                rules.push((target, a))
                                            }
                                            s.save(cx)
                                        }),
                                    )
                                }),
                        ),
                    )
                    .child(meta(self.tr(
                        "После приложений, сверху вниз. Домены включают поддомены.",
                        "After app rules, top to bottom. Includes subdomains.",
                    )))
                    .child(
                        col()
                            .id("addresses")
                            .min_h_0()
                            .flex_1()
                            .overflow_y_scroll()
                            .children(self.data.network.destinations.iter().enumerate().map(
                                |(i, (address, a))| {
                                    row()
                                        .gap_2()
                                        .py_2()
                                        .flex_shrink_0()
                                        .border_t_1()
                                        .border_color(rgb(LINE))
                                        .child(
                                            div()
                                                .min_w_0()
                                                .flex_1()
                                                .truncate()
                                                .child(address.clone()),
                                        )
                                        .child(meta(self.action_label(*a)))
                                        .child(
                                            button(
                                                ("remove-address", i),
                                                self.tr("Удалить", "Remove"),
                                            )
                                            .on_click(
                                                cx.listener(move |s, _, _, cx| {
                                                    if s.editable(cx) {
                                                        s.data.network.destinations.remove(i);
                                                        s.save(cx)
                                                    }
                                                }),
                                            ),
                                        )
                                },
                            )),
                    );
            }
            3 => {
                panel = panel
                    .child(meta(self.tr("Акцент интерфейса", "Interface accent")))
                    .child(self.palette(false, cx))
                    .child(meta(self.tr("Цвет Gravity", "Gravity color")).mt_4())
                    .child(self.palette(true, cx))
                    .child(
                        row().mt_3().child(
                            choice(
                                color(self.data.accent),
                                "gravity",
                                !self.data.no_gravity,
                                if self.data.no_gravity {
                                    self.tr("Gravity выключен", "Gravity off")
                                } else {
                                    self.tr("Gravity включён", "Gravity on")
                                },
                            )
                            .on_click(cx.listener(|s, _, _, cx| {
                                s.data.no_gravity = !s.data.no_gravity;
                                s.save(cx)
                            })),
                        ),
                    );
            }
            _ => {
                panel = panel
                    .child(meta(self.tr("DNS-серверы туннеля", "Tunnel DNS servers")))
                    .children(core::DNS.iter().enumerate().map(|(i, (n, pair))| {
                        choice(
                            color(self.data.accent),
                            ("dns", i),
                            i == self.data.network.dns,
                            div().w(px(104.)).child(*n),
                        )
                        .child(meta(pair.join("  ")))
                        .on_click(cx.listener(move |s, _, _, cx| {
                            if s.editable(cx) {
                                s.data.network.dns = i;
                                s.save(cx)
                            }
                        }))
                    }))
                    .child(
                        meta(self.tr(
                            "Запросы на порт 53 внутри TUN идут через VPN во всех режимах",
                            "Port 53 traffic inside TUN uses the VPN in every mode",
                        ))
                        .mt_4(),
                    );
            }
        }
        panel
    }
    fn message<'a>(&self, s: &'a str) -> &'a str {
        if !self.data.english {
            return s;
        }
        match s {
            "Переключение…" => "Switching…",
            "Загрузка подписки…" => "Loading subscription…",
            "Подключение…" => "Connecting…",
            "Отключение…" => "Disconnecting…",
            "Обновление подписки доступно после отключения" => {
                "Subscription updates require disconnection"
            }
            "Добавьте приложение в список" => "Add an application first",
            "Для TUN запустите Zap от имени администратора" => {
                "Run Zap as administrator to use TUN"
            }
            "Уже в списке" => "Already listed",
            "Выберите файл .exe" => "Choose an .exe file",
            "Изменения не сохранены на диске" => {
                "Could not save changes"
            }
            "Не удалось прочитать профиль Windows" => {
                "Cannot read the Windows profile"
            }
            "Соединение прервано" => "Connection interrupted",
            "Не удалось проверить состояние Xray" => {
                "Unable to check Xray status"
            }
            "Трей недоступен. Закрытие окна завершит Zap" => {
                "Tray unavailable. Closing the window will exit Zap"
            }
            "Не удалось определить IP сервера до подключения" | "DNS не вернул адрес сервера" => {
                "Could not resolve the server address"
            }
            "Не удалось запустить xray.exe" => "Cannot launch xray.exe",
            "Xray не запустился. Проверьте права администратора и wintun.dll" => {
                "Xray start failed. Check administrator rights and wintun.dll"
            }
            "Не удалось загрузить подписку" => {
                "Could not download the subscription"
            }
            "Неверная ссылка подписки"
            | "Нужна HTTPS-ссылка подписки без логина и пароля"
            | "Проверьте конечный адрес подписки" => {
                "Paste a valid HTTPS subscription URL"
            }
            "Ошибка чтения подписки или размер больше 4 МБ" | "Подписка больше 4 МБ" => {
                "Subscription unreadable or larger than 4 MB"
            }
            "Неизвестный формат подписки"
            | "Повреждён JSON подписки"
            | "В подписке нет поддерживаемых серверов VLESS, Hysteria 2 или Shadowsocks" => {
                "No supported VLESS, Hysteria 2 or Shadowsocks servers in this subscription"
            }
            "Укажите полный путь с буквой диска"
            | "Укажите имя процесса или полный путь к .exe"
            | "Введите имя файла"
            | "Ожидается файл .exe" => "Enter an executable name or a full .exe path",
            _ => s,
        }
    }
}

impl Render for Zap {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let settings = self.settings.is_some();
        let top = row()
            .h(px(56.))
            .px_6()
            .gap_5()
            .flex_shrink_0()
            .border_b_1()
            .border_color(rgb(LINE))
            .child(text("› zap", TEXT, 20.))
            .child(meta(concat!("v", env!("CARGO_PKG_VERSION"))))
            .child(div().flex_1())
            .children(
                [
                    self.tr("Серверы", "Servers"),
                    self.tr("Настройки", "Settings"),
                ]
                .into_iter()
                .enumerate()
                .map(|(i, l)| {
                    let selected = settings == (i == 1);
                    row()
                        .id(("tab", i))
                        .cursor_pointer()
                        .h_full()
                        .text_color(rgb(if selected { TEXT } else { DIM }))
                        .hover(|s| s.text_color(rgb(TEXT)))
                        .border_b_2()
                        .border_color(rgb(if selected {
                            color(self.data.accent)
                        } else {
                            BASE
                        }))
                        .child(l)
                        .on_click(cx.listener(move |s, _, _, cx| {
                            s.settings = (i == 1).then_some(0);
                            s.error.clear();
                            cx.notify()
                        }))
                }),
            );
        let (left, right) = if let Some(i) = self.settings {
            (
                col().h_full().child(
                    col()
                        .id("side-list")
                        .overflow_y_scroll()
                        .p_4()
                        .gap_1()
                        .child(meta(self.tr("Настройки", "Settings")).p_2())
                        .children(self.sections().into_iter().enumerate().map(|(j, l)| {
                            choice(color(self.data.accent), ("section", j), i == j, l).on_click(
                                cx.listener(move |s, _, _, cx| {
                                    s.settings = Some(j);
                                    if j == 7 {
                                        s.running(cx)
                                    }
                                    s.error.clear();
                                    cx.notify()
                                }),
                            )
                        })),
                ),
                self.preferences(i, cx),
            )
        } else {
            (self.servers(cx), self.connection(cx))
        };
        col()
            .size_full()
            .track_focus(&self.focus)
            .bg(rgb(BASE))
            .text_color(rgb(TEXT))
            .font_family("Cascadia Mono")
            .text_size(px(15.))
            .on_key_down(cx.listener(|s, e: &KeyDownEvent, _, cx| {
                let k = &e.keystroke;
                if s.settings.is_none() && !s.adding {
                    if k.modifiers.control && matches!(k.key.as_str(), "f" | "а") {
                        s.query = Some(String::new());
                        cx.notify();
                        return;
                    }
                    if let Some(q) = &mut s.query {
                        match k.key.as_str() {
                            "escape" => s.query = None,
                            "enter" => {
                                if let Some(&i) =
                                    visible(&s.data, &s.times, q, s.starred, s.sort).first()
                                {
                                    s.query = None;
                                    s.select(i, cx)
                                }
                            }
                            "backspace" => {
                                q.pop();
                            }
                            "v" | "м" if k.modifiers.control => q.extend(
                                clipboard(cx).chars().filter(|c| !c.is_control()).take(100),
                            ),
                            "space" => q.push(' '),
                            _ if !k.modifiers.control && !k.modifiers.alt => {
                                if let Some(c) = &k.key_char {
                                    q.extend(c.chars().filter(|c| !c.is_control()))
                                }
                            }
                            _ => {}
                        }
                        if let Some(q) = &mut s.query {
                            q.truncate(q.char_indices().nth(100).map_or(q.len(), |(i, _)| i))
                        }
                        cx.notify();
                        return;
                    }
                }
                if e.is_held {
                    return;
                }
                match e.keystroke.key.as_str() {
                    "escape" => {
                        s.settings = None;
                        s.adding = false;
                        s.error.clear();
                        cx.notify()
                    }
                    "enter" if s.settings.is_none() => s.primary(cx),
                    "," if e.keystroke.modifiers.control => {
                        s.settings = Some(0);
                        cx.notify()
                    }
                    _ => {}
                }
            }))
            .child(top)
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .w(relative(if settings { 0.32 } else { 0.4 }))
                            .h_full()
                            .bg(rgb(SIDE))
                            .border_r_1()
                            .border_color(rgb(LINE))
                            .child(left),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .relative()
                            .overflow_hidden()
                            .id("gravity-panel")
                            .when(
                                !self.data.no_gravity && (!settings || self.settings == Some(3)),
                                |d| {
                                    d.on_hover(cx.listener(|_, _, _, cx| cx.notify()))
                                        .on_mouse_move(
                                            cx.listener(|_, _: &MouseMoveEvent, _, cx| cx.notify()),
                                        )
                                        .child(gravity::layer(
                                            color(self.data.dots),
                                            self.session.is_some().then_some(self.since),
                                        ))
                                },
                            )
                            .child(right),
                    ),
            )
            .child(
                row()
                    .px_6()
                    .min_h(px(40.))
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .child(if self.error.is_empty() {
                        meta(if self.pending() {
                            self.tr(
                                "Изменения вступят в силу при следующем подключении",
                                "Changes apply on next connection",
                            )
                        } else if settings {
                            self.tr("Esc  Назад", "Esc  Back")
                        } else {
                            self.tr(
                                "Ctrl+,  Настройки    TCP  Напрямую    URL  Через прокси",
                                "Ctrl+,  Settings    TCP  Direct    URL  Via proxy",
                            )
                        })
                        .into_any_element()
                    } else {
                        text(self.message(&self.error).to_owned(), 0xffa89a, 13.)
                            .flex_1()
                            .into_any_element()
                    })
                    .when(self.error.is_empty(), |v| {
                        v.child(div().flex_1()).child(text(
                            if self.session.is_some() {
                                "● TUN"
                            } else {
                                "○ TUN"
                            },
                            if self.session.is_some() {
                                color(self.data.accent)
                            } else {
                                MUTED
                            },
                            13.,
                        ))
                    }),
            )
    }
}

#[::core::prelude::v1::test]
fn list_keeps_indices_and_favorites() {
    let mut p = Profile::default();
    let nodes=import::parse("vless://user@a.test:80#Berlin\nvless://user@b.test:80#Atlanta\nvless://user@c.test:80#Oslo").unwrap();
    p.refresh("a".into(), nodes.clone(), Default::default());
    p.favorites.push("Berlin".into());
    let times = [Some(20), None, Some(12)].map(|best| ping::Timing { best, left: 0 });
    assert_eq!(visible(&p, &times, "", false, 1), [2, 0, 1]);
    assert_eq!(visible(&p, &times, "", false, 2), [1, 0, 2]);
    assert_eq!(visible(&p, &times, "BER", true, 0), [0]);
    p.refresh("a".into(), nodes.clone(), Default::default());
    assert_eq!(p.favorites.len(), 1);
    p.refresh("b".into(), nodes, Default::default());
    assert!(p.favorites.is_empty());
}

#[::core::prelude::v1::test]
fn retry_is_bounded_and_cancelable() {
    let mut r = Retry::default();
    let now = Instant::now();
    for delay in [2, 5, 12] {
        r.schedule(now);
        assert_eq!(r.deadline, Some(now + Duration::from_secs(delay)))
    }
    r.schedule(now);
    assert!(r.deadline.is_none());
    r = Retry::default();
    assert_eq!(r.attempt, 0);
    assert!(r.deadline.is_none());
}

#[::core::prelude::v1::test]
#[ignore = "Requires Windows desktop. Runs an isolated Xray with no listeners or routes."]
fn tray_recovery() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let passed = Arc::new(AtomicBool::new(false));
    let done = passed.clone();
    gpui_platform::application().run(move|cx|{
    cx.spawn(async move|cx|{
        cx.background_executor().timer(Duration::from_secs(14)).await;
        cx.update(|cx|cx.quit());
    }).detach();
    cx.open_window(WindowOptions{show:false,..Default::default()},move|window,cx|{
        cx.new(|cx|{
            let mut zap=Zap::new(window,cx);
            zap.tray.as_ref().unwrap().hide();
            let config=serde_json::json!({"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"protocol":"freedom"}]});
            let mut session=core::Session::start(&config).unwrap();
            session.interrupt_test_child().unwrap();
            zap.session=Some(session);
            zap.config=Some(config);
            cx.spawn(async move|this,cx|{
                for _ in 0..40{
                    cx.background_executor().timer(Duration::from_millis(250)).await;
                    let recovered=this.update(cx,|s,_|{
                        !s.last_exit.is_empty() && s.retry.attempt==1 && s.session.as_mut().is_some_and(|session|matches!(session.exit(),Ok(None)))
                    }).unwrap();
                    if recovered{
                        this.update(cx,|s,cx|{
                            assert!(s.editable(cx));
                            assert!(!s.pending());
                            s.data.network.provider_routes = !s.active.provider_routes;
                            assert!(s.pending());
                            assert_eq!(s.config.as_ref().unwrap()["outbounds"][0]["protocol"],"freedom");
                            s.power(cx);
                            assert!(!s.pending());
                        }).unwrap();
                        cx.background_executor().timer(Duration::from_secs(3)).await;
                        this.update(cx,|s,cx|{
                            done.store(!s.intent() && s.busy.is_none() && s.config.is_none(),Ordering::SeqCst);
                            cx.quit();
                        }).unwrap();
                        return
                    }
                }
            }).detach();
            zap
        })
    }).detach_and_log_err(cx)
 });
    assert!(
        passed.load(Ordering::SeqCst),
        "Automatic restart or explicit disconnect failed"
    );
}
