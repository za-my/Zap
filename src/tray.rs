use anyhow::{Result, ensure};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{Shell::*, WindowsAndMessaging::*},
};

const CALLBACK: u32 = WM_APP + 0x5a;
const ICON_ID: u32 = 1;

pub enum Action {
    Show,
    Toggle,
    Quit,
}

#[derive(Default, Clone, Copy, PartialEq)]
struct Status {
    english: bool,
    active: bool,
    busy: bool,
    retrying: bool,
}

impl Status {
    fn tip(self) -> &'static str {
        if self.retrying {
            return if self.english {
                "Zap — Reconnecting…"
            } else {
                "Zap — Переподключение…"
            };
        }
        match (self.english, self.busy, self.active) {
            (true, true, _) => "Zap — Working…",
            (false, true, _) => "Zap — Выполняется…",
            (true, _, true) => "Zap — Connected",
            (false, _, true) => "Zap — Подключено",
            (true, _, false) => "Zap — Disconnected",
            (false, _, false) => "Zap — Отключено",
        }
    }
}

// Zap has one main window. Windows calls the subclass on its owning thread,
// including during native menu tracking, when GPUI must not be reentered.
thread_local! {
    static STATUS: Cell<Status> = Cell::default();
    static ACTIONS: RefCell<VecDeque<Action>> = const { RefCell::new(VecDeque::new()) };
    static REGISTERED: Cell<bool> = const { Cell::new(false) };
}

pub struct Tray {
    hwnd: HWND,
    taskbar_created: u32,
}

impl Tray {
    pub fn new(hwnd: isize) -> Result<Self> {
        let hwnd = hwnd as HWND;
        ensure!(!hwnd.is_null() && !REGISTERED.get(), "Invalid tray window");
        unsafe {
            let module = GetModuleHandleW(null());
            let resource = ICON_ID as usize as *const u16;
            let large = LoadIconW(module, resource);
            let small = LoadImageW(
                module,
                resource,
                IMAGE_ICON,
                GetSystemMetrics(SM_CXSMICON),
                GetSystemMetrics(SM_CYSMICON),
                LR_SHARED,
            );
            ensure!(!small.is_null() && !large.is_null(), "Missing Zap icon");
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, large as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, small as isize);
            let taskbar_created = RegisterWindowMessageW(windows_sys::w!("TaskbarCreated"));
            ensure!(
                taskbar_created != 0
                    && SetWindowSubclass(
                        hwnd,
                        Some(callback),
                        CALLBACK as usize,
                        taskbar_created as usize
                    ) != 0,
                "Tray callback unavailable"
            );
            let tray = Self {
                hwnd,
                taskbar_created,
            };
            // Explorer normally runs at lower integrity than an elevated VPN.
            for message in [CALLBACK, taskbar_created] {
                ChangeWindowMessageFilterEx(hwnd, message, MSGFLT_ALLOW, null_mut());
            }
            STATUS.set(Status::default());
            ensure!(notify(hwnd, NIM_ADD), "Tray icon unavailable");
            Ok(tray)
        }
    }

    pub fn update(&self, english: bool, active: bool, busy: bool, retrying: bool) {
        let status = Status {
            english,
            active,
            busy,
            retrying,
        };
        if STATUS.replace(status) != status {
            notify(self.hwnd, NIM_MODIFY);
        }
    }

    pub fn poll(&self) -> Option<Action> {
        ACTIONS.with_borrow_mut(VecDeque::pop_front)
    }

    pub fn hide(&self) {
        if REGISTERED.get() || notify(self.hwnd, NIM_ADD) {
            unsafe {
                ShowWindow(self.hwnd, SW_HIDE);
            }
        }
    }

    pub fn show(&self) {
        unsafe {
            let mode = if IsIconic(self.hwnd) != 0 {
                SW_RESTORE
            } else {
                SW_SHOW
            };
            ShowWindow(self.hwnd, mode);
            SetForegroundWindow(self.hwnd);
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            RemoveWindowSubclass(self.hwnd, Some(callback), CALLBACK as usize);
            for message in [CALLBACK, self.taskbar_created] {
                ChangeWindowMessageFilterEx(self.hwnd, message, MSGFLT_RESET, null_mut());
            }
        }
        if REGISTERED.get() {
            notify(self.hwnd, NIM_DELETE);
        }
        ACTIONS.with_borrow_mut(VecDeque::clear);
    }
}

fn notify(hwnd: HWND, operation: NOTIFY_ICON_MESSAGE) -> bool {
    let mut icon = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: ICON_ID,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: CALLBACK,
        hIcon: unsafe { SendMessageW(hwnd, WM_GETICON, ICON_SMALL as usize, 0) as HICON },
        ..Default::default()
    };
    for (dst, src) in icon.szTip.iter_mut().zip(STATUS.get().tip().encode_utf16()) {
        *dst = src;
    }
    let ok = unsafe { Shell_NotifyIconW(operation, &icon) } != 0;
    REGISTERED.set(ok && operation != NIM_DELETE);
    ok
}

unsafe extern "system" fn callback(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    id: usize,
    created: usize,
) -> LRESULT {
    if msg == CALLBACK && wp == ICON_ID as usize {
        let action = match lp as u32 {
            WM_LBUTTONUP | NIN_SELECT => Some(Action::Show),
            WM_RBUTTONUP | WM_CONTEXTMENU => menu(hwnd, STATUS.get()),
            _ => None,
        };
        if let Some(action) = action {
            ACTIONS.with_borrow_mut(|actions| actions.push_back(action));
        }
        return 0;
    }
    if msg == created as u32 && !notify(hwnd, NIM_ADD) {
        // Never strand a hidden window when Explorer cannot recreate the icon.
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
        }
    }
    if msg == WM_NCDESTROY {
        notify(hwnd, NIM_DELETE);
        unsafe {
            RemoveWindowSubclass(hwnd, Some(callback), id);
        }
    }
    unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
}

fn menu(hwnd: HWND, status: Status) -> Option<Action> {
    let label = |ru, en| if status.english { en } else { ru };
    let toggle = if status.retrying {
        label("Отменить повтор", "Cancel retry")
    } else if status.active {
        label("Отключить", "Disconnect")
    } else {
        label("Подключить", "Connect")
    };
    unsafe {
        let mut pt = POINT::default();
        if GetCursorPos(&mut pt) == 0 {
            return None;
        }
        let popup = CreatePopupMenu();
        if popup.is_null() {
            return None;
        }
        for (index, text) in [
            (1, label("Открыть Zap", "Open Zap")),
            (2, toggle),
            (3, label("Выйти", "Quit")),
        ] {
            if index == 3 {
                AppendMenuW(popup, MF_SEPARATOR, 0, null());
            }
            let wide: Vec<_> = text.encode_utf16().chain([0]).collect();
            let flag = if index == 2 && status.busy {
                MF_GRAYED
            } else {
                MF_STRING
            };
            AppendMenuW(popup, flag, index, wide.as_ptr());
        }
        SetMenuDefaultItem(popup, 1, 0);
        SetForegroundWindow(hwnd);
        let command = TrackPopupMenu(
            popup,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(popup);
        match command {
            1 => Some(Action::Show),
            2 if !status.busy => Some(Action::Toggle),
            3 => Some(Action::Quit),
            _ => None,
        }
    }
}
