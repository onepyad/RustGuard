use super::{
    client::{Client, Snapshot},
    request::Request,
    sidebar,
    table::{Tab, Table},
};
use std::{
    cell::RefCell,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::EM_SETCUEBANNER, HiDpi::*, Input::KeyboardAndMouse::EnableWindow, Shell::*,
            WindowsAndMessaging::*,
        },
    },
    core::w,
};
const TABS: [Tab; 4] = [Tab::Blocked, Tab::Allow, Tab::Deny, Tab::History];
const TRAY: u32 = WM_APP + 10;
fn wide(v: &str) -> Vec<u16> {
    v.encode_utf16().chain([0]).collect()
}
fn read(h: HWND) -> String {
    let mut b = [0u16; 512];
    let len = unsafe { GetWindowTextW(h, b.as_mut_ptr(), 512) };
    String::from_utf16_lossy(&b[..len as usize])
}
fn put(h: HWND, text: &str) {
    unsafe {
        SetWindowTextW(h, wide(text).as_ptr());
    }
}
fn info(h: HWND, text: &str) {
    unsafe {
        MessageBoxW(
            h,
            wide(text).as_ptr(),
            w!("RustGuard"),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}
fn menu() -> HMENU {
    unsafe {
        let bar = CreateMenu();
        for (title, items) in [
            (
                "&Файл",
                vec![
                    (20, "Обновить\tF5"),
                    (21, "Синхронизировать"),
                    (23, "Свернуть в трей"),
                    (24, "Выход"),
                ],
            ),
            (
                "&Вид",
                vec![
                    (10, "Блокировки"),
                    (11, "Белый список"),
                    (12, "Чёрный список"),
                    (13, "Журнал"),
                ],
            ),
            (
                "&Мониторинг",
                sidebar::LABELS
                    .iter()
                    .enumerate()
                    .map(|(i, &s)| (100 + i, s))
                    .collect(),
            ),
            (
                "&Справка",
                vec![(22, "Состояние службы"), (25, "О программе")],
            ),
        ] {
            let sub = CreatePopupMenu();
            for (id, s) in items {
                AppendMenuW(sub, MF_STRING, id, wide(s).as_ptr());
            }
            AppendMenuW(bar, MF_POPUP, sub as usize, wide(title).as_ptr());
        }
        bar
    }
}

struct App {
    hwnd: HWND,
    scale: f32,
    font: HFONT,
    table: Table,
    tab: Tab,
    client: Client,
    snap: Option<Snapshot>,
    selected: Option<usize>,
    error: String,
    sidebar_x: i32,
}
thread_local! {static APP:RefCell<Option<App>>=const{RefCell::new(None)};}
impl App {
    fn px(&self, n: i32) -> i32 {
        (n as f32 * self.scale).round() as i32
    }
    fn child(&self, id: i32) -> HWND {
        unsafe { GetDlgItem(self.hwnd, id) }
    }
    fn new(h: HWND, scale: f32, client: Client) -> Self {
        // All HWNDs and GDI resources below belong to this window thread.
        unsafe {
            let font = CreateFontW(
                -(14. * scale) as i32,
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                w!("Segoe UI"),
            );
            let app = Self {
                hwnd: h,
                scale,
                font,
                table: Table::new(h, scale),
                tab: Tab::Blocked,
                client,
                snap: None,
                selected: None,
                error: "Подключение к службе…".into(),
                sidebar_x: 0,
            };
            for (id, text) in [
                (10, "Блокировки"),
                (11, "Белый список"),
                (12, "Чёрный список"),
                (13, "Журнал"),
                (20, "Обновить"),
                (21, "Синхронизация"),
                (22, "Служба"),
                (30, ""),
                (31, ""),
                (32, ""),
                (33, "Блокировать"),
                (34, "Снять блокировку"),
                (40, "Подключение к службе…"),
            ] {
                let edit = (30..=32).contains(&id);
                let class = if edit {
                    w!("EDIT")
                } else if id == 40 {
                    w!("STATIC")
                } else {
                    w!("BUTTON")
                };
                let extra = if edit {
                    ES_AUTOHSCROLL as u32
                } else if id == 40 {
                    0
                } else if id < 20 {
                    (BS_PUSHLIKE | BS_RADIOBUTTON) as u32
                } else {
                    0
                };
                let control = CreateWindowExW(
                    if edit { WS_EX_CLIENTEDGE } else { 0 },
                    class,
                    wide(text).as_ptr(),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | extra,
                    0,
                    0,
                    1,
                    1,
                    h,
                    id as HMENU,
                    null_mut(),
                    null(),
                );
                SendMessageW(control, WM_SETFONT, font as usize, 1);
            }
            for (id, msg) in [
                (30, "Поиск в таблице"),
                (31, "IP-адрес или сеть CIDR"),
                (32, "Срок, сек."),
            ] {
                SendMessageW(
                    app.child(id),
                    EM_SETCUEBANNER,
                    0,
                    wide(msg).as_ptr() as isize,
                );
            }
            SetTimer(h, 1, 150, None);
            app
        }
    }
    fn tray(&self, show: bool) -> bool {
        unsafe {
            let mut n: NOTIFYICONDATAW = std::mem::zeroed();
            n.cbSize = std::mem::size_of_val(&n) as u32;
            n.hWnd = self.hwnd;
            n.uID = 1;
            n.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
            n.uCallbackMessage = TRAY;
            n.hIcon = LoadIconW(null_mut(), IDI_SHIELD);
            let title = wide("RustGuard");
            n.szTip[..title.len()].copy_from_slice(&title);
            Shell_NotifyIconW(if show { NIM_ADD } else { NIM_DELETE }, &n) != 0
        }
    }
    fn layout(&mut self) {
        unsafe {
            let mut r = RECT::default();
            GetClientRect(self.hwnd, &mut r);
            let p = |n: i32| (n as f32 * self.scale).round() as i32;
            let w = (r.right as f32 / self.scale).round() as i32;
            let h = (r.bottom as f32 / self.scale).round() as i32;
            let left = w - 250;
            self.sidebar_x = p(left + 6);
            let mv = |id, x, y, width, height| {
                MoveWindow(self.child(id), p(x), p(y), p(width), p(height), 1);
            };
            for (id, x, width) in [(20, 10, 95), (21, 110, 145), (22, 260, 90)] {
                mv(id, x, 8, width, 28);
            }
            mv(30, left - 235, 9, 235, 26);
            for (id, x, width) in [(10, 10, 115), (11, 126, 133), (12, 260, 140), (13, 401, 96)] {
                mv(id, x, 45, width, 28);
            }
            self.table.resize(p(10), p(75), p(left - 10), p(h - 153));
            mv(31, 10, h - 68, left - 422, 27);
            mv(32, left - 405, h - 68, 100, 27);
            mv(33, left - 298, h - 69, 130, 29);
            mv(34, left - 162, h - 69, 162, 29);
            mv(40, 10, h - 27, w - 20, 23);
            InvalidateRect(self.hwnd, null(), 1);
        }
    }
    fn refresh(&mut self) {
        let live = self.snap.is_some();
        let allow = self.tab == Tab::Allow;
        unsafe {
            for i in 0..4 {
                SendMessageW(
                    self.child(10 + i),
                    BM_SETCHECK,
                    (self.tab == TABS[i as usize]) as usize,
                    0,
                );
            }
            for id in [21, 31, 32, 33, 34] {
                let active =
                    live && !(id == 32 && allow) && !(id == 34 && self.tab == Tab::History);
                EnableWindow(self.child(id), active as i32);
            }
        }
        put(
            self.child(33),
            if allow {
                "Доверять"
            } else {
                "Блокировать"
            },
        );
        put(
            self.child(34),
            if matches!(self.tab, Tab::Allow | Tab::Deny) {
                "Удалить из списка"
            } else {
                "Снять блокировку"
            },
        );
        let status = if let Some(s) = &self.snap {
            let mode = match s.status["mode"].as_str() {
                Some("enforce") => "Применение",
                Some("observe") => "Наблюдение",
                Some("cleanup") => "Очистка",
                _ => "Неизвестно",
            };
            let saved = if s.status["saved"] == true {
                "Настройки сохранены"
            } else {
                "Служба подключена"
            };
            let errors = s.status["firewall_errors"].as_array().map_or(0, Vec::len);
            format!(
                "{saved}     |     {mode}     |     Адресов по правилам: {}     |     Ошибки Firewall: {errors}",
                s.status["desired_count"]
            )
        } else {
            format!(
                "Служба не подключена     |     {}     |     Повтор через 4 с",
                self.error.lines().next().unwrap_or_default()
            )
        };
        put(self.child(40), &status);
        self.filter();
        unsafe {
            InvalidateRect(self.hwnd, null(), 0);
        }
    }
    fn filter(&mut self) {
        let filter = read(self.child(30));
        self.table.update(self.tab, self.snap.as_ref(), &filter);
    }
    fn paint(&self) {
        unsafe {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(self.hwnd, &mut ps);
            let modules = self
                .snap
                .as_ref()
                .and_then(|s| s.status["protocols"].as_array())
                .filter(|a| a.len() == 13);
            let enabled = std::array::from_fn(|i| {
                modules
                    .and_then(|m| {
                        m[i]["running"]
                            .as_bool()
                            .or_else(|| m[i]["enabled"].as_bool())
                    })
                    .unwrap_or(false)
            });
            sidebar::draw(
                dc,
                self.sidebar_x,
                self.px(8),
                self.px(235),
                self.scale,
                &enabled,
                &std::array::from_fn(|i| modules.is_some_and(|m| m[i]["error"].is_string())),
                modules.is_some(),
                self.selected,
            );
            EndPaint(self.hwnd, &ps);
        }
    }
    fn module(&mut self, i: usize) {
        self.selected = Some(i);
        unsafe {
            InvalidateRect(self.hwnd, null(), 0);
        }
        let Some(s) = self.snap.as_ref() else {
            info(
                self.hwnd,
                "Настройки доступны при подключении к GuardObserver.",
            );
            return;
        };
        let module = &s.status["protocols"][i];
        if !module["revision"].is_u64() {
            info(self.hwnd, "Обновите службу GuardObserver.");
            return;
        }
        if let Some(q) = super::settings::edit(self.hwnd, i, module)
            && !self.client.send(q)
        {
            info(
                self.hwnd,
                "Команда не отправлена. Проверьте соединение со службой.",
            );
        }
    }
    fn change(&self, add: bool) -> anyhow::Result<Request> {
        let allow = self.tab == Tab::Allow;
        let value = if add {
            read(self.child(31)).trim().to_owned()
        } else {
            self.table
                .selected()
                .ok_or_else(|| anyhow::anyhow!("Выберите строку в таблице."))?
        };
        if allow {
            value
                .parse::<guard_core::Network>()
                .map_err(anyhow::Error::msg)?;
            if !add
                && self
                    .snap
                    .as_ref()
                    .and_then(|s| s.lists["trusted_config"].as_array())
                    .is_some_and(|a| a.iter().any(|v| v == &value))
            {
                anyhow::bail!("Адрес задан в TOML. Измените настройки службы.");
            }
        } else {
            let ip = value
                .parse()
                .map_err(|_| anyhow::anyhow!("Укажите один IPv4 или IPv6 адрес."))?;
            if !add && self.tab == Tab::Blocked {
                return Ok(Request::Unblock { ip });
            }
        }
        let duration = read(self.child(32));
        let seconds = if add && !allow && !duration.trim().is_empty() {
            let t = duration.trim().parse::<u64>()?;
            anyhow::ensure!(
                (1..=315360000).contains(&t),
                "Допустимо от 1 до 315360000 секунд"
            );
            Some(t)
        } else {
            None
        };
        Ok(Request::Change {
            allow,
            add,
            value,
            seconds,
        })
    }
    fn command(&mut self, id: usize) {
        let req = match id {
            10..=13 => {
                self.tab = TABS[id - 10];
                self.refresh();
                return;
            }
            100..=112 => {
                self.module(id - 100);
                return;
            }
            20 => Request::Status,
            21 if self.snap.is_some() => Request::Sync,
            22 => {
                info(
                    self.hwnd,
                    &self
                        .snap
                        .as_ref()
                        .map(|s| {
                            format!(
                                "GuardObserver\n{}\nПоследняя запись: {}\nОшибки: {}",
                                read(self.child(40)),
                                s.status["cursor"],
                                s.status["firewall_errors"]
                            )
                        })
                        .unwrap_or_else(|| {
                            format!(
                                "{}\n\nПроверьте запуск GuardObserver и права администратора.",
                                self.error
                            )
                        }),
                );
                return;
            }
            23 => {
                if self.tray(true) {
                    unsafe {
                        ShowWindow(self.hwnd, SW_HIDE);
                    }
                }
                return;
            }
            24 => {
                unsafe {
                    PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
                }
                return;
            }
            25 => {
                info(
                    self.hwnd,
                    "RustGuard Desktop · Windows\nЛокальное управление GuardObserver через IPC.\n\nСрок задаётся в секундах. Пустое поле означает бессрочный запрет.",
                );
                return;
            }
            33 | 34 if self.snap.is_some() => {
                let q = match self.change(id == 33) {
                    Ok(q) => q,
                    Err(e) => {
                        info(self.hwnd, &e.to_string());
                        return;
                    }
                };
                let msg = match &q {
                    Request::Unblock { ip } => {
                        format!("Снять запрет и сбросить счётчики для {ip}?")
                    }
                    Request::Change {
                        allow,
                        add,
                        value,
                        seconds,
                    } => format!(
                        "{} {} {}?{}",
                        if *add {
                            "Добавить"
                        } else {
                            "Удалить"
                        },
                        value,
                        match (allow, add) {
                            (true, true) => "в белый список",
                            (true, false) => "из белого списка",
                            (false, true) => "в чёрный список",
                            _ => "из чёрного списка",
                        },
                        if *add && !allow {
                            seconds
                                .map(|s| format!("\nСрок: {s} с"))
                                .unwrap_or_else(|| "\nСрок: бессрочно".into())
                        } else {
                            String::new()
                        }
                    ),
                    _ => return,
                };
                if unsafe {
                    MessageBoxW(
                        self.hwnd,
                        wide(&msg).as_ptr(),
                        w!("RustGuard"),
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
                    )
                } != IDYES
                {
                    return;
                }
                q
            }
            _ => return,
        };
        if !self.client.send(req) {
            info(
                self.hwnd,
                "Очередь занята. Проверьте соединение со службой.",
            );
        }
    }
}
// Refuse nested state borrows when controls synchronously notify the owner.
extern "system" fn procedure(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        if msg == WM_GETMINMAXINFO {
            let scale = GetDpiForSystem() as f32 / 96.;
            let limits = &mut *(lp as *mut MINMAXINFO);
            limits.ptMinTrackSize = POINT {
                x: (940. * scale) as i32,
                y: (535. * scale) as i32,
            };
            return 0;
        }
        if msg == WM_DESTROY {
            APP.with(|cell| {
                if let Some(app) = cell.borrow_mut().take() {
                    app.tray(false);
                    DeleteObject(app.font);
                }
            });
            PostQuitMessage(0);
            return 0;
        }
        let handled = APP.with(|cell| {
            let Ok(mut state) = cell.try_borrow_mut() else {
                return None;
            };
            let a = state.as_mut()?;
            match msg {
                WM_SIZE if wp != SIZE_MINIMIZED as usize => a.layout(),
                WM_PAINT => a.paint(),
                WM_TIMER => {
                    if let Some(response) = a.client.poll() {
                        match response {
                            Ok(s) => {
                                if let Some(message)=s.status["command_error"].as_str(){
                                    info(h,&format!("Ошибка команды. Проверьте текущее состояние.\n\n{message}"));
                                }
                                a.snap = Some(s);
                                a.error.clear();
                            }
                            Err(e) => {
                                a.snap = None;
                                a.error = format!("{e:#}");
                            }
                        }
                        a.refresh();
                    }
                }
                WM_COMMAND => {
                    let cmd = wp & 0xffff;
                    if cmd == 30 && wp >> 16 == EN_CHANGE as usize {
                        a.filter()
                    } else if wp >> 16 == 0 {
                        a.command(cmd)
                    }
                }
                WM_LBUTTONUP => {
                    let x = lp as i16 as i32;
                    let y = (lp >> 16) as i16 as i32;
                    if x >= a.sidebar_x
                        && x < a.sidebar_x + a.px(235)
                        && let Some(i) = sidebar::hit(y - a.px(8), a.scale)
                    {
                        a.module(i);
                    }
                }
                TRAY if matches!(lp as u32, WM_LBUTTONUP | WM_RBUTTONUP) => {
                    a.tray(false);
                    ShowWindow(h, SW_RESTORE);
                    SetForegroundWindow(h);
                }
                _ => return None,
            }
            Some(0)
        });
        handled.unwrap_or_else(|| DefWindowProcW(h, msg, wp, lp))
    }
}

pub fn run() {
    launch(Client::new(), |_| true);
}
fn launch(client: Client, inspect: impl FnOnce(HWND) -> bool) {
    // SAFETY: class, child controls and message dispatch stay on this thread.
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
        let scale = GetDpiForSystem() as f32 / 96.;
        let module = GetModuleHandleW(null());
        let class = WNDCLASSW {
            lpfnWndProc: Some(procedure),
            hInstance: module,
            hIcon: LoadIconW(null_mut(), IDI_SHIELD),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: GetSysColorBrush(COLOR_BTNFACE),
            lpszClassName: w!("RustGuardDesktop"),
            ..Default::default()
        };
        RegisterClassW(&class);
        let h = CreateWindowExW(
            0,
            class.lpszClassName,
            w!("RustGuard — Управление защитой"),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            (1080. * scale) as i32,
            (645. * scale) as i32,
            null_mut(),
            menu(),
            module,
            null(),
        );
        if h.is_null() {
            info(h, &std::io::Error::last_os_error().to_string());
            return;
        }
        let mut app = App::new(h, scale, client);
        app.layout();
        app.refresh();
        APP.with(|cell| *cell.borrow_mut() = Some(app));
        if !inspect(h) {
            DestroyWindow(h);
            return;
        }
        ShowWindow(h, SW_SHOW);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if msg.message == WM_KEYDOWN && msg.wParam == 0x74 {
                PostMessageW(h, WM_COMMAND, 20, 0);
                continue;
            }
            if IsDialogMessageW(h, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

#[test]
fn desktop_roundtrip() {
    use crate::ipc::pipe;
    use serde_json::json;
    use std::time::{Duration, Instant};
    let name = format!(r"\\.\pipe\RustGuard.ui.test.{}", std::process::id());
    let mut pipe = pipe::Server::bind(&name, "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)").unwrap();
    let client = Client::spawn(move |req| pipe::call(&name, req), Duration::from_secs(60));
    let mut created = false;
    launch(client, |h| {
        created = true;
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < Duration::from_secs(6));
            pipe.pump(|q|Ok(match q{
              Request::Status=>json!({"protocols":(0..13).map(|i|json!({"enabled":i==0,"available":i==0})).collect::<Vec<_>>(),"mode":"observe","desired_count":1}),
              Request::Lists=>json!({"allow":[],"deny":{},"trusted_config":[]}),
              Request::Blocked=>json!({"desired":["192.0.2.3"]}),
              Request::History{..}=>json!([]),
              _=>panic!("unexpected write"),
            })).unwrap();
            unsafe {
                SendMessageW(h, WM_TIMER, 1, 0);
            }
            if APP.with(|a| a.borrow().as_ref().unwrap().snap.is_some()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        for i in [11, 12, 13, 10] {
            unsafe {
                SendMessageW(h, WM_COMMAND, i, 0);
            }
            APP.with(|a| {
                let app = a.borrow();
                let app = app.as_ref().unwrap();
                assert_eq!(app.tab, TABS[i - 10]);
                assert!(read(app.child(40)).contains("Служба подключена"));
                assert_eq!(
                    app.snap.as_ref().unwrap().status["protocols"]
                        .as_array()
                        .unwrap()
                        .len(),
                    13
                );
            });
        }
        false
    });
    assert!(created);
}
