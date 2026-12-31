#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Deserialize;
use std::{
    env,
    io::{self, BufRead, BufReader, Write},
    os::windows::process::CommandExt,
    path::Path,
    process::{ChildStdin, Command, Stdio},
    sync::Mutex,
    thread,
};
use tauri::{
    image::Image,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::NewWindowResponse,
    AppHandle, Manager, RunEvent, Theme, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent, Wry,
};
use winreg::{
    enums::{HKEY_CURRENT_USER, KEY_SET_VALUE},
    RegKey,
};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const NAME: &str = "SentinelFlow";
const TRAY: &str = "sentinel";
const MAIN: &str = "main";
const START: &str = "starting";
const PROJECT: &str = env!("CARGO_MANIFEST_DIR");

fn command_line() -> io::Result<String> {
    let cmd = format!("\"{}\" --startup", env::current_exe()?.display());
    if cmd.encode_utf16().count() >= 260 {
        return Err(io::Error::other("Installation path too long"));
    }
    Ok(cmd)
}

fn enabled() -> bool {
    let read = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(RUN)
        .and_then(|k| k.get_value::<String, _>(NAME));
    matches!((read,command_line()), (Ok(a),Ok(b)) if a.eq_ignore_ascii_case(&b))
}

fn autostart(on: bool) -> io::Result<()> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if on {
        let (key, _) = hkcu.create_subkey(RUN)?;
        if key.get_raw_value(NAME).is_ok() && !enabled() {
            return Err(io::Error::other("Conflicting startup entry"));
        }
        key.set_value(NAME, &command_line()?)?;
    } else if enabled() {
        hkcu.open_subkey_with_flags(RUN, KEY_SET_VALUE)?
            .delete_value(NAME)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
struct Report {
    code: String,
    port: Option<u16>,
    running: bool,
}

impl Report {
    fn state(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            port: None,
            running: false,
        }
    }
    fn busy(&self) -> bool {
        matches!(self.code.as_str(), "starting" | "stopping")
    }
    fn label(&self) -> &'static str {
        match self.code.as_str() {
            "active" => "Monitoring active",
            "limited" => "Partial coverage · Check Windows access",
            "alert" => "Open high-priority incidents",
            "delivery" => "Alert delivery offline",
            "waiting" => "Waiting for agent data",
            "starting" => "Starting monitoring…",
            "stopping" => "Stopping monitoring…",
            "stopped" => "Monitoring stopped",
            "offline" => "Local server unavailable",
            "failed" => "Could not change monitoring",
            _ => "Desktop controller unavailable",
        }
    }
    fn icon(&self) -> tauri::Result<Image<'static>> {
        let icon = Image::from_bytes(include_bytes!("../icons/32x32.png"))?;
        let tint = match self.code.as_str() {
            "active" => [52, 224, 189],
            "stopped" => [154, 166, 182],
            "alert" | "failed" | "offline" | "error" => [255, 91, 114],
            _ => [255, 194, 69],
        };
        let mut pixels = icon.rgba().to_vec();
        for p in pixels.chunks_exact_mut(4) {
            let light = (f32::from(p[1]) - 27.0).max(0.0) / 197.0;
            for c in 0..3 {
                p[c] = (f32::from(tint[c] as u8) * light + (1.0 - light) * f32::from(p[c])) as u8;
            }
        }
        Ok(Image::new_owned(pixels, icon.width(), icon.height()))
    }
}

struct Desktop {
    report: Mutex<Report>,
    input: Mutex<Option<ChildStdin>>,
    status: MenuItem<Wry>,
    start: MenuItem<Wry>,
    stop: MenuItem<Wry>,
    startup: CheckMenuItem<Wry>,
    menubar: Menu<Wry>,
}

fn report(app: &AppHandle) -> Report {
    app.state::<Desktop>().report.lock().unwrap().clone()
}

fn dashboard(port: u16) -> Url {
    Url::parse(&format!("http://127.0.0.1:{port}/?scope=agents")).unwrap()
}

// No remote control bridge. The webview can only render this application's
// local bootstrap document and the configured loopback dashboard.
fn allowed(url: &Url, port: Option<u16>) -> bool {
    url.scheme() == "http"
        && url.username().is_empty()
        && url.password().is_none()
        && match url.host_str() {
            Some("tauri.localhost") => {
                url.port().is_none() && matches!(url.path(), "/" | "/index.html")
            }
            Some("127.0.0.1") => {
                port.is_some() && url.port_or_known_default() == port && url.path() == "/"
            }
            _ => false,
        }
}

fn paint(app: &AppHandle, r: Report) {
    let d = app.state::<Desktop>();
    *d.report.lock().unwrap() = r.clone();
    let _ = d.status.set_text(r.label());
    let _ = d
        .start
        .set_enabled(!r.busy() && (!r.running || r.port.is_none() || r.code == "delivery"));
    let _ = d.stop.set_enabled(!r.busy() && r.running);
    let title = format!("SentinelFlow  ·  {}", r.label());
    if let Some(tray) = app.tray_by_id(TRAY) {
        let _ = tray.set_tooltip(Some(title.as_str()));
        if let Ok(icon) = r.icon() {
            let _ = tray.set_icon(Some(icon));
        }
    }
    if let Some(w) = app.get_webview_window(MAIN) {
        let _ = w.set_title(&title);
        if let Ok(current) = w.url() {
            if let Some(port) = r.port {
                if !allowed(&current, Some(port)) || current.host_str() != Some("127.0.0.1") {
                    let _ = w.navigate(dashboard(port));
                }
            } else if current.host_str() == Some("tauri.localhost") && !r.busy() {
                let _=w.eval("document.getElementById('message').textContent='Could not reach local monitoring services.';document.getElementById('progress').hidden=true;document.getElementById('hint').textContent='Check Docker Desktop and the project folder, then choose Monitoring → Start monitoring.';");
            }
        }
    }
}

fn show(app: &AppHandle) -> tauri::Result<()> {
    if let Some(w) = app.get_webview_window(MAIN) {
        w.unminimize()?;
        w.show()?;
        return w.set_focus();
    }
    let d = app.state::<Desktop>();
    let r = report(app);
    let url = r
        .port
        .map(|p| WebviewUrl::External(dashboard(p)))
        .unwrap_or_else(|| WebviewUrl::App("index.html".into()));
    let handle = app.clone();
    let w = WebviewWindowBuilder::new(app, MAIN, url)
        .title(NAME)
        .theme(Some(Theme::Dark))
        .inner_size(1280.0, 820.0)
        .min_inner_size(720.0, 510.0)
        .center()
        .menu(d.menubar.clone())
        .zoom_hotkeys_enabled(true)
        .background_color(tauri::window::Color(10, 14, 20, 255))
        .on_navigation(move |url| allowed(url, report(&handle).port))
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .on_page_load(|window, payload| {
            if matches!(payload.event(), tauri::webview::PageLoadEvent::Finished) {
                let handle = window.app_handle().clone();
                let r = report(&handle);
                if payload.url().host_str() == Some("tauri.localhost") {
                    paint(&handle, r);
                } else {
                    let _ = window.set_title(&format!("SentinelFlow  ·  {}", r.label()));
                }
            }
        })
        .build()?;
    let win = w.clone();
    w.on_window_event(move |event| {
        if let WindowEvent::Resized(_) = event {
            if win.is_minimized().unwrap_or(false) {
                let _ = win.hide();
            }
        }
    });
    w.set_focus()
}

fn reveal(app: &AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        let _ = show(&handle);
    });
}

fn listen(app: AppHandle) -> io::Result<()> {
    let root = Path::new(PROJECT).parent().unwrap().parent().unwrap();
    let mut child = Command::new(root.join(".venv/Scripts/python.exe"))
        .args(["-X", "utf8", "-u"])
        .arg(root.join("desktop_runtime.py"))
        .current_dir(root)
        .creation_flags(0x08000000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "start")?;
    *app.state::<Desktop>().input.lock().unwrap() = Some(input);
    let mut previous = None;
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let Ok(r) = serde_json::from_str::<Report>(&line?) else {
            continue;
        };
        if previous.as_ref() != Some(&r) {
            previous = Some(r.clone());
            paint(&app, r);
        }
    }
    let _ = child.wait();
    Ok(())
}

fn controller(app: &AppHandle) {
    let h = app.clone();
    thread::spawn(move || {
        let _ = listen(h.clone());
        h.state::<Desktop>().input.lock().unwrap().take();
        paint(&h, Report::state("error"));
    });
}

fn action(app: &AppHandle, id: &str) {
    let d = app.state::<Desktop>();
    match id {
        "open" => reveal(app),
        "hide" => {
            if let Some(w) = app.get_webview_window(MAIN) {
                let _ = w.hide();
            }
        }
        "startup" => {
            let desired = d.startup.is_checked().unwrap_or(false);
            if autostart(desired).is_err() {
                let _ = d.startup.set_text("Start with Windows (change failed)");
            } else {
                let _ = d.startup.set_text("Start with Windows");
            }
            let _ = d.startup.set_checked(enabled());
        }
        "start" | "stop" => {
            if report(app).busy() {
                return;
            }
            let mut input = d.input.lock().unwrap();
            if let Some(i) = input.as_mut() {
                if writeln!(i, "{id}").is_err() {
                    let _ = d.status.set_text("Controller unavailable");
                }
            } else if id == "start" {
                drop(input);
                paint(app, Report::state(START));
                controller(app);
            }
        }
        "quit" => app.exit(0),
        _ => (),
    }
}

fn setup(app: &mut tauri::App) -> tauri::Result<()> {
    let r = Report::state(START);
    let open = MenuItem::with_id(app, "open", "Open SentinelFlow", true, None::<&str>)?;
    let hide = MenuItem::with_id(app, "hide", "Minimize to tray", true, None::<&str>)?;
    let status = MenuItem::with_id(app, "status", r.label(), false, None::<&str>)?;
    let start = MenuItem::with_id(app, "start", "Start monitoring", false, None::<&str>)?;
    let stop = MenuItem::with_id(app, "stop", "Stop monitoring", false, None::<&str>)?;
    let startup = CheckMenuItem::with_id(
        app,
        "startup",
        "Start with Windows",
        true,
        enabled(),
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(
        app,
        "quit",
        "Quit desktop (keep agents running)",
        true,
        None::<&str>,
    )?;
    let line = PredefinedMenuItem::separator(app)?;
    let line2 = PredefinedMenuItem::separator(app)?;
    let traymenu = Menu::with_items(
        app,
        &[
            &open, &line, &status, &start, &stop, &startup, &line2, &quit,
        ],
    )?;
    let monitor = Submenu::with_items(
        app,
        "Monitoring",
        true,
        &[&status, &line, &start, &stop, &startup],
    )?;
    let window = Submenu::with_items(app, "SentinelFlow", true, &[&hide, &quit])?;
    let menubar = Menu::with_items(app, &[&window, &monitor])?;
    app.manage(Desktop {
        report: Mutex::new(r.clone()),
        input: Mutex::new(None),
        status,
        start,
        stop,
        startup,
        menubar,
    });
    TrayIconBuilder::with_id(TRAY)
        .icon(r.icon()?)
        .tooltip("SentinelFlow · Starting")
        .menu(&traymenu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                reveal(tray.app_handle());
            }
        })
        .build(app)?;
    app.on_menu_event(|h, event| action(h, event.id().as_ref()));
    if !env::args().any(|a| a == "--startup") {
        show(app.handle())?;
    }
    controller(app.handle());
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            if !args.iter().any(|a| a == "--startup") {
                reveal(app);
            }
        }))
        .setup(|app| Ok(setup(app)?))
        .build(tauri::generate_context!())
        .expect("Unable to create SentinelFlow desktop")
        .run(|_, event| {
            if let RunEvent::ExitRequested {
                code: None, api, ..
            } = event
            {
                api.prevent_exit();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_configured_local_dashboard_can_navigate() {
        assert!(allowed(&dashboard(8000), Some(8000)));
        assert!(allowed(
            &Url::parse("http://tauri.localhost/index.html").unwrap(),
            None
        ));
        for url in [
            "http://127.0.0.1:8001/",
            "http://127.0.0.1:8000/api/health",
            "https://example.org/",
            "http://user@127.0.0.1:8000/",
            "http://tauri.localhost:8080/",
        ] {
            assert!(!allowed(&Url::parse(url).unwrap(), Some(8000)));
        }
        assert!(!allowed(&dashboard(8000), None));
    }
    #[test]
    fn startup_has_a_quoted_executable_and_no_credentials() {
        let cmd = command_line().unwrap();
        assert!(cmd.starts_with('"') && cmd.ends_with(".exe\" --startup"));
        assert_eq!(cmd.matches('"').count(), 2);
    }
}
