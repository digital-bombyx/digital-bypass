mod addons;
mod addons_strats;
mod autostart;
mod bridges;
mod bundled;
mod conflicts;
mod diag;
mod dns;
mod dnscheck;
mod evolve;
mod geo;
mod doh;
mod game_filter;
mod hosts;
mod i18n;
mod ipset;
mod lists;
mod mcp;
mod netrules;
mod proxy;
mod proxytest;
mod runner;
mod secure;
mod service;
mod settings;
mod sniscan;
mod srvdpi;
mod telegram;
mod tgspeed;
mod strategy;
mod tester;
mod tor;
mod trial;
mod xray;
mod xraylinks;
mod update;
mod util;
mod volume;
mod winapi;
mod zapret_dir;

use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

type R<T> = Result<T, String>;

pub struct AppState {
    config_dir: PathBuf,
    settings: Mutex<settings::Settings>,
    runner: runner::Runner,
    testing: AtomicBool,
    cancel: AtomicBool,
    last_test: Mutex<Option<tester::TestRun>>,
    /// Развёрнутая встроенная сборка (если она есть в установщике).
    bundled_dir: Option<PathBuf>,
    bundle_error: Mutex<Option<String>>,
    proxy: Mutex<Option<proxy::Proxy>>,
    proxy_testing: AtomicBool,
    tg: Mutex<Option<telegram::TgProxy>>,
    proxy_test_cancel: AtomicBool,
    stub: Mutex<Option<doh::Stub>>,
    /// Текущие сети (имена профилей Windows).
    net_names: Mutex<Vec<String>>,
    /// Что остановлено правилом сети (вернуть, когда сеть снова разрешена).
    net_paused_zapret: AtomicBool,
    net_paused_proxy: AtomicBool,
    last_evolve: Mutex<Option<evolve::EvolveRun>>,
    mcp: Mutex<Option<mcp::Server>>,
    mcp_error: Mutex<Option<String>>,
    /// Папка с tor.exe и lyrebird (ресурсы установщика).
    tor_dir: Option<PathBuf>,
    /// Где tor хранит torrc и кэш (локальные данные приложения).
    tor_work: PathBuf,
    tor: Mutex<Option<tor::Tor>>,
    tor_finding: AtomicBool,
    tor_find_cancel: AtomicBool,
    xray_dir: Option<PathBuf>,
    xray: Mutex<Option<xray::Xray>>,
    xray_testing: AtomicBool,
    /// Последняя проверка задержки: id сервера → результат.
    xray_pings: Mutex<std::collections::HashMap<String, xray::Ping>>,
    /// Идёт проверка скорости; `xray_speed_stop` — прервать.
    xray_speed_testing: AtomicBool,
    xray_speed_stop: AtomicBool,
    /// Занят, пока идёт проверка задержки или скорости: одна проверка за раз
    /// (два флага выше — только для показа в окне).
    xray_job: Mutex<()>,
    /// Последняя проверка скорости: id сервера → результат.
    xray_speeds: Mutex<std::collections::HashMap<String, xray::Speed>>,
    /// Изменения от ИИ (MCP), ждущие подтверждения; иначе — откат.
    mcp_trial: Mutex<Option<trial::Trial>>,
    /// winws2 для серверов Xray и мостов Tor.
    srvdpi: Mutex<Option<srvdpi::Shield>>,
    srvdpi_error: Mutex<Option<String>>,
    srvdpi_picking: AtomicBool,
    /// Идёт именно подбор (`srvdpi_pick`), а не быстрая перепроверка.
    srvdpi_pick_active: AtomicBool,
    srvdpi_pick_stop: AtomicBool,
    srvdpi_pick: Mutex<Vec<srvdpi::PickRow>>,
    srvdpi_pick_for: Mutex<String>,
}

impl AppState {
    fn dir(&self) -> R<PathBuf> {
        let configured = self.settings.lock().unwrap().zapret_dir.clone();
        zapret_dir::detect(configured.as_deref(), self.bundled_dir.as_deref())
            .ok_or_else(|| tr!("Папка zapret-discord-youtube не найдена — укажите её в настройках", "zapret-discord-youtube folder not found — set it in Settings"))
    }
    fn update(&self, f: impl FnOnce(&mut settings::Settings)) {
        let mut s = self.settings.lock().unwrap();
        f(&mut s);
        settings::save(&self.config_dir, &s);
    }
    fn history_path(&self) -> PathBuf {
        self.config_dir.join("test-history.json")
    }
    fn hosts_cache(&self) -> PathBuf {
        self.config_dir.join("hosts-upstream.txt")
    }
    fn require_admin(&self) -> R<()> {
        if winapi::is_admin() {
            Ok(())
        } else {
            Err(tr!("Нужны права администратора: запустите приложение от имени администратора", "Administrator rights required: run the app as administrator"))
        }
    }
    fn require_idle(&self) -> R<()> {
        if self.testing.load(Ordering::SeqCst) {
            Err(tr!("Идёт тестирование стратегий — дождитесь окончания или отмените его", "Strategy test in progress — wait for it to finish or cancel it"))
        } else {
            Ok(())
        }
    }

    /// Аргументы выбранной стратегии с учётом Game Filter.
    fn selected_args(&self, dir: &std::path::Path) -> R<(String, Vec<String>)> {
        let file = self
            .settings
            .lock()
            .unwrap()
            .strategy
            .clone()
            .or_else(|| strategy::list(dir).first().map(|s| s.file.clone()))
            .ok_or_else(|| tr!("В папке нет стратегий general*.bat", "No general*.bat strategies in the folder"))?;
        let gf = game_filter::load(dir);
        let (tcp, udp) = game_filter::vars(&gf);
        let mut args = strategy::build_args(dir, &file, &strategy::Vars::new(dir, &tcp, &udp))?;
        let addons = self.settings.lock().unwrap().addons.clone();
        addons::apply(&mut args, dir, &addons);
        Ok((file, args))
    }

    /// Включить обход выбранной стратегией в выбранном режиме.
    fn apply(&self) -> R<()> {
        self.require_admin()?;
        self.require_idle()?;
        let dir = self.dir()?;
        let (file, args) = self.selected_args(&dir)?;
        let mode = self.settings.lock().unwrap().mode.clone();
        if mode == "service" {
            self.runner.stop_processes();
            lists::ensure(&dir);
            service::install(&dir, file.trim_end_matches(".bat"), &args)?;
            self.runner.clear_error();
            self.runner.notify_changed();
        } else {
            if service::state(service::NAME).0 {
                service::stop_and_delete(service::NAME)?;
            }
            self.runner.start(&dir, &file, &args)?;
        }
        self.update(|s| {
            s.last_enabled = true;
            s.strategy = Some(file);
        });
        Ok(())
    }

    fn disable(&self) -> R<()> {
        self.require_admin()?;
        self.require_idle()?;
        if service::state(service::NAME).0 {
            service::remove_all()?;
        }
        self.runner.stop();
        self.update(|s| s.last_enabled = false);
        Ok(())
    }

    /// Запустить прокси по настройкам и, если нужно, прописать его в Windows.
    fn proxy_start(&self, mut cfg: proxy::Config) -> R<()> {
        self.proxy_stop_inner();
        cfg.normalize();
        // Домены списков zapret2 для правила «только списки» (если папка есть).
        let need = cfg.rules.zapret_lists || cfg.rules.tor_scope == "zapret" || cfg.rules.xray_scope == "zapret";
        let lists = if need { self.dir().map(|d| lists::bypass_domains(&d)).unwrap_or_default() } else { Vec::new() };
        let p = proxy::Proxy::start(cfg.clone(), &lists)?;
        *self.proxy.lock().unwrap() = Some(p);
        // Раздача в LAN: правило брандмауэра (только с правами администратора).
        if cfg.lan && winapi::is_admin() {
            if let Err(e) = proxy::firewall_allow(cfg.port) {
                *self.proxy.lock().unwrap() = None;
                return Err(e);
            }
        }
        if cfg.system {
            let prev = proxy::system_set(cfg.port)?;
            self.update(|s| s.proxy_prev = Some(prev));
        }
        self.update(|s| {
            s.proxy = cfg;
            s.proxy_enabled = true;
        });
        Ok(())
    }

    /// Остановить прокси и вернуть системные настройки; флаг «включён» не трогает.
    fn proxy_stop_inner(&self) {
        let was_lan = self.proxy.lock().unwrap().take().is_some_and(|p| p.stats().lan);
        if was_lan && winapi::is_admin() {
            proxy::firewall_remove();
        }
        let (prev, port) = {
            let s = self.settings.lock().unwrap();
            (s.proxy_prev.clone(), s.proxy.port)
        };
        if let Some(prev) = prev {
            if proxy::system_restore(&prev, port).is_ok() {
                self.update(|s| s.proxy_prev = None);
            }
        }
    }

    fn stub_start(&self, cfg: &dns::StubConfig) -> R<()> {
        let boot: Vec<std::net::IpAddr> = cfg.bootstrap.iter().filter_map(|b| b.parse().ok()).collect();
        let client = doh::DohClient::new(&cfg.template, &boot)?;
        let stub = doh::Stub::start(client)?;
        // После перезапуска свободным может оказаться другой адрес — тогда адаптер
        // указывает в пустоту; прописываем заново (нужны права администратора).
        if stub.addr().to_string() != cfg.addr && winapi::is_admin() {
            if let Some(a) = dns::info().adapters.into_iter().find(|a| a.guid.eq_ignore_ascii_case(&cfg.guid)) {
                let boot: Vec<std::net::IpAddr> = cfg.bootstrap.iter().filter_map(|b| b.parse().ok()).collect();
                let fb = cfg.fallback.as_deref().and_then(|f| f.parse().ok());
                let mut fresh = dns::stub_point(a.index, stub.addr(), stub.ipv6(), &cfg.template, &boot, fb)?;
                fresh.prev_v4 = cfg.prev_v4.clone();
                fresh.prev_v6 = cfg.prev_v6.clone();
                self.update(|s| s.dns_stub = Some(fresh));
            }
        }
        *self.stub.lock().unwrap() = Some(stub);
        Ok(())
    }

    /// Вернуть DNS адаптера и остановить резолвер.
    fn stub_disable(&self) -> R<()> {
        let cfg = self.settings.lock().unwrap().dns_stub.clone();
        if let Some(cfg) = cfg {
            dns::stub_restore(&cfg)?;
            self.update(|s| s.dns_stub = None);
        }
        self.stub.lock().unwrap().take();
        dns::flush();
        Ok(())
    }

    /// Применить правило сети к текущим сетям: остановить или вернуть то,
    /// что было включено. Флаги «включено» в настройках не меняются.
    fn net_apply(&self) -> bool {
        let rules = self.settings.lock().unwrap().net.clone();
        let names = self.net_names.lock().unwrap().clone();
        let allowed = rules.allowed(&names);
        let mut changed = false;
        if !allowed {
            if rules.proxy && self.proxy.lock().unwrap().is_some() {
                self.proxy_stop_inner();
                self.net_paused_proxy.store(true, Ordering::SeqCst);
                changed = true;
            }
            let st = self.runner.status();
            if rules.zapret && st.running && st.mode == "process" {
                self.runner.stop();
                self.net_paused_zapret.store(true, Ordering::SeqCst);
                changed = true;
            }
        } else {
            if self.net_paused_proxy.swap(false, Ordering::SeqCst) {
                let (on, cfg) = {
                    let s = self.settings.lock().unwrap();
                    (s.proxy_enabled, s.proxy.clone())
                };
                if on && self.proxy.lock().unwrap().is_none() {
                    let _ = self.proxy_start(cfg);
                    changed = true;
                }
            }
            if self.net_paused_zapret.swap(false, Ordering::SeqCst) {
                let last = self.settings.lock().unwrap().last_enabled;
                if last && winapi::is_admin() && !self.runner.status().running {
                    let _ = self.apply();
                    changed = true;
                }
            }
        }
        changed
    }

    /// После изменения настроек перезапустить, если обход работает под нашим управлением.
    fn restart_if_running(&self) -> R<()> {
        let st = self.runner.status();
        if st.running && (st.mode == "process" || st.mode == "service") {
            self.apply()?;
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Overview {
    admin: bool,
    addons: addons::Addons,
    /// WinDivert сейчас подменён на «Monkey».
    windivert_hidden: bool,
    dir: Option<String>,
    version: Option<String>,
    strategies: Vec<strategy::StrategyInfo>,
    selected: Option<String>,
    status: runner::Status,
    game_filter: game_filter::GameFilter,
    ipset: String,
    ipset_has_backup: bool,
    mode: String,
    autostart: bool,
    close_to_tray: bool,
    fallback_notify: bool,
    update_check: bool,
    /// Версия самого приложения (блок «О программе»).
    app_version: &'static str,
    test_timeout: u32,
    test_parallel: usize,
    testing: bool,
    language: String,
    theme: String,
    /// bundled — встроенная сборка; custom — своя папка из настроек; found — найдена на диске.
    dir_source: &'static str,
    bundled_version: Option<String>,
    bundle_error: Option<String>,
}

fn overview_of(state: &AppState) -> Overview {
    let dir = state.dir().ok();
    let s = state.settings.lock().unwrap().clone();
    let strategies = dir.as_deref().map(strategy::list).unwrap_or_default();
    let selected = s
        .strategy
        .clone()
        .filter(|f| strategies.iter().any(|x| &x.file == f))
        .or_else(|| strategies.first().map(|x| x.file.clone()));
    Overview {
        admin: winapi::is_admin(),
        version: dir.as_deref().and_then(zapret_dir::version),
        game_filter: dir.as_deref().map(game_filter::load).unwrap_or_default(),
        ipset: dir.as_deref().map(ipset::status).unwrap_or("none").into(),
        ipset_has_backup: dir.as_deref().is_some_and(ipset::has_backup),
        dir: dir.map(|d| d.to_string_lossy().into_owned()),
        strategies,
        selected,
        status: state.runner.status(),
        mode: s.mode,
        autostart: autostart::is_enabled(),
        close_to_tray: s.close_to_tray,
        fallback_notify: s.fallback_notify,
        update_check: s.update_check,
        app_version: env!("CARGO_PKG_VERSION"),
        test_timeout: s.test_timeout,
        test_parallel: s.test_parallel,
        testing: state.testing.load(Ordering::SeqCst),
        dir_source: match (&state.dir().ok(), &state.bundled_dir, &s.zapret_dir) {
            (Some(d), _, Some(c)) if !c.trim().is_empty() && d == &PathBuf::from(c) => "custom",
            (Some(d), Some(b), _) if d == b => "bundled",
            _ => "found",
        },
        bundled_version: state.bundled_dir.as_deref().and_then(bundled::version),
        bundle_error: state.bundle_error.lock().unwrap().clone(),
        addons: s.addons.clone(),
        windivert_hidden: dir_hidden(state),
        // Из копии `s`: два `settings.lock()` в одном литерале держат первую блокировку
        // до конца выражения — второй ждал сам себя, и приложение висло при запуске.
        language: s.language.clone(),
        theme: s.theme.clone(),
    }
}

// ---------- команды ----------

#[tauri::command(async)]
fn overview(state: State<AppState>) -> Overview {
    overview_of(&state)
}

#[tauri::command(async)]
fn status(state: State<AppState>) -> runner::Status {
    state.runner.status()
}

#[tauri::command(async)]
fn log_tail(state: State<AppState>) -> Vec<String> {
    state.runner.log_tail(200)
}

#[tauri::command(async)]
fn set_zapret_dir(state: State<AppState>, path: String) -> R<Overview> {
    // Пустой путь — вернуться к встроенной сборке.
    if path.trim().is_empty() {
        state.update(|s| s.zapret_dir = None);
        return Ok(overview_of(&state));
    }
    let p = PathBuf::from(path.trim());
    if !zapret_dir::is_valid(&p) {
        return Err(tr!("В папке нет bin\\winws2.exe, lua\\ или lists\\", "Folder has no bin\\winws2.exe, lua\\ or lists\\"));
    }
    state.update(|s| s.zapret_dir = Some(p.to_string_lossy().into_owned()));
    let _ = addons::ensure_files(&p);
    Ok(overview_of(&state))
}

#[tauri::command(async)]
fn select_strategy(app: AppHandle, state: State<AppState>, file: String) -> R<()> {
    state.update(|s| s.strategy = Some(file));
    let r = state.restart_if_running();
    refresh_tray(&app);
    r
}

#[tauri::command(async)]
fn enable(state: State<AppState>) -> R<()> {
    state.apply()
}

#[tauri::command(async)]
fn disable(state: State<AppState>) -> R<()> {
    state.disable()
}

#[tauri::command(async)]
fn set_mode(state: State<AppState>, mode: String) -> R<()> {
    if mode != "process" && mode != "service" {
        return Err(tr!("некорректный режим", "invalid mode"));
    }
    let was_running = state.runner.status();
    state.update(|s| s.mode = mode);
    if was_running.running && was_running.mode != "external" {
        state.apply()?;
    }
    Ok(())
}

#[tauri::command(async)]
fn set_game_filter(state: State<AppState>, gf: game_filter::GameFilter) -> R<()> {
    state.require_idle()?;
    game_filter::save(&state.dir()?, &gf)?;
    state.restart_if_running()
}

#[tauri::command(async)]
fn set_ipset(state: State<AppState>, mode: String) -> R<()> {
    state.require_idle()?;
    ipset::set(&state.dir()?, &mode)?;
    state.restart_if_running()
}

#[tauri::command(async)]
fn strategy_command(state: State<AppState>, file: String) -> R<Vec<String>> {
    let dir = state.dir()?;
    let (tcp, udp) = game_filter::vars(&game_filter::load(&dir));
    strategy::build_args(&dir, &file, &strategy::Vars::new(&dir, &tcp, &udp))
}

#[tauri::command(async)]
fn list_read(state: State<AppState>, kind: String) -> R<String> {
    lists::read(&state.dir()?, &kind)
}

#[tauri::command(async)]
fn list_write(state: State<AppState>, kind: String, content: String) -> R<lists::SaveResult> {
    state.require_idle()?;
    let r = lists::write(&state.dir()?, &kind, &content)?;
    state.restart_if_running()?;
    Ok(r)
}

#[tauri::command(async)]
fn test_targets(state: State<AppState>) -> R<Vec<(String, String)>> {
    Ok(tester::load_targets(&state.dir()?))
}

#[tauri::command(async)]
fn test_start(app: AppHandle, state: State<AppState>, kind: String, files: Vec<String>) -> R<()> {
    state.require_admin()?;
    let dir = state.dir()?;
    if files.is_empty() {
        return Err(tr!("Не выбрано ни одной стратегии", "No strategies selected"));
    }
    if state.testing.swap(true, Ordering::SeqCst) {
        return Err(tr!("Тест уже идёт", "A test is already running"));
    }
    state.cancel.store(false, Ordering::SeqCst);
    let params = {
        let s = state.settings.lock().unwrap();
        tester::Params { timeout: s.test_timeout.clamp(2, 30), parallel: s.test_parallel.clamp(1, 32) }
    };
    std::thread::spawn(move || {
        let st = app.state::<AppState>();
        let gf = game_filter::load(&dir);
        let ctx = tester::Ctx { dir: &dir, runner: &st.runner, cancel: &st.cancel, game_vars: game_filter::vars(&gf), addons: st.settings.lock().unwrap().addons.clone() };
        let emit_app = app.clone();
        let run = tester::run(ctx, &kind, files, params, move |r| {
            let _ = emit_app.emit("test-progress", r);
        });
        *st.last_test.lock().unwrap() = Some(run.clone());
        // История: последние 10 прогонов.
        let mut hist: Vec<tester::TestRun> = std::fs::read(st.history_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if !run.results.is_empty() {
            hist.insert(0, run);
            hist.truncate(10);
            if let Ok(j) = serde_json::to_vec(&hist) {
                let _ = std::fs::write(st.history_path(), j);
            }
        }
        st.testing.store(false, Ordering::SeqCst);
        let _ = app.emit("test-finished", ());
        refresh_tray(&app);
    });
    Ok(())
}

/// Автоподбор стратегии (см. evolve.rs — упрощённый, не полный ГА).
#[tauri::command(async)]
fn evolve_start(app: AppHandle, state: State<AppState>, kind: String, seeds: Vec<String>, rounds: u32) -> R<()> {
    state.require_admin()?;
    let dir = state.dir()?;
    if seeds.is_empty() {
        return Err(tr!("Не выбраны стратегии для засева", "No seed strategies selected"));
    }
    if state.testing.swap(true, Ordering::SeqCst) {
        return Err(tr!("Тест уже идёт", "A test is already running"));
    }
    state.cancel.store(false, Ordering::SeqCst);
    let params = {
        let s = state.settings.lock().unwrap();
        tester::Params { timeout: s.test_timeout.clamp(2, 30), parallel: s.test_parallel.clamp(1, 32) }
    };
    let seeds: Vec<String> = seeds.into_iter().take(6).collect();
    let (baseline, ceiling) = state.last_test.lock().unwrap().as_ref().map(|t| evolve::baseline_from(t, &kind, &seeds)).unwrap_or((0, None));
    let opts = evolve::Opts { kind, seeds, rounds: rounds.clamp(1, 5), per_parent: 3, hall: 4, baseline, ceiling };
    std::thread::spawn(move || {
        let st = app.state::<AppState>();
        let gf = game_filter::load(&dir);
        let ctx = tester::Ctx { dir: &dir, runner: &st.runner, cancel: &st.cancel, game_vars: game_filter::vars(&gf), addons: st.settings.lock().unwrap().addons.clone() };
        let emit_app = app.clone();
        let run = evolve::run(ctx, params, opts, move |r| {
            let _ = emit_app.emit("evolve-progress", r);
        });
        *st.last_evolve.lock().unwrap() = Some(run);
        st.testing.store(false, Ordering::SeqCst);
        let _ = app.emit("evolve-finished", ());
        refresh_tray(&app);
    });
    Ok(())
}

#[tauri::command]
fn evolve_last(state: State<AppState>) -> Option<evolve::EvolveRun> {
    state.last_evolve.lock().unwrap().clone()
}

/// Сохранить кандидата из последнего автоподбора как стратегию.
#[tauri::command(async)]
fn evolve_save(state: State<AppState>, name: String) -> R<String> {
    let dir = state.dir()?;
    let mut g = state.last_evolve.lock().unwrap();
    let run = g.as_mut().ok_or_else(|| tr!("Автоподбор ещё не запускался", "Auto-tune has not run yet"))?;
    let c = run.tried.iter().find(|c| c.name == name && !c.seed).cloned().ok_or_else(|| tr!("Кандидат не найден", "Candidate not found"))?;
    let file = evolve::save(&dir, &c)?;
    run.saved.push(file.clone());
    Ok(file)
}

fn dir_hidden(state: &AppState) -> bool {
    state.dir().map(|d| addons::hidden(&d)).unwrap_or(false)
}

/// Дополнения к стратегиям. Скрытие WinDivert требует остановить winws2 и службу.
#[tauri::command(async)]
fn set_addons(app: AppHandle, state: State<AppState>, addons: addons::Addons) -> R<()> {
    state.require_idle()?;
    let dir = state.dir()?;
    let old = state.settings.lock().unwrap().addons.clone();
    if old.hide_windivert != addons.hide_windivert {
        state.require_admin()?;
        let st = state.runner.status();
        let service = service::state(service::NAME).0;
        if st.running || service {
            if service {
                service::remove_all()?;
            }
            state.runner.stop();
        }
        let r = if addons.hide_windivert { addons::hide_on(&dir) } else { addons::hide_off(&dir) };
        state.update(|s| s.addons = addons);
        if st.running || service {
            let _ = state.apply();
        }
        refresh_tray(&app);
        return r;
    }
    state.update(|s| s.addons = addons);
    state.restart_if_running()?;
    refresh_tray(&app);
    Ok(())
}

/// Собрать «general (AUTO ROTATE).bat» из лучших стратегий последнего теста.
#[tauri::command(async)]
fn rotate_build(state: State<AppState>) -> R<String> {
    let dir = state.dir()?;
    let files: Vec<String> = {
        let g = state.last_test.lock().unwrap();
        let t = g.as_ref().ok_or_else(|| tr!("Сначала прогоните тест стратегий", "Run the strategy test first"))?;
        let mut rs: Vec<&tester::StrategyResult> = t.results.iter().filter(|r| r.started && r.error.is_none() && r.ok > 0 && r.file != addons::ROTATE_FILE).collect();
        rs.sort_by(|a, b| b.ok.cmp(&a.ok));
        rs.iter().take(4).map(|r| r.file.clone()).collect()
    };
    if files.len() < 2 {
        return Err(tr!("Нужно хотя бы две рабочие стратегии в последнем тесте", "At least two working strategies are needed in the last test"));
    }
    let texts: Vec<(String, String)> = files.iter().filter_map(|f| util::read_text(&dir.join(f)).ok().map(|t| (f.clone(), t))).collect();
    let text = addons::build_rotate(&texts).ok_or_else(|| tr!("У этих стратегий нет общих TCP-профилей с разными действиями — объединять нечего", "These strategies share no TCP profiles with different actions — nothing to combine"))?;
    std::fs::write(dir.join(addons::ROTATE_FILE), text).map_err(|e| e.to_string())?;
    addons::ensure_files(&dir)?;
    Ok(addons::ROTATE_FILE.to_string())
}

#[tauri::command]
fn test_cancel(state: State<AppState>) {
    state.cancel.store(true, Ordering::SeqCst);
}

#[tauri::command(async)]
fn test_last(state: State<AppState>) -> Option<tester::TestRun> {
    state.last_test.lock().unwrap().clone()
}

#[tauri::command(async)]
fn test_history(state: State<AppState>) -> Vec<tester::TestRun> {
    std::fs::read(state.history_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

#[tauri::command(async)]
fn set_test_params(state: State<AppState>, timeout: u32, parallel: usize) {
    state.update(|s| {
        s.test_timeout = timeout.clamp(2, 30);
        s.test_parallel = parallel.clamp(1, 32);
    });
}

#[tauri::command(async)]
fn hosts_status(state: State<AppState>) -> R<hosts::Status> {
    let dir = state.dir()?;
    let custom = state.settings.lock().unwrap().hosts_custom.clone();
    Ok(hosts::status(&dir, &state.hosts_cache(), &custom))
}

#[tauri::command(async)]
fn hosts_apply(state: State<AppState>, entries: Vec<hosts::Entry>, custom: Vec<hosts::Entry>) -> R<()> {
    state.require_admin()?;
    for e in entries.iter().chain(custom.iter()) {
        if e.ip.parse::<std::net::IpAddr>().is_err() || e.host.is_empty() || e.host.contains(char::is_whitespace) {
            let (ip, host) = (&e.ip, &e.host);
            return Err(tr!("некорректная запись: {ip} {host}", "invalid entry: {ip} {host}"));
        }
    }
    state.update(|s| s.hosts_custom = custom.clone());
    let all: Vec<hosts::Entry> = entries.into_iter().chain(custom).collect();
    hosts::apply(&all)
}

#[tauri::command(async)]
fn hosts_remove(state: State<AppState>) -> R<()> {
    state.require_admin()?;
    hosts::apply(&[])
}

#[tauri::command(async)]
fn hosts_update(state: State<AppState>) -> R<usize> {
    hosts::update_upstream(&state.hosts_cache(), proxy_port_if_running(&state))
}

#[tauri::command(async)]
fn dns_info() -> dns::Info {
    dns::info()
}

#[tauri::command(async)]
fn dns_presets() -> &'static [dns::Preset] {
    dns::PRESETS
}

#[tauri::command(async)]
fn dns_apply(state: State<AppState>, req: dns::ApplyReq) -> R<dns::Info> {
    state.require_admin()?;
    dns::apply(&req)?;
    Ok(dns::info())
}

#[tauri::command(async)]
fn dns_reset(state: State<AppState>, index: u32, v4: bool, v6: bool) -> R<dns::Info> {
    state.require_admin()?;
    dns::reset(index, v4, v6)?;
    Ok(dns::info())
}

#[tauri::command(async)]
fn dns_flush() -> R<()> {
    if dns::flush() {
        Ok(())
    } else {
        Err(tr!("не удалось сбросить кэш DNS", "failed to flush the DNS cache"))
    }
}

#[derive(Serialize)]
struct StubStatus {
    running: bool,
    config: Option<dns::StubConfig>,
    stats: Option<doh::StubStats>,
}

fn stub_status_of(state: &AppState) -> StubStatus {
    let stats = state.stub.lock().unwrap().as_ref().map(|s| s.stats());
    StubStatus { running: stats.is_some(), config: state.settings.lock().unwrap().dns_stub.clone(), stats }
}

#[tauri::command(async)]
fn dns_stub_status(state: State<AppState>) -> StubStatus {
    stub_status_of(&state)
}

#[tauri::command(async)]
fn dns_stub_enable(state: State<AppState>, index: u32, template: String, bootstrap: Vec<String>, fallback: bool) -> R<StubStatus> {
    state.require_admin()?;
    let template = dns::validate_upstream(&template)?;
    if state.settings.lock().unwrap().dns_stub.is_some() {
        state.stub_disable()?;
    }
    let boot: Vec<std::net::IpAddr> = bootstrap.iter().filter_map(|b| b.trim().parse().ok()).collect();
    // Пустой bootstrap: адрес сервера один раз узнаём системным DNS, пока он ещё не наш.
    let client = doh::DohClient::new(&template, &boot)?;
    let boot = client.bootstrap();
    // Проверка до переключения адаптера: если DoH не отвечает, ничего не меняем.
    client
        .resolve("example.com")
        .map_err(|e| tr!("DoH-сервер не ответил, DNS не изменён: {e}", "DoH server did not answer, DNS unchanged: {e}"))?;
    let stub = doh::Stub::start(client)?;
    let fb = if fallback { boot.iter().find(|i| i.is_ipv4()).copied() } else { None };
    let cfg = dns::stub_point(index, stub.addr(), stub.ipv6(), &template, &boot, fb)?;
    *state.stub.lock().unwrap() = Some(stub);
    state.update(|s| s.dns_stub = Some(cfg));
    dns::flush();
    Ok(stub_status_of(&state))
}

#[tauri::command(async)]
fn dns_stub_disable(state: State<AppState>) -> R<StubStatus> {
    state.require_admin()?;
    state.stub_disable()?;
    Ok(stub_status_of(&state))
}

#[derive(Serialize)]
struct ProxyStatus {
    config: proxy::Config,
    enabled: bool,
    stats: proxy::Stats,
}

fn proxy_status_of(state: &AppState) -> ProxyStatus {
    let s = state.settings.lock().unwrap().clone();
    let stats = state.proxy.lock().unwrap().as_ref().map(|p| p.stats()).unwrap_or_default();
    ProxyStatus { config: s.proxy, enabled: s.proxy_enabled, stats }
}

#[tauri::command(async)]
fn proxy_status(state: State<AppState>) -> ProxyStatus {
    proxy_status_of(&state)
}

#[tauri::command(async)]
fn proxy_start(app: AppHandle, state: State<AppState>, config: proxy::Config) -> R<ProxyStatus> {
    if config.port < 1024 {
        return Err(tr!("порт должен быть от 1024 до 65535", "port must be 1024–65535"));
    }
    config.validate_auth()?;
    let r = state.proxy_start(config);
    refresh_tray(&app);
    r?;
    Ok(proxy_status_of(&state))
}

#[derive(Serialize)]
struct ProxyTestReport {
    results: Vec<proxytest::VariantResult>,
    best: Option<proxytest::Variant>,
    cancelled: bool,
}

/// Сайты для подбора способа по умолчанию.
#[tauri::command(async)]
fn proxy_test_targets() -> &'static [&'static str] {
    proxytest::DEFAULT_TARGETS
}

/// Подбор способа нарезки: каждый вариант на временном прокси, прогресс — событием
/// `proxy-test-progress`. Рабочий и системный прокси не трогаются.
#[tauri::command(async)]
fn proxy_test(app: AppHandle, state: State<AppState>, targets: String, timeout: u64) -> R<ProxyTestReport> {
    let targets = proxytest::parse_targets(&targets);
    if targets.is_empty() {
        return Err(tr!("укажите хотя бы один сайт", "enter at least one site"));
    }
    if state.proxy_testing.swap(true, Ordering::SeqCst) {
        return Err(tr!("подбор уже идёт", "a test is already running"));
    }
    state.proxy_test_cancel.store(false, Ordering::SeqCst);
    let base = state.settings.lock().unwrap().proxy.clone();
    let emit = app.clone();
    let results = proxytest::run(&base, &targets, timeout.clamp(3, 20), &state.proxy_test_cancel, move |p| {
        let _ = emit.emit("proxy-test-progress", p);
    });
    state.proxy_testing.store(false, Ordering::SeqCst);
    let best = proxytest::best(&results).map(|b| b.variant.clone());
    Ok(ProxyTestReport { results, best, cancelled: state.proxy_test_cancel.load(Ordering::SeqCst) })
}

/// Журнал соединений работающего прокси (новые первыми).
#[tauri::command(async)]
fn proxy_log(state: State<AppState>) -> Vec<proxy::LogEntry> {
    state.proxy.lock().unwrap().as_ref().map(|p| p.log()).unwrap_or_default()
}

#[tauri::command(async)]
fn proxy_log_clear(state: State<AppState>) {
    if let Some(p) = state.proxy.lock().unwrap().as_ref() {
        p.clear_log();
    }
}

#[tauri::command]
fn proxy_test_cancel(state: State<AppState>) {
    state.proxy_test_cancel.store(true, Ordering::SeqCst);
}

/// Сохранить настройки прокси; работающий перезапустить с ними.
#[tauri::command(async)]
fn proxy_set_config(app: AppHandle, state: State<AppState>, config: proxy::Config) -> R<ProxyStatus> {
    if config.port < 1024 {
        return Err(tr!("порт должен быть от 1024 до 65535", "port must be 1024–65535"));
    }
    config.validate_auth()?;
    let mut config = config;
    config.normalize();
    if config.split == "custom" {
        proxy::parse_positions(&config.positions)?;
    }
    if state.proxy.lock().unwrap().is_some() {
        let r = state.proxy_start(config);
        refresh_tray(&app);
        r?;
    } else {
        state.update(|s| s.proxy = config);
    }
    Ok(proxy_status_of(&state))
}

#[tauri::command(async)]
fn proxy_stop(app: AppHandle, state: State<AppState>) -> ProxyStatus {
    state.proxy_stop_inner();
    state.update(|s| s.proxy_enabled = false);
    refresh_tray(&app);
    proxy_status_of(&state)
}

#[derive(Serialize)]
struct SniDefaults {
    target: &'static str,
    snis: &'static [&'static str],
}

#[tauri::command(async)]
fn sni_defaults() -> SniDefaults {
    SniDefaults { target: sniscan::DEFAULT_TARGET, snis: sniscan::DEFAULT_SNIS }
}

#[tauri::command(async)]
fn sni_scan(target: String, snis: String, timeout: u64) -> R<sniscan::Report> {
    sniscan::run(&target, &sniscan::parse_snis(&snis), timeout)
}

#[derive(Serialize)]
struct TgStatus {
    config: telegram::Config,
    stats: telegram::Stats,
    link: String,
    default_cf: Vec<String>,
    srvdpi: SrvdpiView,
}

fn tg_status_of(state: &AppState) -> TgStatus {
    let config = state.settings.lock().unwrap().tg.clone();
    let stats = state.tg.lock().unwrap().as_ref().map(|p| p.stats()).unwrap_or_default();
    let link = telegram::link("127.0.0.1", config.port, &config.secret);
    TgStatus { config, stats, link, default_cf: telegram::default_cf_domains(), srvdpi: srvdpi_view(state) }
}

/// Сводка по модулям для бокового меню: off | starting | on | error.
#[derive(Serialize)]
struct Modules {
    zapret: &'static str,
    proxy: &'static str,
    xray: &'static str,
    tor: &'static str,
    telegram: &'static str,
    /// Системный прокси Windows прописан (это всегда прокси-обходчик).
    system_proxy: Option<SystemProxy>,
    /// Изменения от ИИ ждут подтверждения (иначе откат).
    trial: Option<trial::TrialView>,
}

#[derive(Serialize)]
struct SystemProxy {
    port: u16,
    /// Куда по умолчанию уходит трафик: bypass | tor | xray.
    via: &'static str,
}

fn modules_of(state: &AppState) -> Modules {
    let s = state.settings.lock().unwrap().clone();
    let z = state.runner.status();
    // Ошибка сбрасывается при запуске и остановке — красная точка не «залипает».
    let zapret = if z.running { "on" } else if z.last_error.is_some() { "error" } else { "off" };
    let pstats = state.proxy.lock().unwrap().as_ref().map(|p| p.stats());
    let proxy_on = pstats.is_some();
    let tunnel = |running: bool, ready: bool, err: bool, present: bool| -> &'static str {
        match (present, running, ready, err) {
            (false, ..) => "off",
            (_, true, true, _) => "on",
            (_, true, false, _) => "starting",
            (_, false, _, true) => "error",
            _ => "off",
        }
    };
    let tor = state.tor.lock().unwrap().as_ref().map(|t| t.status());
    let tor_s = tor.as_ref().map_or("off", |t| tunnel(t.running, t.ready, t.error.is_some(), true));
    let xr = state.xray.lock().unwrap().as_ref().map(|x| x.status());
    let xray_s = xr.as_ref().map_or("off", |x| tunnel(x.running, x.ready, x.error.is_some(), true));
    let system_proxy = pstats.as_ref().is_some_and(|p| p.system).then(|| SystemProxy {
        port: s.proxy.port,
        via: if s.proxy.rules.tor_scope == "all" && tor_s == "on" {
            "tor"
        } else if s.proxy.rules.xray_scope == "all" && xray_s == "on" {
            "xray"
        } else {
            "bypass"
        },
    });
    Modules {
        zapret,
        proxy: if proxy_on { "on" } else { "off" },
        xray: xray_s,
        tor: tor_s,
        telegram: if state.tg.lock().unwrap().is_some() { "on" } else { "off" },
        system_proxy,
        trial: trial::view(state),
    }
}

#[tauri::command(async)]
fn modules(state: State<AppState>) -> Modules {
    modules_of(&state)
}

fn tg_validate(c: &telegram::Config) -> R<()> {
    if c.port < 1024 {
        return Err(tr!("порт должен быть от 1024 до 65535", "port must be 1024–65535"));
    }
    telegram::parse_secret(&c.secret)?;
    telegram::parse_dc_ip(&c.dc_ip)?;
    Ok(())
}

impl AppState {
    fn tg_start(&self, cfg: telegram::Config) -> R<()> {
        tg_validate(&cfg)?;
        // Drop дожидается потока приёма: порт свободен сразу.
        self.tg.lock().unwrap().take();
        telegram::set_journal(self.tor_work.join("telegram.log"));
        let p = telegram::TgProxy::start(&cfg)?;
        *self.tg.lock().unwrap() = Some(p);
        self.update(|s| {
            s.tg = cfg;
            s.tg.enabled = true;
        });
        // zapret2 на адреса своих Worker'ов, если включён.
        self.srvdpi_refresh();
        Ok(())
    }

    fn tg_stop(&self) {
        self.tg.lock().unwrap().take();
        self.update(|s| s.tg.enabled = false);
        self.srvdpi_refresh();
    }
}

#[derive(Serialize)]
struct TorStatus {
    config: tor::Config,
    status: tor::Status,
    /// tor.exe есть в установке.
    available: bool,
    version: Option<String>,
    /// Домены прокси-обходчика «через Tor».
    domains: Vec<String>,
    /// list | zapret | all
    tor_scope: String,
    /// Российские сайты мимо Tor в режимах «списки zapret» и «весь трафик».
    tor_ru_direct: bool,
    /// Базы geoip/geosite загружены (нужны для правила выше).
    geo_ready: bool,
    proxy_running: bool,
    /// Прокси-обходчик прописан системным прокси Windows.
    proxy_system: bool,
    proxy_port: u16,
    finding: bool,
    srvdpi: SrvdpiView,
}

fn tor_status_of(state: &AppState) -> TorStatus {
    let (config, domains, tor_scope, tor_ru_direct, proxy_port) = {
        let s = state.settings.lock().unwrap();
        (s.tor.clone(), s.proxy.rules.tor.clone(), s.proxy.rules.tor_scope.clone(), s.proxy.rules.tor_ru_direct, s.proxy.port)
    };
    let proxy_stats = state.proxy.lock().unwrap().as_ref().map(|p| p.stats());
    let status = state.tor.lock().unwrap().as_ref().map(|t| t.status()).unwrap_or_else(|| tor::Status { socks_port: config.socks_port, ..Default::default() });
    TorStatus {
        available: state.tor_dir.is_some(),
        version: state.tor_dir.as_deref().and_then(tor::version),
        proxy_running: proxy_stats.is_some(),
        proxy_system: proxy_stats.is_some_and(|s| s.system),
        tor_scope,
        tor_ru_direct,
        geo_ready: geo::get().is_some(),
        finding: state.tor_finding.load(Ordering::SeqCst),
        srvdpi: srvdpi_view(state),
        config,
        status,
        domains,
        proxy_port,
    }
}

impl AppState {
    fn tor_start(&self, mut cfg: tor::Config) -> R<()> {
        cfg.normalize();
        let dir = self.tor_dir.clone().ok_or_else(|| tr!("В этой сборке нет Tor (npm run sync-tor)", "This build has no Tor (npm run sync-tor)"))?;
        let old = self.tor.lock().unwrap().take();
        drop(old);
        // winws2 для мостов — до подключения tor.
        self.srvdpi_sync(self.xray_running_cfg().as_ref(), Some(&cfg));
        let t = match tor::Tor::start(&cfg, &dir, &self.tor_work, proxy_port_if_running(self)) {
            Ok(t) => t,
            Err(e) => {
                self.srvdpi_refresh();
                return Err(e);
            }
        };
        *self.tor.lock().unwrap() = Some(t);
        self.update(|s| {
            s.tor = cfg;
            s.tor.enabled = true;
        });
        Ok(())
    }

    fn tor_stop(&self) {
        let old = self.tor.lock().unwrap().take();
        drop(old);
        self.update(|s| s.tor.enabled = false);
        self.srvdpi_refresh();
    }
}

#[tauri::command(async)]
fn tor_status(state: State<AppState>) -> TorStatus {
    tor_status_of(&state)
}

#[tauri::command(async)]
fn tor_start(app: AppHandle, state: State<AppState>, config: tor::Config) -> R<TorStatus> {
    let r = state.tor_start(config);
    refresh_tray(&app);
    r?;
    Ok(tor_status_of(&state))
}

#[tauri::command(async)]
fn tor_stop(app: AppHandle, state: State<AppState>) -> TorStatus {
    state.tor_stop();
    refresh_tray(&app);
    tor_status_of(&state)
}

/// Сохранить настройки Tor; работающий перезапустить с ними.
#[tauri::command(async)]
fn tor_set_config(state: State<AppState>, mut config: tor::Config) -> R<TorStatus> {
    config.normalize();
    if state.tor.lock().unwrap().is_some() {
        state.tor_start(config)?;
    } else {
        state.update(|s| {
            let enabled = s.tor.enabled;
            s.tor = config;
            s.tor.enabled = enabled;
        });
    }
    Ok(tor_status_of(&state))
}

#[tauri::command(async)]
fn tor_new_identity(state: State<AppState>) -> R<()> {
    state.tor.lock().unwrap().as_ref().ok_or_else(|| tr!("Tor не запущен", "Tor is not running"))?.new_identity()
}

#[tauri::command(async)]
fn tor_log(state: State<AppState>) -> Vec<String> {
    state.tor.lock().unwrap().as_ref().map(|t| t.log()).unwrap_or_default()
}

/// Что прокси-обходчик отправляет через Tor: домены списка и режим (`scope`:
/// list | zapret | all, None — не менять). Работающий прокси перезапускается.
#[tauri::command(async)]
fn tor_set_domains(app: AppHandle, state: State<AppState>, domains: Vec<String>, scope: Option<String>, ru_direct: Option<bool>) -> R<TorStatus> {
    let mut d: Vec<String> = domains
        .iter()
        .map(|x| x.trim().trim_start_matches("*.").trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("").to_ascii_lowercase())
        .filter(|x| !x.is_empty())
        .collect();
    d.dedup();
    let mut cfg = state.settings.lock().unwrap().proxy.clone();
    cfg.rules.tor = d;
    if let Some(sc) = scope {
        cfg.rules.tor_scope = sc;
    }
    if let Some(r) = ru_direct {
        cfg.rules.tor_ru_direct = r;
    }
    cfg.normalize();
    if state.proxy.lock().unwrap().is_some() {
        let r = state.proxy_start(cfg);
        refresh_tray(&app);
        r?;
    } else {
        state.update(|s| s.proxy = cfg);
    }
    let _ = app.emit("proxy-changed", ());
    Ok(tor_status_of(&state))
}

/// Поиск рабочих мостов; прогресс — событием `tor-bridges-progress`.
/// Найденные сохраняются в настройках и идут первыми при подключении.
#[tauri::command(async)]
fn tor_find_bridges(app: AppHandle, state: State<AppState>, kinds: Vec<String>, want: usize) -> R<bridges::Report> {
    let dir = state.tor_dir.clone().ok_or_else(|| tr!("В этой сборке нет Tor", "This build has no Tor"))?;
    let kinds: Vec<&str> = kinds.iter().map(String::as_str).filter(|k| matches!(*k, "obfs4" | "webtunnel")).collect();
    if kinds.is_empty() {
        return Err(tr!("выберите obfs4 и/или webtunnel", "choose obfs4 and/or webtunnel"));
    }
    if state.tor_finding.swap(true, Ordering::SeqCst) {
        return Err(tr!("поиск уже идёт", "a search is already running"));
    }
    state.tor_find_cancel.store(false, Ordering::SeqCst);
    let proxy = proxy_port_if_running(&state);
    let via = state.settings.lock().unwrap().tor.via_proxy;
    let emit = app.clone();
    let want = want.clamp(1, 30);
    let r = bridges::find(&dir, &state.tor_work, &kinds, want, proxy, via && proxy.is_some(), &state.tor_find_cancel, move |p| {
        let _ = emit.emit("tor-bridges-progress", p);
    });
    let mut r = match r {
        Ok(r) => r,
        Err(e) => {
            state.tor_finding.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    // webtunnel, у которых TCP есть, а реле молчит, — перепроверить через zapret2.
    if !r.cancelled && r.found.len() < want && !r.suspects.is_empty() {
        let sus: Vec<String> = r.suspects.iter().take(24).cloned().collect();
        let hosts = srvdpi::tor_hosts(&tor::Config { bridges: sus.clone(), ..Default::default() });
        if let Ok(checker) = bridges::Checker::start(&dir, &sus, proxy.filter(|_| via)) {
            let (emit, nfound) = (app.clone(), r.found.len());
            let revived = state.srvdpi_revive(
                &hosts,
                &|| state.tor_find_cancel.load(Ordering::SeqCst),
                &|i, t| {
                    let _ = emit.emit("tor-bridges-progress", bridges::Progress { stage: "zapret", done: i, total: t, found: nfound });
                },
                &|| checker.check(&sus),
                &|v: &Vec<Option<u64>>| v.iter().any(Option::is_some),
            );
            if let Some((n, res)) = revived {
                let mut add: Vec<bridges::Found> = sus.iter().zip(res).filter_map(|(l, ms)| Some(bridges::Found { line: l.clone(), transport: "webtunnel".into(), ms: ms?, zapret: Some(n) })).collect();
                add.sort_by_key(|f| f.ms);
                add.truncate(want - r.found.len());
                r.found.extend(add);
                r.zapret = Some(n);
                // Без zapret2 эти мосты не работают — включаем его для Tor.
                state.update(|s| {
                    s.srvdpi.tor = true;
                    s.srvdpi.strategy = n;
                });
                state.srvdpi_refresh();
            }
        }
    }
    state.tor_finding.store(false, Ordering::SeqCst);
    if !r.found.is_empty() {
        state.update(|s| s.tor.found = r.found.iter().map(|f| f.line.clone()).collect());
    }
    Ok(r)
}

/// Системный прокси Windows — один на всех: им всегда остаётся прокси-обходчик,
/// а Tor работает через него (по списку, спискам zapret или для всего трафика).
/// Включение запускает прокси, если он выключен; выключение оставляет его работать.
#[tauri::command(async)]
fn tor_system_proxy(app: AppHandle, state: State<AppState>, on: bool) -> R<TorStatus> {
    let mut cfg = state.settings.lock().unwrap().proxy.clone();
    cfg.system = on;
    if on || state.proxy.lock().unwrap().is_some() {
        let r = state.proxy_start(cfg);
        refresh_tray(&app);
        r?;
    } else {
        state.update(|s| s.proxy = cfg);
    }
    let _ = app.emit("proxy-changed", ());
    Ok(tor_status_of(&state))
}

#[tauri::command]
fn tor_find_cancel(state: State<AppState>) {
    state.tor_find_cancel.store(true, Ordering::SeqCst);
}

// ---------- обход zapret2 для серверов Xray и мостов Tor ----------

#[derive(Serialize)]
struct SrvdpiView {
    config: srvdpi::Config,
    running: bool,
    /// Стратегия работающего winws2.
    strategy: Option<u32>,
    /// Сколько адресов серверов в фильтре.
    targets: usize,
    error: Option<String>,
    picking: bool,
    /// Итоги последнего подбора (n = 0 — без обхода).
    pick: Vec<srvdpi::PickRow>,
    /// Для чего был подбор: xray | tor.
    pick_for: String,
    admin: bool,
}

fn srvdpi_view(state: &AppState) -> SrvdpiView {
    let config = state.settings.lock().unwrap().srvdpi.clone();
    let (running, strategy, targets) = match state.srvdpi.lock().unwrap().as_mut() {
        Some(s) => match s.alive() {
            true => (true, Some(s.strategy), s.targets.len()),
            false => (false, None, 0),
        },
        None => (false, None, 0),
    };
    SrvdpiView {
        config,
        running,
        strategy,
        targets,
        error: state.srvdpi_error.lock().unwrap().clone(),
        picking: state.srvdpi_pick_active.load(Ordering::SeqCst),
        pick: state.srvdpi_pick.lock().unwrap().clone(),
        pick_for: state.srvdpi_pick_for.lock().unwrap().clone(),
        admin: winapi::is_admin(),
    }
}

/// Сколько серверов проверять при подборе и сколько секунд ждать ответа.
const PICK_MAX: usize = 40;
const PICK_TIMEOUT: u32 = 6;
/// Мостов при подборе: каждый проверяется заново с каждой стратегией.
const PICK_MAX_BRIDGES: usize = 16;

impl AppState {
    fn srvdpi_work(&self) -> PathBuf {
        self.tor_work.join("srvdpi")
    }

    /// Привести winws2 для серверов в соответствие: включён для работающих
    /// (или запускаемых) Xray и Tor — на их адреса; иначе остановлен.
    fn srvdpi_sync(&self, xray: Option<&xray::Config>, tor: Option<&tor::Config>) {
        // Заодно — какие адреса прокси-обходчик не должен заворачивать в Xray/Tor.
        proxy::set_upstreams(srvdpi::upstream_hosts(xray, tor));
        if self.srvdpi_picking.load(Ordering::SeqCst) {
            return;
        }
        let c = self.settings.lock().unwrap().srvdpi.clone();
        let mut hosts = Vec::new();
        if let Some(x) = xray.filter(|_| c.xray) {
            hosts.extend(srvdpi::xray_hosts(x));
        }
        if let Some(t) = tor.filter(|_| c.tor) {
            hosts.extend(srvdpi::tor_hosts(t));
        }
        if let Some(t) = self.tg_running_cfg().filter(|_| c.tg) {
            hosts.extend(telegram::worker_targets(&t));
        }
        let set_err = |e: Option<String>| *self.srvdpi_error.lock().unwrap() = e;
        if hosts.is_empty() {
            let old = self.srvdpi.lock().unwrap().take();
            drop(old);
            set_err(None);
            return;
        }
        let r = (|| -> R<()> {
            self.require_admin()?;
            let dir = self.dir()?;
            let targets = srvdpi::resolve(&hosts);
            if targets.is_empty() {
                return Err(tr!("не удалось узнать адреса серверов", "could not resolve the server addresses"));
            }
            let s = srvdpi::find(c.strategy).or_else(|| srvdpi::catalog().first()).ok_or("no strategies")?;
            {
                let mut g = self.srvdpi.lock().unwrap();
                if let Some(cur) = g.as_mut() {
                    if cur.strategy == s.n && cur.targets == targets && cur.alive() {
                        return Ok(());
                    }
                }
                let old = g.take();
                drop(old);
            }
            let sh = srvdpi::Shield::start(&dir, &self.srvdpi_work(), s, &targets)?;
            *self.srvdpi.lock().unwrap() = Some(sh);
            Ok(())
        })();
        set_err(r.err());
    }

    /// То же для того, что работает сейчас.
    fn srvdpi_refresh(&self) {
        let (x, t) = {
            let s = self.settings.lock().unwrap();
            (s.xray.clone(), s.tor.clone())
        };
        let x = self.xray.lock().unwrap().is_some().then_some(x);
        let t = self.tor.lock().unwrap().is_some().then_some(t);
        self.srvdpi_sync(x.as_ref(), t.as_ref());
    }

    fn tg_running_cfg(&self) -> Option<telegram::Config> {
        let t = self.settings.lock().unwrap().tg.clone();
        self.tg.lock().unwrap().is_some().then_some(t)
    }

    fn tor_running_cfg(&self) -> Option<tor::Config> {
        let t = self.settings.lock().unwrap().tor.clone();
        self.tor.lock().unwrap().is_some().then_some(t)
    }

    fn xray_running_cfg(&self) -> Option<xray::Config> {
        let x = self.settings.lock().unwrap().xray.clone();
        self.xray.lock().unwrap().is_some().then_some(x)
    }
}

impl AppState {
    /// Перепроверка через zapret2 того, что не ответило напрямую: winws2 на адреса
    /// `hosts` по очереди со стратегиями `srvdpi::quick`, после каждой — `check`.
    /// Первая стратегия, с которой `good`, и её результат. Без прав, сборки zapret
    /// или во время подбора — None.
    fn srvdpi_revive<T>(&self, hosts: &[(String, u16)], stop: &dyn Fn() -> bool, progress: &dyn Fn(usize, usize), check: &dyn Fn() -> T, good: &dyn Fn(&T) -> bool) -> Option<(u32, T)> {
        if !winapi::is_admin() {
            return None;
        }
        let zdir = self.dir().ok()?;
        let targets = srvdpi::resolve(hosts);
        if targets.is_empty() || self.srvdpi_picking.swap(true, Ordering::SeqCst) {
            return None;
        }
        let cur = {
            let c = self.settings.lock().unwrap().srvdpi.clone();
            (c.xray || c.tor).then_some(c.strategy)
        };
        let order = srvdpi::quick(cur);
        let old = self.srvdpi.lock().unwrap().take();
        drop(old);
        let mut out = None;
        for (i, n) in order.iter().enumerate() {
            if stop() {
                break;
            }
            progress(i, order.len());
            let Some(s) = srvdpi::find(*n) else { continue };
            let Ok(sh) = srvdpi::Shield::start(&zdir, &self.srvdpi_work(), s, &targets) else { continue };
            let r = check();
            drop(sh);
            if good(&r) {
                out = Some((*n, r));
                break;
            }
        }
        self.srvdpi_picking.store(false, Ordering::SeqCst);
        self.srvdpi_refresh();
        out
    }
}

impl AppState {
    /// Выполнить `f` с winws2 стратегии `n` на адреса `hosts` (проверки серверов,
    /// когда «через zapret2» включён). Без прав, сборки zapret или во время подбора —
    /// просто `f`. Второе значение — был ли zapret2.
    fn srvdpi_with<T>(&self, hosts: &[(String, u16)], n: u32, f: impl FnOnce() -> T) -> (T, bool) {
        let ready = winapi::is_admin() && srvdpi::find(n).is_some();
        let zdir = self.dir().ok().filter(|_| ready);
        let targets = zdir.as_ref().map(|_| srvdpi::resolve(hosts)).unwrap_or_default();
        if zdir.is_none() || targets.is_empty() || self.srvdpi_picking.swap(true, Ordering::SeqCst) {
            return (f(), false);
        }
        let old = self.srvdpi.lock().unwrap().take();
        drop(old);
        let sh = srvdpi::Shield::start(zdir.as_deref().unwrap(), &self.srvdpi_work(), srvdpi::find(n).unwrap(), &targets);
        let on = sh.is_ok();
        let r = f();
        drop(sh);
        self.srvdpi_picking.store(false, Ordering::SeqCst);
        self.srvdpi_refresh();
        (r, on)
    }

    /// Как xray сейчас ходит к серверам: нарезка, прокси-обходчик (если он работает).
    fn xray_dial(&self, cfg: &xray::Config) -> xray::Dial {
        let mut c = cfg.clone();
        c.via_port = proxy_port_if_running(self);
        xray::Dial::of(&c)
    }
}

/// Открывается ли TCP до адреса (сервер жив, но молчит — похоже на DPI).
fn tcp_alive(host: &str, port: u16) -> bool {
    use std::net::ToSocketAddrs;
    let Some(a) = (host.trim_start_matches('[').trim_end_matches(']'), port).to_socket_addrs().ok().and_then(|mut a| a.next()) else { return false };
    std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(3)).is_ok()
}

#[tauri::command(async)]
fn srvdpi_catalog() -> Vec<srvdpi::Strategy> {
    srvdpi::catalog().to_vec()
}

/// Включить или выключить обход для Xray и Tor, сменить стратегию.
#[tauri::command(async)]
fn srvdpi_set(state: State<AppState>, config: srvdpi::Config) -> R<SrvdpiView> {
    if srvdpi::find(config.strategy).is_none() {
        return Err(tr!("нет такой стратегии", "no such strategy"));
    }
    if (config.xray || config.tor || config.tg) && !winapi::is_admin() {
        return Err(tr!("нужны права администратора: winws2 работает с драйвером WinDivert", "administrator rights required: winws2 uses the WinDivert driver"));
    }
    state.update(|s| s.srvdpi = config);
    state.srvdpi_refresh();
    Ok(srvdpi_view(&state))
}

/// Подбор для Xray (`which` = xray: задержка серверов) или Tor (tor: ответ своих
/// мостов webtunnel и обычных) — без обхода и с каждой стратегией по очереди.
/// Лучшая (больше ответивших, затем меньше задержка) включается для этого модуля.
/// Итоги появляются в `xray_status` / `tor_status` по ходу подбора.
#[tauri::command(async)]
fn srvdpi_pick(state: State<AppState>, which: Option<String>) -> R<SrvdpiView> {
    let tor_mode = which.as_deref() == Some("tor");
    // Telegram: ответ дата-центра через свой Worker (три запроса подряд).
    let tg_mode = which.as_deref() == Some("tg");
    let tgcfg = state.settings.lock().unwrap().tg.clone();
    state.require_admin()?;
    let zdir = state.dir()?;
    // Что проверяем: серверы Xray или мосты, и их адреса для фильтра.
    let (xcfg, tcfg) = {
        let s = state.settings.lock().unwrap();
        (s.xray.clone(), s.tor.clone())
    };
    let entries: Vec<&xray::Entry> = xcfg.servers.iter().take(PICK_MAX).collect();
    let lines: Vec<String> = srvdpi::tor_pick_lines(&tcfg).into_iter().take(PICK_MAX_BRIDGES).collect();
    let (xdir, tdir) = (state.xray_dir.clone(), state.tor_dir.clone());
    let hosts: Vec<(String, u16)> = if tg_mode {
        if tgcfg.cf_workers.is_empty() {
            return Err(tr!("нет своего Worker'а: добавьте его на вкладке Telegram → Routes", "no Worker of your own: add one on Telegram → Routes"));
        }
        telegram::worker_targets(&tgcfg)
    } else if tor_mode {
        tdir.as_ref().ok_or_else(|| tr!("В этой сборке нет Tor", "This build has no Tor"))?;
        if lines.is_empty() {
            return Err(tr!(
                "нет мостов webtunnel или обычных: obfs4, snowflake и meek обход не затрагивает. Найдите мосты webtunnel на вкладке Bridges или добавьте свои",
                "no webtunnel or vanilla bridges: obfs4, snowflake and meek are not affected by the bypass. Find webtunnel bridges on the Bridges tab or add your own"
            ));
        }
        srvdpi::tor_hosts(&tor::Config { bridges: lines.clone(), found: vec![], ..Default::default() })
    } else {
        xdir.as_ref().ok_or_else(|| tr!("В этой сборке нет Xray", "This build has no Xray"))?;
        if entries.is_empty() {
            return Err(tr!("нет серверов Xray: добавьте подписку или сервер", "no Xray servers: add a subscription or a server"));
        }
        entries.iter().map(|e| (e.server.address.clone(), e.server.port)).collect()
    };
    let targets = srvdpi::resolve(&hosts);
    if targets.is_empty() {
        return Err(tr!("не удалось узнать адреса серверов", "could not resolve the server addresses"));
    }
    if state.tor_finding.load(Ordering::SeqCst) || state.xray_testing.load(Ordering::SeqCst) || state.xray_speed_testing.load(Ordering::SeqCst) || state.srvdpi_picking.swap(true, Ordering::SeqCst) {
        return Err(tr!("проверка уже идёт", "a test is already running"));
    }
    // Чей подбор — сразу: вкладка, открытая заново, по нему узнаёт, что он идёт.
    *state.srvdpi_pick_for.lock().unwrap() = if tg_mode { "tg" } else if tor_mode { "tor" } else { "xray" }.into();
    state.srvdpi_pick.lock().unwrap().clear();
    state.srvdpi_pick_active.store(true, Ordering::SeqCst);
    // Проверщик мостов — один lyrebird на весь подбор.
    let checker = if tor_mode {
        let proxy = proxy_port_if_running(&state).filter(|_| tcfg.via_proxy);
        match bridges::Checker::start(tdir.as_deref().unwrap(), &lines, proxy) {
            Ok(c) => Some(c),
            Err(e) => {
                state.srvdpi_pick_active.store(false, Ordering::SeqCst);
                state.srvdpi_picking.store(false, Ordering::SeqCst);
                return Err(e);
            }
        }
    } else {
        None
    };
    state.srvdpi_pick_stop.store(false, Ordering::SeqCst);
    // Работающий winws2 для серверов на время подбора не нужен.
    let old = state.srvdpi.lock().unwrap().take();
    drop(old);
    let work = xray_work(&state).join("pick");
    let mut total = if tor_mode { lines.len() } else { entries.len() };
    let measure = |dial: xray::Dial| -> R<Vec<u64>> {
        if tg_mode {
            return Ok(telegram::worker_probe(&tgcfg).0);
        }
        match &checker {
            Some(c) => Ok(c.check(&lines).into_iter().flatten().collect()),
            None => Ok(xray::test(xdir.as_deref().unwrap(), &work, &entries, PICK_TIMEOUT, dial)?.into_iter().filter_map(|p| p.ms).collect()),
        }
    };
    if tg_mode {
        // Проверок: по три запроса и загрузке на каждый адрес Worker'а.
        total = telegram::worker_probe_total(&tgcfg);
    }
    // Xray: ещё строки «нарезка в xray» и «через прокси-обходчик» (если он работает) —
    // сравнить с тем, что умеют без zapret2.
    let via = proxy_port_if_running(&state).filter(|_| !tor_mode && !tg_mode && !xcfg.tun);
    let extra: Vec<u32> = if tor_mode || tg_mode { vec![] } else { std::iter::once(srvdpi::FRAGMENT_ROW).chain(via.map(|_| srvdpi::PROXY_ROW)).collect() };
    let numbers: Vec<u32> = std::iter::once(0).chain(extra).chain(srvdpi::catalog().iter().map(|s| s.n)).collect();
    for n in numbers {
        if state.srvdpi_pick_stop.load(Ordering::SeqCst) {
            break;
        }
        let mut row = srvdpi::PickRow { n, alive: 0, total, avg_ms: None, error: None };
        let shield = match srvdpi::find(n).map(|s| srvdpi::Shield::start(&zdir, &state.srvdpi_work(), s, &targets)) {
            Some(Err(e)) => {
                row.error = Some(e);
                None
            }
            Some(Ok(s)) => Some(s),
            None => None,
        };
        if row.error.is_none() {
            let dial = match n {
                srvdpi::FRAGMENT_ROW => xray::Dial { fragment: true, via: None },
                srvdpi::PROXY_ROW => xray::Dial { fragment: false, via },
                _ => xray::Dial::default(),
            };
            match measure(dial) {
                Ok(ms) => {
                    row.alive = ms.len();
                    row.avg_ms = (!ms.is_empty()).then(|| ms.iter().sum::<u64>() / ms.len() as u64);
                }
                Err(e) => row.error = Some(e),
            }
        }
        drop(shield);
        state.srvdpi_pick.lock().unwrap().push(row);
    }
    drop(checker);
    let best = srvdpi::best(&state.srvdpi_pick.lock().unwrap()).map(|r| r.n);
    state.srvdpi_picking.store(false, Ordering::SeqCst);
    state.srvdpi_pick_active.store(false, Ordering::SeqCst);
    if let Some(n) = best {
        state.update(|s| {
            s.srvdpi.strategy = n;
            if tg_mode {
                s.srvdpi.tg = true;
            } else if tor_mode {
                s.srvdpi.tor = true;
            } else {
                s.srvdpi.xray = true;
            }
        });
    }
    state.srvdpi_refresh();
    Ok(srvdpi_view(&state))
}

#[tauri::command(async)]
fn srvdpi_pick_stop(state: State<AppState>) {
    state.srvdpi_pick_stop.store(true, Ordering::SeqCst);
}

#[derive(Serialize)]
struct XrayServerView {
    id: String,
    sub: Option<String>,
    name: String,
    protocol: String,
    address: String,
    port: u16,
    transport: String,
    /// Почему Xray этот сервер не примет (VLESS без шифрования) — он пропускается.
    unusable: Option<String>,
}

#[derive(Serialize)]
struct XrayStatus {
    port: u16,
    selected: String,
    routing: xray::Routing,
    fragment: bool,
    via_proxy: bool,
    tun: bool,
    enabled: bool,
    subs: Vec<xray::Sub>,
    servers: Vec<XrayServerView>,
    pings: std::collections::HashMap<String, xray::Ping>,
    speeds: std::collections::HashMap<String, xray::Speed>,
    speed_testing: bool,
    status: xray::Status,
    available: bool,
    version: Option<String>,
    domains: Vec<String>,
    scope: String,
    proxy_running: bool,
    proxy_system: bool,
    proxy_port: u16,
    testing: bool,
    srvdpi: SrvdpiView,
}

fn xray_status_of(state: &AppState) -> XrayStatus {
    let (c, domains, scope, proxy_port) = {
        let s = state.settings.lock().unwrap();
        (s.xray.clone(), s.proxy.rules.xray.clone(), s.proxy.rules.xray_scope.clone(), s.proxy.port)
    };
    let proxy_stats = state.proxy.lock().unwrap().as_ref().map(|p| p.stats());
    let status = state.xray.lock().unwrap().as_ref().map(|x| x.status()).unwrap_or(xray::Status { port: c.port, ..Default::default() });
    XrayStatus {
        servers: c
            .servers
            .iter()
            .map(|e| XrayServerView {
                id: e.id.clone(),
                sub: e.sub.clone(),
                name: e.server.name.clone(),
                protocol: e.server.protocol.clone(),
                address: e.server.address.clone(),
                port: e.server.port,
                transport: e.server.transport.clone(),
                unusable: xray::unusable(e),
            })
            .collect(),
        port: c.port,
        selected: c.selected,
        routing: c.routing,
        fragment: c.fragment,
        via_proxy: c.via_proxy,
        tun: c.tun,
        enabled: c.enabled,
        subs: c.subs,
        pings: state.xray_pings.lock().unwrap().clone(),
        speeds: state.xray_speeds.lock().unwrap().clone(),
        speed_testing: state.xray_speed_testing.load(Ordering::SeqCst),
        status,
        available: state.xray_dir.is_some(),
        version: state.xray_dir.as_deref().and_then(xray::version),
        domains,
        scope,
        proxy_running: proxy_stats.is_some(),
        proxy_system: proxy_stats.is_some_and(|s| s.system),
        proxy_port,
        testing: state.xray_testing.load(Ordering::SeqCst),
        srvdpi: srvdpi_view(state),
    }
}

fn xray_work(state: &AppState) -> PathBuf {
    state.tor_work.join("xray")
}

impl AppState {
    fn xray_start(&self, mut cfg: xray::Config) -> R<()> {
        let dir = self.xray_dir.clone().ok_or_else(|| tr!("В этой сборке нет Xray (npm run sync-xray)", "This build has no Xray (npm run sync-xray)"))?;
        cfg.via_port = proxy_port_if_running(self);
        if cfg.via_proxy && !cfg.tun && cfg.via_port.is_none() {
            return Err(tr!(
                "включите прокси-обходчик: Xray настроен ходить к серверам через него",
                "turn on the bypass proxy: Xray is set to reach its servers through it"
            ));
        }
        let old = self.xray.lock().unwrap().take();
        drop(old);
        // Дать старому процессу отпустить порт.
        std::thread::sleep(std::time::Duration::from_millis(150));
        // winws2 для серверов — до первых подключений xray.
        self.srvdpi_sync(Some(&cfg), self.tor_running_cfg().as_ref());
        let x = match xray::Xray::start(&cfg, &dir, &xray_work(self)) {
            Ok(x) => x,
            Err(e) => {
                self.srvdpi_refresh();
                return Err(e);
            }
        };
        *self.xray.lock().unwrap() = Some(x);
        self.update(|s| {
            s.xray = cfg;
            s.xray.enabled = true;
        });
        Ok(())
    }

    fn xray_stop(&self) {
        let old = self.xray.lock().unwrap().take();
        drop(old);
        self.update(|s| s.xray.enabled = false);
        self.srvdpi_refresh();
    }

    /// Сохранить конфиг Xray; работающий перезапустить с ним.
    fn xray_save(&self, cfg: xray::Config) -> R<()> {
        if self.xray.lock().unwrap().is_some() {
            self.xray_start(cfg)
        } else {
            self.update(|s| {
                let enabled = s.xray.enabled;
                s.xray = cfg;
                s.xray.enabled = enabled;
            });
            Ok(())
        }
    }

    /// Обновить подписку (`None` — все). Ошибка подписки сохраняется в ней же.
    ///
    /// Скачивание идёт без замка настроек (это до 25 с на подписку), а итог
    /// ложится на свежие настройки только по этим подпискам: правки, сделанные за
    /// это время в окне, через MCP или фоном, не теряются. Работающий Xray
    /// перезапускается, только если изменились серверы или выбранный.
    fn xray_update_subs(&self, only: Option<&str>) -> Vec<String> {
        let proxy = proxy_port_if_running(self);
        let subs: Vec<(String, String)> = self
            .settings
            .lock()
            .unwrap()
            .xray
            .subs
            .iter()
            .filter(|s| only.is_none_or(|o| o == s.id))
            .map(|s| (s.id.clone(), s.url.clone()))
            .collect();
        let fetched: Vec<_> = subs.into_iter().map(|(id, url)| (id, xray::fetch_sub(&url, proxy))).collect();
        let mut notes = Vec::new();
        let mut cfg = self.settings.lock().unwrap().xray.clone();
        let before = (cfg.servers.clone(), cfg.selected.clone());
        for (id, res) in fetched {
            // Подписку удалили, пока она скачивалась.
            if !cfg.subs.iter().any(|s| s.id == id) {
                continue;
            }
            match res {
                Ok((servers, info, errs)) => {
                    let n = servers.len();
                    xray::apply_sub(&mut cfg, &id, servers);
                    if let Some(s) = cfg.subs.iter_mut().find(|s| s.id == id) {
                        // Имя по умолчанию — хост ссылки; его заменяет название из подписки.
                        let host = s.url.split("://").nth(1).and_then(|r| r.split(['/', '?', ':']).next()).unwrap_or("").to_string();
                        if !info.title.is_empty() && (s.name.is_empty() || s.name == s.url || s.name == host) {
                            s.name = info.title.clone();
                        }
                        s.info = info;
                        s.updated = util::now_secs();
                        let skipped = errs.len();
                        s.error = (skipped > 0).then(|| tr!("пропущено строк: {skipped}", "lines skipped: {skipped}"));
                        notes.push(format!("{}: {n}", s.name));
                    }
                }
                Err(e) => {
                    if let Some(s) = cfg.subs.iter_mut().find(|s| s.id == id) {
                        s.error = Some(e.clone());
                        notes.push(format!("{}: {e}", s.name));
                    }
                }
            }
        }
        let changed = (&cfg.servers, &cfg.selected) != (&before.0, &before.1);
        if changed && self.xray.lock().unwrap().is_some() {
            if let Err(e) = self.xray_start(cfg) {
                notes.push(e);
            }
        } else {
            // Только подписки, серверы и выбранный: остальное могли поменять за время скачивания.
            self.update(|s| {
                s.xray.subs = cfg.subs;
                s.xray.servers = cfg.servers;
                s.xray.selected = cfg.selected;
            });
        }
        notes
    }
}

#[tauri::command(async)]
fn xray_status(state: State<AppState>) -> XrayStatus {
    xray_status_of(&state)
}

#[tauri::command(async)]
fn xray_start(app: AppHandle, state: State<AppState>) -> R<XrayStatus> {
    let cfg = state.settings.lock().unwrap().xray.clone();
    let r = state.xray_start(cfg);
    refresh_tray(&app);
    r?;
    Ok(xray_status_of(&state))
}

#[tauri::command(async)]
fn xray_stop(app: AppHandle, state: State<AppState>) -> XrayStatus {
    state.xray_stop();
    refresh_tray(&app);
    xray_status_of(&state)
}

/// Порт, выбранный сервер, маршрутизация, нарезка; работающий xray перезапускается.
#[tauri::command(async)]
fn xray_set(state: State<AppState>, port: u16, selected: String, routing: xray::Routing, fragment: bool, via_proxy: Option<bool>) -> R<XrayStatus> {
    if port < 1024 {
        return Err(tr!("порт должен быть от 1024 до 65535", "port must be 1024–65535"));
    }
    let mut cfg = state.settings.lock().unwrap().xray.clone();
    cfg.port = port;
    cfg.selected = if selected == xray::AUTO || cfg.servers.iter().any(|e| e.id == selected) { selected } else { xray::AUTO.into() };
    let clean = |v: Vec<String>| v.into_iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>();
    cfg.routing = xray::Routing { direct: clean(routing.direct), proxy: clean(routing.proxy), block: clean(routing.block), ..routing };
    cfg.fragment = fragment;
    if let Some(v) = via_proxy {
        cfg.via_proxy = v;
    }
    state.xray_save(cfg)?;
    Ok(xray_status_of(&state))
}

/// Режим TUN: весь трафик ПК через Xray. Работающий Xray перезапускается.
#[tauri::command(async)]
fn xray_set_tun(app: AppHandle, state: State<AppState>, on: bool) -> R<XrayStatus> {
    if on && !winapi::is_admin() {
        return Err(tr!("режим TUN требует прав администратора", "TUN mode needs administrator rights"));
    }
    let mut cfg = state.settings.lock().unwrap().xray.clone();
    cfg.tun = on;
    let r = state.xray_save(cfg);
    refresh_tray(&app);
    r?;
    Ok(xray_status_of(&state))
}

#[derive(Serialize)]
struct XrayAdded {
    status: XrayStatus,
    added: usize,
    errors: Vec<String>,
}

/// Добавить: ссылку подписки (http/https без `@`), ссылки серверов, base64 или JSON.
#[tauri::command(async)]
fn xray_add(state: State<AppState>, text: String) -> R<XrayAdded> {
    let t = text.trim();
    if t.is_empty() {
        return Err(tr!("вставьте ссылку или подписку", "paste a link or a subscription"));
    }
    let is_sub = (t.starts_with("https://") || t.starts_with("http://")) && !t.contains('\n') && !t.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("").contains('@');
    if is_sub {
        let mut cfg = state.settings.lock().unwrap().xray.clone();
        if cfg.subs.iter().any(|s| s.url == t) {
            return Err(tr!("эта подписка уже добавлена", "this subscription is already added"));
        }
        let id = xray::short_id(t);
        let host = t.split("://").nth(1).and_then(|r| r.split(['/', '?', ':']).next()).unwrap_or(t).to_string();
        cfg.subs.push(xray::Sub { id: id.clone(), name: host, url: t.to_string(), info: Default::default(), updated: 0, error: None });
        state.update(|s| s.xray.subs = cfg.subs.clone());
        let before = state.settings.lock().unwrap().xray.servers.len();
        state.xray_update_subs(Some(&id));
        let (after, err) = {
            let s = state.settings.lock().unwrap();
            (s.xray.servers.len(), s.xray.subs.iter().find(|x| x.id == id).and_then(|x| x.error.clone()))
        };
        if after == before {
            if let Some(e) = err {
                return Err(e);
            }
        }
        return Ok(XrayAdded { status: xray_status_of(&state), added: after.saturating_sub(before), errors: err.into_iter().collect() });
    }
    let (servers, errors) = xraylinks::parse_subscription(t);
    if servers.is_empty() {
        return Err(errors.first().cloned().unwrap_or_else(|| tr!("ссылок не найдено", "no links found")));
    }
    let mut cfg = state.settings.lock().unwrap().xray.clone();
    let mut added = 0;
    for s in servers {
        let e = xray::entry(s, None);
        if !cfg.servers.iter().any(|x| x.id == e.id) {
            cfg.servers.push(e);
            added += 1;
        }
    }
    state.xray_save(cfg)?;
    Ok(XrayAdded { status: xray_status_of(&state), added, errors })
}

#[tauri::command(async)]
fn xray_sub_update(state: State<AppState>, id: Option<String>) -> R<XrayStatus> {
    // Ошибки подписок сохраняются в них самих и видны в статусе.
    state.xray_update_subs(id.as_deref());
    if id.is_some() {
        let err = state.settings.lock().unwrap().xray.subs.iter().find(|s| Some(&s.id) == id.as_ref()).and_then(|s| s.error.clone());
        if let Some(e) = err.filter(|e| !e.starts_with(&tr!("пропущено", "lines skipped"))) {
            return Err(e);
        }
    }
    Ok(xray_status_of(&state))
}

#[tauri::command(async)]
fn xray_sub_remove(state: State<AppState>, id: String) -> R<XrayStatus> {
    let mut cfg = state.settings.lock().unwrap().xray.clone();
    cfg.subs.retain(|s| s.id != id);
    cfg.servers.retain(|e| e.sub.as_deref() != Some(id.as_str()));
    if cfg.selected != xray::AUTO && !cfg.servers.iter().any(|e| e.id == cfg.selected) {
        cfg.selected = xray::AUTO.into();
    }
    if cfg.servers.is_empty() && state.xray.lock().unwrap().is_some() {
        state.xray_stop();
        state.update(|s| s.xray = cfg);
    } else {
        state.xray_save(cfg)?;
    }
    Ok(xray_status_of(&state))
}

#[tauri::command(async)]
fn xray_server_remove(state: State<AppState>, id: String) -> R<XrayStatus> {
    let mut cfg = state.settings.lock().unwrap().xray.clone();
    cfg.servers.retain(|e| e.id != id || e.sub.is_some());
    if cfg.selected == id {
        cfg.selected = xray::AUTO.into();
    }
    state.xray_save(cfg)?;
    Ok(xray_status_of(&state))
}

/// Настоящая задержка через каждый сервер (generate_204), отдельным xray.
#[tauri::command(async)]
fn xray_test(state: State<AppState>) -> R<XrayStatus> {
    let dir = state.xray_dir.clone().ok_or_else(|| tr!("В этой сборке нет Xray", "This build has no Xray"))?;
    let _job = state.xray_job.try_lock().map_err(|_| tr!("проверка уже идёт", "a test is already running"))?;
    state.xray_testing.store(true, Ordering::SeqCst);
    let (cfg, srv) = {
        let s = state.settings.lock().unwrap();
        (s.xray.clone(), s.srvdpi.clone())
    };
    let entries: Vec<&xray::Entry> = cfg.servers.iter().collect();
    // Проверяем так, как xray подключается на деле: нарезка, прокси-обходчик, zapret2.
    let dial = state.xray_dial(&cfg);
    let hosts: Vec<(String, u16)> = entries.iter().map(|e| (e.server.address.clone(), e.server.port)).collect();
    let run = || xray::test(&dir, &xray_work(&state).join("test"), &entries, 10, dial);
    let (r, z) = if srv.xray { state.srvdpi_with(&hosts, srv.strategy, run) } else { (run(), false) };
    let r = r.map(|mut v| {
        if z {
            v.iter_mut().for_each(|p| p.zapret = Some(srv.strategy));
        }
        v
    });
    let mut pings = match r {
        Ok(p) => p,
        Err(e) => {
            state.xray_testing.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    // Не ответили, но TCP до сервера открывается — похоже на DPI: перепроверить через zapret2.
    let silent: Vec<&xray::Entry> = {
        let ids: Vec<&str> = pings.iter().filter(|p| p.ms.is_none()).map(|p| p.id.as_str()).collect();
        let cand: Vec<&xray::Entry> = entries.iter().copied().filter(|e| ids.contains(&e.id.as_str()) && xray::unusable(e).is_none()).take(30).collect();
        let alive: Vec<bool> = std::thread::scope(|sc| {
            let hs: Vec<_> = cand.iter().map(|e| sc.spawn(|| tcp_alive(&e.server.address, e.server.port))).collect();
            hs.into_iter().map(|h| h.join().unwrap_or(false)).collect()
        });
        cand.into_iter().zip(alive).filter(|(_, a)| *a).map(|(e, _)| e).collect()
    };
    if !silent.is_empty() {
        let hosts: Vec<(String, u16)> = silent.iter().map(|e| (e.server.address.clone(), e.server.port)).collect();
        let work = xray_work(&state).join("test");
        let revived = state.srvdpi_revive(
            &hosts,
            &|| false,
            &|_, _| {},
            &|| xray::test(&dir, &work, &silent, 8, dial).unwrap_or_default(),
            &|v: &Vec<xray::Ping>| v.iter().any(|p| p.ms.is_some()),
        );
        if let Some((n, res)) = revived {
            for p in res.into_iter().filter(|p| p.ms.is_some()) {
                if let Some(x) = pings.iter_mut().find(|x| x.id == p.id) {
                    *x = xray::Ping { zapret: Some(n), revived: true, ..p };
                }
            }
            // Эти серверы работают только через zapret2 — включаем его для Xray.
            state.update(|s| {
                s.srvdpi.xray = true;
                s.srvdpi.strategy = n;
            });
            state.srvdpi_refresh();
        }
    }
    state.xray_testing.store(false, Ordering::SeqCst);
    let mut m = state.xray_pings.lock().unwrap();
    m.clear();
    for p in pings {
        m.insert(p.id.clone(), p);
    }
    drop(m);
    Ok(xray_status_of(&state))
}

/// Сколько серверов проверять на скорость за раз и сколько секунд качать через каждый.
const SPEED_MAX: usize = 15;
const SPEED_SECS: u32 = 8;

/// Скорость загрузки через серверы — по очереди. `ids` — какие; иначе ответившие
/// на проверку задержки (быстрейшие первыми), а если её не было — первые по списку.
/// Результаты появляются в `xray_status` по ходу проверки.
#[tauri::command(async)]
fn xray_speed(state: State<AppState>, ids: Option<Vec<String>>) -> R<XrayStatus> {
    let dir = state.xray_dir.clone().ok_or_else(|| tr!("В этой сборке нет Xray", "This build has no Xray"))?;
    let _job = state.xray_job.try_lock().map_err(|_| tr!("проверка уже идёт", "a test is already running"))?;
    state.xray_speed_testing.store(true, Ordering::SeqCst);
    state.xray_speed_stop.store(false, Ordering::SeqCst);
    let cfg = state.settings.lock().unwrap().xray.clone();
    let pings = state.xray_pings.lock().unwrap().clone();
    let mut entries: Vec<&xray::Entry> = match &ids {
        Some(ids) => cfg.servers.iter().filter(|e| ids.contains(&e.id)).collect(),
        None if pings.values().any(|p| p.ms.is_some()) => {
            let mut v: Vec<&xray::Entry> = cfg.servers.iter().filter(|e| pings.get(&e.id).is_some_and(|p| p.ms.is_some())).collect();
            v.sort_by_key(|e| pings[&e.id].ms);
            v
        }
        None => cfg.servers.iter().collect(),
    };
    entries.truncate(SPEED_MAX);
    {
        let mut m = state.xray_speeds.lock().unwrap();
        for e in &entries {
            m.remove(&e.id);
        }
    }
    let dial = state.xray_dial(&cfg);
    let srv = state.settings.lock().unwrap().srvdpi.clone();
    let hosts: Vec<(String, u16)> = entries.iter().map(|e| (e.server.address.clone(), e.server.port)).collect();
    let run = || {
        xray::speed_test(&dir, &xray_work(&state).join("speed"), &entries, SPEED_SECS, dial, &|| state.xray_speed_stop.load(Ordering::SeqCst), &|s| {
            state.xray_speeds.lock().unwrap().insert(s.id.clone(), s);
        })
    };
    let r = if srv.xray { state.srvdpi_with(&hosts, srv.strategy, run).0 } else { run() };
    state.xray_speed_testing.store(false, Ordering::SeqCst);
    r?;
    Ok(xray_status_of(&state))
}

#[tauri::command(async)]
fn xray_speed_stop(state: State<AppState>) {
    state.xray_speed_stop.store(true, Ordering::SeqCst);
}

#[tauri::command(async)]
fn xray_log(state: State<AppState>) -> Vec<String> {
    state.xray.lock().unwrap().as_ref().map(|x| x.log()).unwrap_or_default()
}

/// Что прокси-обходчик отправляет через Xray: домены и режим (list | zapret | all).
#[tauri::command(async)]
fn xray_set_domains(app: AppHandle, state: State<AppState>, domains: Vec<String>, scope: Option<String>) -> R<XrayStatus> {
    let mut cfg = state.settings.lock().unwrap().proxy.clone();
    cfg.rules.xray = domains;
    if let Some(sc) = scope {
        cfg.rules.xray_scope = sc;
    }
    cfg.normalize();
    if state.proxy.lock().unwrap().is_some() {
        let r = state.proxy_start(cfg);
        refresh_tray(&app);
        r?;
    } else {
        state.update(|s| s.proxy = cfg);
    }
    let _ = app.emit("proxy-changed", ());
    Ok(xray_status_of(&state))
}

#[derive(Serialize)]
struct NetStatus {
    rules: netrules::NetRules,
    current: Vec<String>,
    allowed: bool,
    paused: bool,
}

fn net_status_of(state: &AppState) -> NetStatus {
    let rules = state.settings.lock().unwrap().net.clone();
    let current = state.net_names.lock().unwrap().clone();
    NetStatus {
        allowed: rules.allowed(&current),
        paused: state.net_paused_proxy.load(Ordering::SeqCst) || state.net_paused_zapret.load(Ordering::SeqCst),
        rules,
        current,
    }
}

fn net_changed(app: &AppHandle) {
    let _ = app.emit("proxy-changed", ());
    let st = app.state::<AppState>().runner.status();
    let _ = app.emit("status", &st);
    refresh_tray(app);
}

#[tauri::command(async)]
fn net_status(state: State<AppState>) -> NetStatus {
    // Окно открыто — имена перечитать (дёшево, по запросу).
    *state.net_names.lock().unwrap() = netrules::current();
    net_status_of(&state)
}

#[tauri::command(async)]
fn net_set(app: AppHandle, state: State<AppState>, mut rules: netrules::NetRules) -> NetStatus {
    rules.normalize();
    state.update(|s| s.net = rules);
    if state.net_apply() {
        net_changed(&app);
    }
    net_status_of(&state)
}

#[derive(Serialize)]
struct McpStatus {
    settings: mcp::Settings,
    running: bool,
    url: String,
    error: Option<String>,
}

fn mcp_status_of(state: &AppState) -> McpStatus {
    let settings = state.settings.lock().unwrap().mcp.clone();
    McpStatus {
        running: state.mcp.lock().unwrap().is_some(),
        url: format!("http://127.0.0.1:{}/mcp", settings.port),
        error: state.mcp_error.lock().unwrap().clone(),
        settings,
    }
}

/// Запустить или остановить MCP-сервер по настройкам.
fn mcp_apply(app: &AppHandle) {
    let st = app.state::<AppState>();
    st.mcp.lock().unwrap().take();
    let s = st.settings.lock().unwrap().mcp.clone();
    *st.mcp_error.lock().unwrap() = None;
    if s.enabled {
        match mcp::start(app.clone(), &s) {
            Ok(srv) => *st.mcp.lock().unwrap() = Some(srv),
            Err(e) => *st.mcp_error.lock().unwrap() = Some(e),
        }
    }
}

#[tauri::command(async)]
fn mcp_status(state: State<AppState>) -> McpStatus {
    mcp_status_of(&state)
}

#[tauri::command(async)]
fn mcp_set(app: AppHandle, state: State<AppState>, enabled: bool, allow_changes: bool, port: u16) -> R<McpStatus> {
    if port < 1024 {
        return Err(tr!("порт должен быть от 1024 до 65535", "port must be 1024–65535"));
    }
    state.update(|s| {
        s.mcp.enabled = enabled;
        s.mcp.allow_changes = allow_changes;
        s.mcp.port = port;
    });
    mcp_apply(&app);
    Ok(mcp_status_of(&state))
}

/// Автооткат изменений от ИИ (вкл/выкл).
#[tauri::command(async)]
fn mcp_set_rollback(state: State<AppState>, on: bool) -> McpStatus {
    state.update(|s| s.mcp.rollback = on);
    mcp_status_of(&state)
}

/// Оставить изменения от ИИ, не дожидаясь его подтверждения.
#[tauri::command(async)]
fn mcp_trial_confirm(app: AppHandle) {
    trial::confirm(&app);
}

/// Откатить изменения от ИИ сейчас.
#[tauri::command(async)]
fn mcp_trial_rollback(app: AppHandle) -> R<()> {
    trial::rollback(&app).map(|_| ())
}

/// Новый токен: старые подключения ассистентов перестанут работать.
#[tauri::command(async)]
fn mcp_regen_token(app: AppHandle, state: State<AppState>) -> McpStatus {
    state.update(|s| s.mcp.token = mcp::new_token());
    mcp_apply(&app);
    mcp_status_of(&state)
}

#[tauri::command(async)]
fn tg_status(state: State<AppState>) -> TgStatus {
    tg_status_of(&state)
}

#[tauri::command(async)]
fn tg_start(app: AppHandle, state: State<AppState>, config: telegram::Config) -> R<TgStatus> {
    let r = state.tg_start(config);
    refresh_tray(&app);
    r?;
    Ok(tg_status_of(&state))
}

#[tauri::command(async)]
fn tg_stop(app: AppHandle, state: State<AppState>) -> TgStatus {
    state.tg_stop();
    refresh_tray(&app);
    tg_status_of(&state)
}

/// Сохранить настройки; работающий прокси перезапустить с ними.
#[tauri::command(async)]
fn tg_set_config(state: State<AppState>, config: telegram::Config) -> R<TgStatus> {
    tg_validate(&config)?;
    if state.tg.lock().unwrap().is_some() {
        state.tg_start(config)?;
    } else {
        state.update(|s| {
            let enabled = s.tg.enabled;
            s.tg = config;
            s.tg.enabled = enabled;
        });
    }
    Ok(tg_status_of(&state))
}

/// Новый секрет: старая ссылка в Telegram перестанет работать.
#[tauri::command(async)]
fn tg_regen_secret(state: State<AppState>) -> R<TgStatus> {
    let mut cfg = state.settings.lock().unwrap().tg.clone();
    cfg.secret = telegram::new_secret();
    tg_set_config(state, cfg)
}

/// Открыть ссылку tg://proxy — Telegram Desktop предложит подключить прокси.
#[tauri::command(async)]
fn tg_open_link(state: State<AppState>) -> R<()> {
    let link = tg_status_of(&state).link;
    util::spawn_detached(util::system32("rundll32.exe"), &["url.dll,FileProtocolHandler", &link]).map_err(|e| e.to_string())
}

/// IPv4-адреса ПК в локальной сети — их указывают на телефоне при раздаче.
#[tauri::command(async)]
fn lan_addresses() -> Vec<String> {
    dns::info()
        .adapters
        .into_iter()
        .filter(|a| a.up && a.gateway)
        .flat_map(|a| a.addresses)
        .filter(|s| s.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_private()))
        .collect()
}

/// Проверка DNS на подмену провайдером (заглушки и перехват). Только запросы.
#[tauri::command(async)]
fn dns_check(domains: String) -> dnscheck::Report {
    dnscheck::run(&dnscheck::parse_domains(&domains))
}

#[tauri::command(async)]
fn dns_check_defaults() -> &'static [&'static str] {
    dnscheck::DEFAULT_DOMAINS
}

#[tauri::command(async)]
fn diag_run(state: State<AppState>, domain: String) -> R<diag::Report> {
    diag::run_with(&domain, proxy_port_if_running(&state))
}

/// Порт прокси-обходчика, если он работает (проверка сайта и через него).
fn proxy_port_if_running(state: &AppState) -> Option<u16> {
    state.proxy.lock().unwrap().is_some().then(|| state.settings.lock().unwrap().proxy.port)
}

#[tauri::command(async)]
fn list_presets(state: State<AppState>) -> Vec<lists::PresetView> {
    state.dir().map(|d| lists::presets_for(&d)).unwrap_or_default()
}

#[tauri::command(async)]
fn list_add_presets(state: State<AppState>, ids: Vec<String>) -> R<usize> {
    state.require_idle()?;
    let n = lists::add_presets(&state.dir()?, &ids)?;
    if n > 0 {
        state.restart_if_running()?;
    }
    Ok(n)
}

#[tauri::command(async)]
fn set_autostart(enabled: bool) -> R<bool> {
    autostart::set(enabled)?;
    Ok(autostart::is_enabled())
}

#[tauri::command(async)]
fn set_language(app: AppHandle, state: State<AppState>, lang: String) {
    let lang = if lang == "en" { "en" } else { "ru" }.to_string();
    i18n::set_lang(&lang);
    state.update(|s| s.language = lang);
    refresh_tray(&app);
}

/// Светлая ли тема: своя или, для «как в системе», тема приложений Windows.
fn theme_is_light(theme: &str) -> bool {
    match theme {
        "light" => true,
        "system" => proxy::reg::get_dword(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme") == Some(1),
        _ => false,
    }
}

/// Фон окна под выбранную тему: иначе при открытии на миг виден чёрный фон.
/// Только не из главного потока: вызов ждёт ответа от цикла событий, и до его
/// запуска (при старте) окно повисало «Не отвечает». Своей рамки у окна нет,
/// поэтому системную тему окна не трогаем.
fn apply_window_theme(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        let Some(w) = app.get_webview_window("main") else { return };
        let light = theme_is_light(&app.state::<AppState>().settings.lock().unwrap().theme);
        let c = if light { tauri::window::Color(0xf3, 0xf4, 0xf6, 0xff) } else { tauri::window::Color(0, 0, 0, 0xff) };
        let _ = w.set_background_color(Some(c));
    });
}

#[tauri::command(async)]
fn set_theme(app: AppHandle, state: State<AppState>, theme: String) -> R<()> {
    if !["dark", "light", "system"].contains(&theme.as_str()) {
        return Err(tr!("неизвестная тема", "unknown theme"));
    }
    state.update(|s| s.theme = theme);
    apply_window_theme(&app);
    Ok(())
}

#[tauri::command(async)]
fn set_close_to_tray(state: State<AppState>, enabled: bool) {
    state.update(|s| s.close_to_tray = enabled);
}

/// Ссылки, которые интерфейс может открыть в браузере или в Telegram.
const OPEN_URLS: &[&str] = &[
    "https://github.com/digital-bombyx/digital-bypass",
    "https://digital-bypass.site",
    "https://t.me/digital_bypass",
    "https://t.me/digital_bypass_chat",
];

/// Открыть ссылку из «О программе» — только из списка `OPEN_URLS` (и их подстраниц).
fn url_allowed(url: &str) -> bool {
    OPEN_URLS.iter().any(|u| url == *u || url.starts_with(&format!("{u}/"))) && !url.chars().any(|c| c.is_whitespace() || c == '"')
}

#[tauri::command(async)]
fn open_url(url: String) -> R<()> {
    if !url_allowed(&url) {
        return Err(tr!("эту ссылку открыть нельзя", "this link can't be opened"));
    }
    util::spawn_detached(util::system32("rundll32.exe"), &["url.dll,FileProtocolHandler", &url]).map_err(|e| e.to_string())
}

// ---------- Проверка объёмом, скорость Telegram, обновления ----------

static VOLUME_STOP: AtomicBool = AtomicBool::new(false);
static VOLUME_RUNNING: AtomicBool = AtomicBool::new(false);

/// Свой адрес (например, сервер Xray): сколько КБ проходит без SNI и с этими именами.
#[tauri::command(async)]
fn volume_check(target: String, snis: Vec<String>) -> R<Vec<volume::Probe>> {
    let snis = sniscan::parse_snis(&snis.join("\n"));
    volume::check_target(&target, &snis)
}

/// Хостинги и CDN по сетям: режется ли объём и спасает ли имя из белого списка.
#[tauri::command(async)]
fn volume_scan_as(all: bool) -> R<volume::AsReport> {
    if VOLUME_RUNNING.swap(true, Ordering::SeqCst) {
        return Err(tr!("проверка уже идёт", "a check is already running"));
    }
    VOLUME_STOP.store(false, Ordering::SeqCst);
    let r = volume::scan_as(all, &VOLUME_STOP);
    VOLUME_RUNNING.store(false, Ordering::SeqCst);
    Ok(r)
}

#[tauri::command(async)]
fn volume_stop() {
    VOLUME_STOP.store(true, Ordering::SeqCst);
}

/// Имена из белых списков — для сканера SNI.
#[tauri::command(async)]
fn sni_whitelist() -> Vec<String> {
    volume::whitelist()
}

#[tauri::command(async)]
fn tg_speed() -> tgspeed::Report {
    tgspeed::run()
}

/// Ручная проверка обновлений (кнопка в настройках).
#[tauri::command(async)]
fn update_check_now(state: State<AppState>) -> R<update::Info> {
    update::check(proxy_port_if_running(&state))
}

#[tauri::command(async)]
fn set_update_check(state: State<AppState>, enabled: bool) {
    state.update(|s| s.update_check = enabled);
}

/// Версия, о которой уже сообщили в этом запуске («Позже» — до следующего запуска).
static UPDATE_SHOWN: Mutex<Option<String>> = Mutex::new(None);

/// Автопроверка: раз в сутки, если включена; новая версия — уведомление.
fn update_auto(app: &AppHandle) {
    let state = app.state::<AppState>();
    let (on, last) = {
        let s = state.settings.lock().unwrap();
        (s.update_check, s.update_last)
    };
    let now = util::now_secs();
    if !on || now.saturating_sub(last) < update::AUTO_EVERY_SECS {
        return;
    }
    let Ok(info) = update::check(proxy_port_if_running(&state)) else { return };
    state.update(|s| s.update_last = now);
    if !info.newer {
        return;
    }
    let _ = app.emit("update-available", &info);
    {
        let mut g = UPDATE_SHOWN.lock().unwrap();
        if g.as_deref() == Some(info.latest.as_str()) {
            return;
        }
        *g = Some(info.latest.clone());
    }
    update_toast(app, &info);
}

fn update_toast(app: &AppHandle, info: &update::Info) {
    let h = app.clone();
    let url = info.url.clone();
    let (latest, current) = (&info.latest, &info.current);
    let _ = tauri_winrt_notification::Toast::new(&toast_app_id(app))
        .title(&tr!("Доступна версия {latest}", "Version {latest} is available"))
        .text1(&tr!(
            "У вас {current}. Открыть страницу релиза на GitHub?",
            "You have {current}. Open the release page on GitHub?"
        ))
        .duration(tauri_winrt_notification::Duration::Long)
        .add_button(&tr!("Обновиться", "Update"), "open")
        .add_button(&tr!("Позже", "Later"), "later")
        .on_activated(move |arg| {
            match arg.as_deref() {
                Some("open") => {
                    let _ = open_url(url.clone());
                }
                Some(_) => {}
                None => show_main(&h),
            }
            Ok(())
        })
        .show();
}

#[tauri::command(async)]
fn set_fallback_notify(state: State<AppState>, enabled: bool) {
    state.update(|s| s.fallback_notify = enabled);
}

/// Папка «Загрузки» пользователя (иначе — рабочий стол, иначе — временная).
fn downloads_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    for sub in ["Downloads", "Desktop"] {
        if let Some(d) = home.as_ref().map(|h| h.join(sub)).filter(|d| d.is_dir()) {
            return d;
        }
    }
    std::env::temp_dir()
}

/// Сохранить настройки в «Загрузки» и показать файл в проводнике. Возвращает путь.
#[tauri::command(async)]
fn settings_export(state: State<AppState>, secrets: bool) -> R<String> {
    let v = settings::export(&state.settings.lock().unwrap(), secrets);
    let date = chrono_date();
    let name = if secrets { format!("digital-bypass-settings-{date}-with-secrets.json") } else { format!("digital-bypass-settings-{date}.json") };
    let path = downloads_dir().join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(&v).unwrap_or_default()).map_err(|e| e.to_string())?;
    let _ = util::spawn_detached("explorer.exe", &[&format!("/select,{}", path.display())]);
    Ok(path.display().to_string())
}

/// Сегодняшняя дата `ГГГГ-ММ-ДД` (UTC) без лишних зависимостей.
fn chrono_date() -> String {
    let days = util::now_secs() / 86_400;
    // Гражданский календарь из числа дней (алгоритм Howard Hinnant).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Загрузить настройки из файла экспорта и сразу применить: работающие
/// прокси, Xray, Tor и Telegram перезапускаются с новыми настройками.
#[tauri::command(async)]
fn settings_import(app: AppHandle, state: State<AppState>, text: String) -> R<()> {
    let cur = state.settings.lock().unwrap().clone();
    let new = settings::import(&text, &cur)?;
    *state.settings.lock().unwrap() = new.clone();
    save_settings(&app);
    let mut errs = Vec::new();
    if state.proxy.lock().unwrap().is_some() {
        errs.extend(state.proxy_start(new.proxy.clone()).err());
    }
    if state.xray.lock().unwrap().is_some() {
        errs.extend(state.xray_start(new.xray.clone()).err());
    }
    if state.tor.lock().unwrap().is_some() {
        errs.extend(state.tor_start(new.tor.clone()).err());
    }
    state.srvdpi_refresh();
    if state.tg.lock().unwrap().is_some() {
        errs.extend(state.tg_start(new.tg.clone()).err());
    }
    refresh_tray(&app);
    for e in ["overview-changed", "proxy-changed", "xray-changed", "tor-changed"] {
        let _ = app.emit(e, ());
    }
    if errs.is_empty() {
        Ok(())
    } else {
        let e = errs.join("; ");
        Err(tr!("Настройки загружены, но не всё перезапустилось: {e}", "Settings loaded, but not everything restarted: {e}"))
    }
}

#[tauri::command(async)]
fn open_path(path: String) -> R<()> {
    let p = PathBuf::from(&path);
    // Только папки: explorer.exe с путём к .exe или .lnk запустил бы его (с правами приложения).
    if !p.is_dir() {
        return Err(tr!("это не папка", "not a folder"));
    }
    util::spawn_detached("explorer.exe", &[&path]).map_err(|e| e.to_string())
}

#[tauri::command]
fn quit_app(app: AppHandle) {
    app.exit(0);
}

// ---------- трей ----------

fn tray_icon(on: bool) -> tauri::image::Image<'static> {
    const S: usize = 32;
    let (r, g, b) = if on { (0x58, 0xa6, 0xff) } else { (0x73, 0x7d, 0x8a) };
    let mut px = vec![0u8; S * S * 4];
    let c = (S as f32 - 1.0) / 2.0;
    for y in 0..S {
        for x in 0..S {
            let d = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt();
            let i = (y * S + x) * 4;
            // Кольцо + точка: индикатор состояния zapret2.
            let ring = (d - 12.5).abs();
            let a_ring = (1.6 - ring).clamp(0.0, 1.0);
            let a_dot = (6.5 - d).clamp(0.0, 1.0);
            let a = a_ring.max(if on { a_dot } else { a_dot * 0.55 });
            px[i] = r;
            px[i + 1] = g;
            px[i + 2] = b;
            px[i + 3] = (a * 255.0) as u8;
        }
    }
    tauri::image::Image::new_owned(px, S as u32, S as u32)
}

/// До стольких стратегий список в трее плоский.
const TRAY_FLAT_MAX: usize = 20;

/// Семейство стратегии для меню трея: первое слово имени без цифр на конце.
/// `general (ALT13)` → ALT, `general (K-ALT14e)` → K-ALT,
/// `general (FAKE TLS AUTO ALT2)` → FAKE, `general (AUTO 1)` → AUTO.
fn tray_family(name: &str) -> String {
    let inner = name.split_once('(').map_or(name, |(_, r)| r.trim_end_matches(')'));
    let word = inner.split_whitespace().next().unwrap_or(inner);
    let w = word.trim_end_matches(|c: char| c.is_ascii_digit() || c == 'e');
    if w.is_empty() { word } else { w }.to_string()
}

fn build_tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let state = app.state::<AppState>();
    let st = state.runner.status();
    let selected = state.settings.lock().unwrap().strategy.clone();
    let dir = state.dir().ok();
    let strategies = dir.as_deref().map(strategy::list).unwrap_or_default();
    let toggle = CheckMenuItem::with_id(app, "toggle", "zapret2", dir.is_some(), st.running, None::<&str>)?;
    let sub = Submenu::with_id(app, "strategies", tr!("Стратегия zapret2", "zapret2 strategy"), dir.is_some())?;
    let item = |s: &strategy::StrategyInfo| {
        let checked = selected.as_deref() == Some(s.file.as_str());
        CheckMenuItem::with_id(app, format!("s:{}", s.file), &s.name, true, checked, None::<&str>)
    };
    // Меню Windows не листается колёсиком и не бывает шире: длинный список
    // раскладываем по семействам (ALT ▸, K-EXP ▸ …), одиночные — как есть.
    if strategies.len() <= TRAY_FLAT_MAX {
        for s in &strategies {
            sub.append(&item(s)?)?;
        }
    } else {
        let mut fams: Vec<(String, Vec<&strategy::StrategyInfo>)> = Vec::new();
        for s in &strategies {
            let f = tray_family(&s.name);
            match fams.iter_mut().find(|(k, _)| *k == f) {
                Some((_, v)) => v.push(s),
                None => fams.push((f, vec![s])),
            }
        }
        for (f, v) in &fams {
            if v.len() == 1 {
                sub.append(&item(v[0])?)?;
                continue;
            }
            let has_sel = v.iter().any(|s| selected.as_deref() == Some(s.file.as_str()));
            let title = format!("{}{f} ({})", if has_sel { "● " } else { "" }, v.len());
            let fm = Submenu::with_id(app, format!("fam:{f}"), title, true)?;
            for s in v {
                fm.append(&item(s)?)?;
            }
            sub.append(&fm)?;
        }
    }
    let proxy_on = state.proxy.lock().unwrap().is_some();
    let port = state.settings.lock().unwrap().proxy.port;
    let proxy = CheckMenuItem::with_id(app, "proxy", tr!("Прокси-обходчик (:{port})", "Bypass proxy (:{port})"), true, proxy_on, None::<&str>)?;
    // DoH-резолвер меняет DNS адаптера (нужны права) — в трее только состояние.
    let stub_label = match state.stub.lock().unwrap().as_ref() {
        Some(s) => {
            let a = s.addr();
            tr!("DoH-резолвер: работает ({a})", "DoH resolver: running ({a})")
        }
        None if state.settings.lock().unwrap().dns_stub.is_some() => tr!("DoH-резолвер: не запущен", "DoH resolver: not running"),
        None => tr!("DoH-резолвер: выключен", "DoH resolver: off"),
    };
    let stub = MenuItem::with_id(app, "stub", stub_label, false, None::<&str>)?;
    let tg_on = state.tg.lock().unwrap().is_some();
    let tg = CheckMenuItem::with_id(app, "tg", tr!("Telegram-прокси", "Telegram proxy"), true, tg_on, None::<&str>)?;
    let tor_on = state.tor.lock().unwrap().is_some();
    let torm = CheckMenuItem::with_id(app, "tor", "Tor", state.tor_dir.is_some(), tor_on, None::<&str>)?;
    let xray_on = state.xray.lock().unwrap().is_some();
    let xraym = CheckMenuItem::with_id(app, "xray", "Xray", state.xray_dir.is_some(), xray_on, None::<&str>)?;
    let open = MenuItem::with_id(app, "open", tr!("Открыть", "Open"), true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", tr!("Выход", "Quit"), true, None::<&str>)?;
    let sep = || PredefinedMenuItem::separator(app);
    Menu::with_items(app, &[&toggle, &sub, &sep()?, &proxy, &tg, &torm, &xraym, &stub, &sep()?, &open, &quit])
}

fn refresh_tray(app: &AppHandle) {
    let Some(tray) = app.tray_by_id("main") else { return };
    let state = app.state::<AppState>();
    let st = state.runner.status();
    let proxy_on = state.proxy.lock().unwrap().is_some();
    let stub_on = state.stub.lock().unwrap().is_some();
    // Значок «включён», если работает хоть один обход.
    let _ = tray.set_icon(Some(tray_icon(st.running || proxy_on)));
    // В подсказке — только то, что включено (у Windows лимит ~127 символов).
    let mut tip = vec!["digital-bypass".to_string()];
    if st.running {
        tip.push(match &st.strategy {
            Some(s) => format!("zapret2: {}", s.trim_end_matches(".bat")),
            None => "zapret2".into(),
        });
    }
    if proxy_on {
        tip.push(tr!("прокси", "proxy"));
    }
    if let Some(x) = state.xray.lock().unwrap().as_ref() {
        tip.push(if x.status().tun { "Xray (TUN)".into() } else { "Xray".into() });
    }
    if state.tor.lock().unwrap().is_some() {
        tip.push("Tor".into());
    }
    if state.tg.lock().unwrap().is_some() {
        tip.push(tr!("Telegram-прокси", "Telegram proxy"));
    }
    if stub_on {
        tip.push(tr!("DoH-резолвер", "DoH resolver"));
    }
    if tip.len() == 1 {
        tip.push(tr!("всё выключено", "everything is off"));
    }
    let _ = tray.set_tooltip(Some(tip.join("\n")));
    if let Ok(menu) = build_tray_menu(app) {
        let _ = tray.set_menu(Some(menu));
    }
}

/// Вернуть окну сохранённые размер и положение (если монитор на месте).
/// Масштаб интерфейса: всё на 10% крупнее.
const UI_ZOOM: f64 = 1.1;

fn restore_geometry(app: &AppHandle, w: &tauri::WebviewWindow) {
    let _ = w.set_zoom(UI_ZOOM);
    apply_window_theme(app);
    let Some(g) = app.state::<AppState>().settings.lock().unwrap().window else { return };
    let monitors: Vec<(i32, i32, u32, u32)> = w
        .available_monitors()
        .unwrap_or_default()
        .iter()
        .map(|m| (m.position().x, m.position().y, m.size().width, m.size().height))
        .collect();
    if !g.visible_on(&monitors) {
        let _ = w.set_size(tauri::PhysicalSize::new(g.width.max(460), g.height.max(520)));
        let _ = w.center();
    } else {
        let _ = w.set_size(tauri::PhysicalSize::new(g.width, g.height));
        let _ = w.set_position(tauri::PhysicalPosition::new(g.x, g.y));
    }
    if g.maximized {
        let _ = w.maximize();
    }
}

/// Запомнить размер и положение (в памяти; на диск — при закрытии окна и выходе).
fn remember_geometry(window: &tauri::Window) {
    if window.is_minimized().unwrap_or(true) || !window.is_visible().unwrap_or(false) {
        return;
    }
    let st = window.app_handle().state::<AppState>();
    let mut s = st.settings.lock().unwrap();
    if window.is_maximized().unwrap_or(false) {
        // Размер «до разворачивания» оставляем прежним.
        if let Some(g) = s.window.as_mut() {
            g.maximized = true;
        }
        return;
    }
    let (Ok(pos), Ok(size)) = (window.outer_position(), window.inner_size()) else { return };
    s.window = Some(settings::WindowGeom { x: pos.x, y: pos.y, width: size.width, height: size.height, maximized: false });
}

fn save_settings(app: &AppHandle) {
    let st = app.state::<AppState>();
    let s = st.settings.lock().unwrap().clone();
    settings::save(&st.config_dir, &s);
}

// ---------- запасной путь: сайт не открылся через прокси-обходчик ----------

/// По каким сайтам уже спрашивали (до перезапуска не спрашиваем снова) и когда
/// было последнее уведомление: не чаще раза в минуту.
struct FallbackAsked {
    sites: std::collections::HashSet<String>,
    last: Option<std::time::Instant>,
}
static FALLBACK: Mutex<Option<FallbackAsked>> = Mutex::new(None);
const FALLBACK_GAP: std::time::Duration = std::time::Duration::from_secs(60);

/// AUMID для уведомлений: у установленной версии ярлык в «Пуске» несёт
/// идентификатор приложения; у dev-сборки ярлыка нет — Windows примет только
/// чужой зарегистрированный (PowerShell), иначе уведомление молча не покажется.
fn toast_app_id(app: &AppHandle) -> String {
    // Сборка, запущенная из target\ (не установленная), — тоже без ярлыка.
    let built = std::env::current_exe().is_ok_and(|p| p.components().any(|c| c.as_os_str().eq_ignore_ascii_case("target")));
    if cfg!(debug_assertions) || built {
        tauri_winrt_notification::Toast::POWERSHELL_APP_ID.to_string()
    } else {
        app.config().identifier.clone()
    }
}

fn toast_text(app: &AppHandle, title: &str, text: &str) {
    let _ = tauri_winrt_notification::Toast::new(&toast_app_id(app)).title(title).text1(text).show();
}

/// Прокси дважды подряд не достучался до сайта: спросить, пустить ли его через Xray или Tor.
fn fallback_ask(app: &AppHandle, site: String) {
    let state = app.state::<AppState>();
    let (on, xray_ok, rules) = {
        let s = state.settings.lock().unwrap();
        (s.fallback_notify, state.xray_dir.is_some() && !s.xray.servers.is_empty(), s.proxy.rules.clone())
    };
    let tor_ok = state.tor_dir.is_some();
    if !on || !(xray_ok || tor_ok) || rules.xray.contains(&site) || rules.tor.contains(&site) {
        return;
    }
    {
        let mut g = FALLBACK.lock().unwrap();
        let f = g.get_or_insert_with(|| FallbackAsked { sites: Default::default(), last: None });
        if f.sites.contains(&site) || f.last.is_some_and(|t| t.elapsed() < FALLBACK_GAP) {
            return;
        }
        f.sites.insert(site.clone());
        f.last = Some(std::time::Instant::now());
    }
    let mut toast = tauri_winrt_notification::Toast::new(&toast_app_id(app))
        .title(&tr!("{site} не открывается", "{site} won't open"))
        .text1(&tr!(
            "Прокси-обходчик не достучался до сайта. Пустить его через другой путь?",
            "The bypass proxy couldn't reach the site. Route it another way?"
        ))
        .duration(tauri_winrt_notification::Duration::Long);
    if xray_ok {
        toast = toast.add_button(&tr!("Через Xray", "Via Xray"), "xray");
    }
    if tor_ok {
        toast = toast.add_button(&tr!("Через Tor", "Via Tor"), "tor");
    }
    toast = toast.add_button(&tr!("Ничего не делать", "Do nothing"), "none");
    let h = app.clone();
    let _ = toast
        .on_activated(move |arg| {
            let (h, site) = (h.clone(), site.clone());
            std::thread::spawn(move || fallback_apply(&h, &site, arg.as_deref()));
            Ok(())
        })
        .show();
}

/// Кнопка уведомления: добавить сайт в список Xray или Tor и включить его.
fn fallback_apply(app: &AppHandle, site: &str, choice: Option<&str>) {
    let state = app.state::<AppState>();
    let via = match choice {
        Some("xray") => "xray",
        Some("tor") => "tor",
        Some(_) => return,
        // Щелчок по самому уведомлению — открыть окно.
        None => return show_main(app),
    };
    let r: R<()> = (|| {
        let (mut pcfg, xcfg, tcfg) = {
            let s = state.settings.lock().unwrap();
            (s.proxy.clone(), s.xray.clone(), s.tor.clone())
        };
        let list = if via == "xray" { &mut pcfg.rules.xray } else { &mut pcfg.rules.tor };
        if !list.iter().any(|d| d == site) {
            list.push(site.to_string());
        }
        if via == "xray" && state.xray.lock().unwrap().is_none() {
            state.xray_start(xcfg)?;
        }
        if via == "tor" && state.tor.lock().unwrap().is_none() {
            state.tor_start(tcfg)?;
        }
        if state.proxy.lock().unwrap().is_some() {
            state.proxy_start(pcfg)?;
        } else {
            state.update(|s| s.proxy = pcfg);
        }
        Ok(())
    })();
    refresh_tray(app);
    for e in ["proxy-changed", "xray-changed", "tor-changed"] {
        let _ = app.emit(e, ());
    }
    match r {
        Ok(()) if via == "xray" => toast_text(app, &tr!("{site} — через Xray", "{site} — via Xray"), &tr!("Сайт добавлен в список Xray. Обновите страницу.", "The site is in the Xray list now. Reload the page.")),
        Ok(()) => toast_text(app, &tr!("{site} — через Tor", "{site} — via Tor"), &tr!("Сайт пойдёт через Tor, как только он подключится.", "The site will go through Tor as soon as it connects.")),
        Err(e) => toast_text(app, &tr!("Не получилось: {site}", "Failed: {site}"), &e),
    }
}

/// Соединения через свой Worker раз за разом замирают: предложить «telegram через zapret2».
fn tg_freeze_ask(app: &AppHandle) {
    let state = app.state::<AppState>();
    let (on, already) = {
        let s = state.settings.lock().unwrap();
        (s.fallback_notify, s.srvdpi.tg)
    };
    if !on || already {
        return;
    }
    let h = app.clone();
    let _ = tauri_winrt_notification::Toast::new(&toast_app_id(app))
        .title(&tr!("Telegram: свой Worker замирает", "Telegram: your Worker keeps freezing"))
        .text1(&tr!(
            "Соединения через Worker обрываются без ответа — похоже, провайдер их замораживает. Включить «telegram через zapret2»?",
            "Connections through the Worker die without an answer — the ISP seems to freeze them. Turn on “telegram through zapret2”?"
        ))
        .duration(tauri_winrt_notification::Duration::Long)
        .add_button(&tr!("Включить zapret2", "Turn on zapret2"), "on")
        .add_button(&tr!("Не сейчас", "Not now"), "none")
        .on_activated(move |arg| {
            let h = h.clone();
            std::thread::spawn(move || tg_freeze_apply(&h, arg.as_deref()));
            Ok(())
        })
        .show();
}

/// Кнопка уведомления о заморозке: включить zapret2 для Telegram с текущей стратегией.
fn tg_freeze_apply(app: &AppHandle, choice: Option<&str>) {
    match choice {
        Some("on") => {}
        Some(_) => return,
        None => return show_main(app),
    }
    let state = app.state::<AppState>();
    let r: R<u32> = (|| {
        state.require_admin()?;
        state.update(|s| s.srvdpi.tg = true);
        state.srvdpi_refresh();
        if let Some(e) = state.srvdpi_error.lock().unwrap().clone() {
            return Err(e);
        }
        Ok(state.settings.lock().unwrap().srvdpi.strategy)
    })();
    let _ = app.emit("tg-changed", ());
    match r {
        Ok(n) => toast_text(
            app,
            &tr!("telegram через zapret2 включён", "telegram through zapret2 is on"),
            &tr!(
                "Стратегия #{n}. Если сообщения или медиа всё равно не уходят — Telegram → Routes → «Подобрать».",
                "Strategy #{n}. If messages or media still don't go out — Telegram → Routes → “Pick”."
            ),
        ),
        Err(e) => toast_text(app, &tr!("Не получилось включить zapret2", "Couldn't turn on zapret2"), &e),
    }
}

/// Показать окно. Если оно было закрыто в трей (уничтожено вместе с WebView2),
/// создать заново из конфигурации. Создание — в отдельном потоке: на Windows
/// построение окна из обработчика событий главного потока может зависнуть.
fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        // Первый показ окна, созданного из конфигурации при старте.
        if !w.is_visible().unwrap_or(true) {
            restore_geometry(app, &w);
        }
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let Some(cfg) = app.config().app.windows.iter().find(|w| w.label == "main").cloned() else { return };
        if let Ok(w) = tauri::WebviewWindowBuilder::from_config(&app, &cfg).and_then(|b| b.build()) {
            restore_geometry(&app, &w);
            let _ = w.show();
            let _ = w.set_focus();
        }
    });
}

/// Свёрнутое окно: спрятать и приостановить WebView2, попросить его отдать память.
/// Развёрнутое: вернуть как было.
#[cfg(windows)]
fn webview_low_memory(app: &AppHandle, low: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, ICoreWebView2_3, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    };
    use windows_core::Interface;
    let Some(w) = app.get_webview_window("main") else { return };
    let _ = w.with_webview(move |pw| unsafe {
        let ctrl = pw.controller();
        let Ok(core) = ctrl.CoreWebView2() else { return };
        if low {
            let _ = ctrl.SetIsVisible(false.into());
        }
        if let Ok(c19) = core.cast::<ICoreWebView2_19>() {
            let level = if low {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
            } else {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
            };
            let _ = c19.SetMemoryUsageTargetLevel(level);
        }
        if let Ok(c3) = core.cast::<ICoreWebView2_3>() {
            if low {
                let handler = webview2_com::TrySuspendCompletedHandler::create(Box::new(|_, _| Ok(())));
                let _ = c3.TrySuspend(&handler);
            } else {
                let _ = c3.Resume();
            }
        }
        if !low {
            let _ = ctrl.SetIsVisible(true.into());
        }
    });
}

fn on_tray_menu(app: &AppHandle, id: &str) {
    match id {
        "open" => show_main(app),
        "tg" => {
            let app = app.clone();
            std::thread::spawn(move || {
                let st = app.state::<AppState>();
                if st.tg.lock().unwrap().is_some() {
                    st.tg_stop();
                } else {
                    let cfg = st.settings.lock().unwrap().tg.clone();
                    if let Err(e) = st.tg_start(cfg) {
                        let _ = app.emit("error", e);
                        show_main(&app);
                    }
                }
                let _ = app.emit("tg-changed", ());
                refresh_tray(&app);
            });
        }
        "xray" => {
            let app = app.clone();
            std::thread::spawn(move || {
                let st = app.state::<AppState>();
                if st.xray.lock().unwrap().is_some() {
                    st.xray_stop();
                } else {
                    let cfg = st.settings.lock().unwrap().xray.clone();
                    if let Err(e) = st.xray_start(cfg) {
                        let _ = app.emit("error", e);
                        show_main(&app);
                    }
                }
                let _ = app.emit("xray-changed", ());
                refresh_tray(&app);
            });
        }
        "tor" => {
            let app = app.clone();
            std::thread::spawn(move || {
                let st = app.state::<AppState>();
                if st.tor.lock().unwrap().is_some() {
                    st.tor_stop();
                } else {
                    let cfg = st.settings.lock().unwrap().tor.clone();
                    if let Err(e) = st.tor_start(cfg) {
                        let _ = app.emit("error", e);
                        show_main(&app);
                    }
                }
                let _ = app.emit("tor-changed", ());
                refresh_tray(&app);
            });
        }
        "proxy" => {
            let app = app.clone();
            std::thread::spawn(move || {
                let st = app.state::<AppState>();
                if st.proxy.lock().unwrap().is_some() {
                    st.proxy_stop_inner();
                    st.update(|s| s.proxy_enabled = false);
                } else {
                    let cfg = st.settings.lock().unwrap().proxy.clone();
                    if let Err(e) = st.proxy_start(cfg) {
                        let _ = app.emit("error", e);
                        show_main(&app);
                    }
                }
                let _ = app.emit("proxy-changed", ());
                refresh_tray(&app);
            });
        }
        "quit" => app.exit(0),
        "toggle" => {
            let app = app.clone();
            std::thread::spawn(move || {
                let st = app.state::<AppState>();
                let r = if st.runner.status().running { st.disable() } else { st.apply() };
                if let Err(e) = r {
                    let _ = app.emit("error", e);
                    show_main(&app);
                }
                refresh_tray(&app);
            });
        }
        other => {
            if let Some(file) = other.strip_prefix("s:") {
                let app = app.clone();
                let file = file.to_string();
                std::thread::spawn(move || {
                    let st = app.state::<AppState>();
                    st.update(|s| s.strategy = Some(file));
                    if let Err(e) = st.restart_if_running() {
                        let _ = app.emit("error", e);
                    }
                    let _ = app.emit("overview-changed", ());
                    refresh_tray(&app);
                });
            }
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
/// Рантайм для команд. Синхронные тела `#[tauri::command(async)]` выполняются
/// прямо на его рабочих потоках, а по умолчанию их столько, сколько ядер: пара
/// долгих команд (проверка серверов Xray, поиск мостов, скан SNI, подписки)
/// останавливала все остальные вызовы из окна. Потоков с запасом — простаивающие
/// почти ничего не стоят.
fn ipc_runtime() {
    match tokio::runtime::Builder::new_multi_thread().worker_threads(32).thread_name("ipc").enable_all().build() {
        Ok(rt) => {
            tauri::async_runtime::set(rt.handle().clone());
            // Рантайм живёт до конца процесса.
            std::mem::forget(rt);
        }
        Err(e) => eprintln!("tokio runtime: {e}"),
    }
}

pub fn run() {
    util::log_panics();
    ipc_runtime();
    #[cfg(windows)]
    util::kill_children_on_exit();
    let start_in_tray = std::env::args().any(|a| a == "--tray");
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .setup(move |app| {
            let config_dir = app.path().app_config_dir().unwrap_or_else(|_| std::env::temp_dir().join("digital-bypass"));
            let settings = settings::load(&config_dir);
            i18n::set_lang(&settings.language);

            // Всё, что запускается с правами администратора (winws2 и служба под SYSTEM,
            // tor, xray, их конфиги), — в %ProgramData%\digital-bypass, куда может писать
            // только администратор. Без прав — по-старому в папке данных: тогда приложение
            // только показывает состояние и ничего не запускает.
            let local = app.path().app_local_data_dir().ok();
            let secure_root = secure::admin_dir().map(std::path::Path::to_path_buf);
            let work_root = secure_root.clone().or_else(|| local.clone());

            // Встроенный zapret: развернуть/обновить из ресурсов.
            let mut bundle_error = None;
            let bundled_dir = match (app.path().resource_dir(), work_root.as_ref()) {
                (Ok(res), Some(root)) => {
                    let dst = bundled::target_root(root);
                    let fresh = !zapret_dir::is_valid(&dst);
                    if let Err(e) = bundled::ensure(&bundled::resource_root(&res), &dst) {
                        bundle_error = Some(e);
                    }
                    // Переезд из папки данных: свои списки, game filter и режим ipset — с собой.
                    if fresh && secure_root.is_some() {
                        if let Some(old) = local.as_ref().map(|l| bundled::target_root(l)) {
                            bundled::migrate_user_files(&old, &dst);
                        }
                    }
                    zapret_dir::is_valid(&dst).then_some(dst)
                }
                _ => None,
            };

            // Последний тест — из истории: его используют засев и планка автоподбора.
            let last_test = std::fs::read(config_dir.join("test-history.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Vec<tester::TestRun>>(&b).ok())
                .and_then(|h| h.into_iter().next());
            let config_dir_tor = config_dir.clone();
            app.manage(AppState {
                bundled_dir,
                bundle_error: Mutex::new(bundle_error),
                config_dir,
                settings: Mutex::new(settings),
                runner: runner::Runner::new(),
                testing: AtomicBool::new(false),
                cancel: AtomicBool::new(false),
                last_test: Mutex::new(last_test),
                proxy: Mutex::new(None),
                proxy_testing: AtomicBool::new(false),
                tg: Mutex::new(None),
                proxy_test_cancel: AtomicBool::new(false),
                stub: Mutex::new(None),
                net_names: Mutex::new(Vec::new()),
                net_paused_zapret: AtomicBool::new(false),
                net_paused_proxy: AtomicBool::new(false),
                last_evolve: Mutex::new(None),
                mcp: Mutex::new(None),
                mcp_error: Mutex::new(None),
                tor_dir: tor::find_dir(app.path().resource_dir().ok().as_deref()),
                tor_work: secure_root.as_ref().map(|r| r.join("work")).or(local).unwrap_or_else(|| config_dir_tor.clone()),
                tor: Mutex::new(None),
                tor_finding: AtomicBool::new(false),
                tor_find_cancel: AtomicBool::new(false),
                xray_dir: {
                    let d = xray::find_dir(app.path().resource_dir().ok().as_deref());
                    // Базы RU для прокси-обходчика: загрузить заранее, не на первом соединении.
                    geo::set_dir(d.clone());
                    std::thread::spawn(|| {
                        let _ = geo::get();
                    });
                    d
                },
                xray: Mutex::new(None),
                xray_testing: AtomicBool::new(false),
                xray_pings: Mutex::new(std::collections::HashMap::new()),
                xray_speed_testing: AtomicBool::new(false),
                xray_speed_stop: AtomicBool::new(false),
                xray_job: Mutex::new(()),
                xray_speeds: Mutex::new(std::collections::HashMap::new()),
                mcp_trial: Mutex::new(None),
                srvdpi: Mutex::new(None),
                srvdpi_error: Mutex::new(None),
                srvdpi_picking: AtomicBool::new(false),
                srvdpi_pick_active: AtomicBool::new(false),
                srvdpi_pick_stop: AtomicBool::new(false),
                srvdpi_pick: Mutex::new(Vec::new()),
                srvdpi_pick_for: Mutex::new(String::new()),
            });
            trial::watch(app.handle().clone());
            let fb = app.handle().clone();
            proxy::on_site_fail(move |site| fallback_ask(&fb, site));
            let fz = app.handle().clone();
            telegram::on_worker_freeze(move || tg_freeze_ask(&fz));

            let handle = app.handle().clone();
            app.state::<AppState>().runner.set_notify(move || {
                let st = handle.state::<AppState>().runner.status();
                let _ = handle.emit("status", &st);
                refresh_tray(&handle);
            });

            TrayIconBuilder::with_id("main")
                .icon(tray_icon(false))
                .tooltip("digital-bypass")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| on_tray_menu(app, e.id().as_ref()))
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;

            // Паника завершает процесс сразу (panic = "abort"): вернуть системный
            // прокси и DNS адаптера. try_lock — замок мог держать упавший поток.
            {
                let h = app.handle().clone();
                util::on_crash(move || {
                    let st = h.state::<AppState>();
                    let Ok(s) = st.settings.try_lock() else { return };
                    let (prev, port, stub) = (s.proxy_prev.clone(), s.proxy.port, s.dns_stub.clone());
                    drop(s);
                    if let Some(p) = prev {
                        let _ = proxy::system_restore(&p, port);
                    }
                    if let Some(c) = stub {
                        if winapi::is_admin() {
                            let _ = dns::stub_restore(&c);
                        }
                    }
                });
            }

            // Прокси и DoH-резолвер не зависят от папки zapret.
            {
                let st = app.state::<AppState>();
                let (enabled, cfg, prev, stub) = {
                    let s = st.settings.lock().unwrap();
                    (s.proxy_enabled, s.proxy.clone(), s.proxy_prev.clone(), s.dns_stub.clone())
                };
                // Прошлый запуск мог упасть с прописанным прокси — сначала вернуть как было.
                if let Some(prev) = prev {
                    if proxy::system_restore(&prev, cfg.port).is_ok() {
                        st.update(|s| s.proxy_prev = None);
                    }
                }
                if enabled {
                    if let Err(e) = st.proxy_start(cfg) {
                        let _ = app.handle().emit("error", e);
                    }
                }
                let tg = st.settings.lock().unwrap().tg.clone();
                if tg.enabled {
                    if let Err(e) = st.tg_start(tg) {
                        let _ = app.handle().emit("error", tr!("Telegram-прокси не запустился: {e}", "Telegram proxy failed to start: {e}"));
                    }
                }
                let xc = st.settings.lock().unwrap().xray.clone();
                if xc.enabled {
                    if let Err(e) = st.xray_start(xc) {
                        let _ = app.handle().emit("error", tr!("Xray не запустился: {e}", "Xray failed to start: {e}"));
                    }
                }
                let torc = st.settings.lock().unwrap().tor.clone();
                if torc.enabled {
                    if let Err(e) = st.tor_start(torc) {
                        let _ = app.handle().emit("error", tr!("Tor не запустился: {e}", "Tor failed to start: {e}"));
                    }
                }
                if let Some(c) = stub {
                    if let Err(e) = st.stub_start(&c) {
                        let _ = app.handle().emit("error", tr!("DoH-резолвер не запустился: {e}", "DoH resolver failed to start: {e}"));
                    }
                }
            }

            // Фоновые шаги при старте: восстановить ipset после прерванного теста,
            // включить обход, если он был включён при выходе.
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let st = handle.state::<AppState>();
                if let Ok(dir) = st.dir() {
                    ipset::test_restore(&dir);
                    // Дополнения и коллекция стратегий kinlay0 — сразу в списке стратегий.
                    let _ = addons::ensure_files(&dir);
                    // Обновление встроенной сборки возвращает обычный WinDivert.dll.
                    let hide = st.settings.lock().unwrap().addons.hide_windivert;
                    if hide && winapi::is_admin() && !addons::hidden(&dir) && !st.runner.status().running {
                        if let Err(e) = addons::hide_on(&dir) {
                            let _ = handle.emit("error", e);
                        }
                    }
                    let (last, mode) = {
                        let s = st.settings.lock().unwrap();
                        (s.last_enabled, s.mode.clone())
                    };
                    // Служба от прежней версии запускает winws2 из старой папки, куда может
                    // писать обычный пользователь, — переставить её на текущую сборку.
                    if mode == "service" && winapi::is_admin() && service::exe_path(service::NAME).is_some_and(|p| !p.starts_with(&dir)) {
                        if let Err(e) = st.apply() {
                            let _ = handle.emit("error", e);
                        }
                    }
                    // Задача автозапуска от прежней установки — на текущий exe.
                    if winapi::is_admin() {
                        autostart::refresh();
                    }
                    if last && mode == "process" && winapi::is_admin() && !st.runner.status().running {
                        if let Err(e) = st.apply() {
                            let _ = handle.emit("error", e);
                        }
                    }
                }
                refresh_tray(&handle);
            });

            mcp_apply(app.handle());

            // Автообновление подписок Xray (по Profile-Update-Interval, иначе раз в 12 ч).
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
                let st = handle.state::<AppState>();
                let now = util::now_secs();
                let due: Vec<String> = st.settings.lock().unwrap().xray.subs.iter().filter(|s| xray::sub_due(s, now)).map(|s| s.id.clone()).collect();
                for id in due {
                    st.xray_update_subs(Some(&id));
                    let _ = handle.emit("xray-changed", ());
                }
                std::thread::sleep(std::time::Duration::from_secs(29 * 60));
            });

            // Проверка обновлений: через минуту после запуска, потом раз в час
            // смотрим, не прошли ли сутки с прошлой проверки.
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
                update_auto(&handle);
                std::thread::sleep(std::time::Duration::from_secs(59 * 60));
            });

            // zapret2 для серверов работает по IP: адреса серверов за доменами (CDN,
            // подписки) меняются — перерезолвить. winws2 перезапускается, только если
            // адреса изменились.
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(15 * 60));
                let st = handle.state::<AppState>();
                if st.srvdpi.lock().unwrap().is_some() {
                    st.srvdpi_refresh();
                }
            });

            // Включение по сети: следить за сменой подключений.
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let mut last = String::new();
                loop {
                    let fp = netrules::fingerprint();
                    if fp != last {
                        last = fp;
                        // Профиль сети появляется не сразу после подключения.
                        std::thread::sleep(std::time::Duration::from_secs(3));
                        let st = handle.state::<AppState>();
                        *st.net_names.lock().unwrap() = netrules::current();
                        if st.net_apply() {
                            net_changed(&handle);
                        }
                        // В другой сети DNS может отдавать серверам другие адреса.
                        if st.srvdpi.lock().unwrap().is_some() {
                            st.srvdpi_refresh();
                        }
                        let _ = handle.emit("net-changed", ());
                    }
                    std::thread::sleep(std::time::Duration::from_secs(10));
                }
            });

            if start_in_tray {
                // В трее окно не нужно: не держим WebView2 в памяти до первого открытия.
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.destroy();
                }
            } else {
                show_main(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            match event {
                WindowEvent::Resized(_) | WindowEvent::Moved(_) => remember_geometry(window),
                // Закрытие в трей уничтожает окно — сохраняем, пока оно ещё есть.
                WindowEvent::CloseRequested { .. } => {
                    remember_geometry(window);
                    save_settings(window.app_handle());
                }
                _ => {}
            }
            // Закрытие в трей = окно уничтожается вместе с WebView2 (основная часть RAM);
            // само приложение остаётся жить — см. ExitRequested ниже.
            #[cfg(windows)]
            if let WindowEvent::Resized(_) = event {
                let minimized = window.is_minimized().unwrap_or(false);
                let app = window.app_handle().clone();
                // Состояние «свёрнуто» меняется редко, но Resized сыплется при перетаскивании
                // границ — реагируем только на смену состояния.
                static WAS_MIN: AtomicBool = AtomicBool::new(false);
                if WAS_MIN.swap(minimized, Ordering::SeqCst) != minimized {
                    webview_low_memory(&app, minimized);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            overview,
            status,
            log_tail,
            set_zapret_dir,
            select_strategy,
            enable,
            disable,
            set_mode,
            set_game_filter,
            set_ipset,
            strategy_command,
            list_read,
            list_write,
            test_targets,
            test_start,
            test_cancel,
            test_last,
            test_history,
            set_test_params,
            hosts_status,
            hosts_apply,
            hosts_remove,
            hosts_update,
            dns_info,
            dns_presets,
            dns_apply,
            dns_reset,
            dns_flush,
            dns_stub_status,
            dns_stub_enable,
            dns_stub_disable,
            proxy_status,
            proxy_start,
            proxy_stop,
            proxy_set_config,
            proxy_test,
            proxy_test_cancel,
            proxy_log,
            proxy_log_clear,
            proxy_test_targets,
            diag_run,
            dns_check,
            dns_check_defaults,
            lan_addresses,
            tg_status,
            modules,
            net_status,
            mcp_status,
            mcp_set_rollback,
            mcp_trial_confirm,
            mcp_trial_rollback,
            mcp_set,
            mcp_regen_token,
            evolve_start,
            set_addons,
            rotate_build,
            evolve_last,
            evolve_save,
            net_set,
            tg_start,
            tg_stop,
            tg_set_config,
            tg_regen_secret,
            tg_open_link,
            tor_status,
            tor_start,
            tor_stop,
            tor_set_config,
            tor_new_identity,
            tor_log,
            tor_set_domains,
            tor_find_bridges,
            tor_find_cancel,
            tor_system_proxy,
            xray_status,
            xray_start,
            xray_stop,
            xray_set,
            xray_add,
            xray_sub_update,
            xray_sub_remove,
            xray_server_remove,
            xray_test,
            xray_speed,
            xray_speed_stop,
            xray_set_tun,
            xray_log,
            xray_set_domains,
            srvdpi_catalog,
            srvdpi_set,
            srvdpi_pick,
            srvdpi_pick_stop,
            sni_defaults,
            sni_scan,
            list_presets,
            list_add_presets,
            set_autostart,
            set_close_to_tray,
            set_fallback_notify,
            volume_check,
            volume_scan_as,
            volume_stop,
            sni_whitelist,
            tg_speed,
            update_check_now,
            set_update_check,
            open_url,
            set_theme,
            settings_export,
            settings_import,
            set_language,
            open_path,
            quit_app,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            // Последнее окно закрыто крестиком (code = None) при «сворачивать в трей» —
            // приложение продолжает работать в трее без окна. Выход из меню трея — app.exit(0).
            if let tauri::RunEvent::ExitRequested { code: None, api, .. } = &event {
                if app.state::<AppState>().settings.lock().unwrap().close_to_tray {
                    api.prevent_exit();
                }
            }
            // Процесс winws2, запущенный нами, при выходе гасим; служба продолжает работать.
            if let tauri::RunEvent::Exit = event {
                save_settings(app);
                let st = app.state::<AppState>();
                st.cancel.store(true, Ordering::SeqCst);
                st.runner.stop_own();
                let t = st.tor.lock().unwrap().take();
                drop(t);
                let x = st.xray.lock().unwrap().take();
                drop(x);
                st.srvdpi_pick_stop.store(true, Ordering::SeqCst);
                let w = st.srvdpi.lock().unwrap().take();
                drop(w);
                // Системный прокси и DNS адаптера возвращаем: без приложения они не работают.
                st.proxy_stop_inner();
                if st.settings.lock().unwrap().dns_stub.is_some() && winapi::is_admin() {
                    let _ = st.stub_disable();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::{tray_family, url_allowed};

    #[test]
    fn open_url_allowlist() {
        assert!(url_allowed("https://t.me/digital_bypass"));
        assert!(url_allowed("https://github.com/digital-bombyx/digital-bypass/releases"));
        // Похожие, но чужие адреса и попытки подставить аргументы — нет.
        assert!(!url_allowed("https://t.me/digital_bypass_evil"));
        assert!(!url_allowed("https://github.com/digital-bombyx/digital-bypass-fake"));
        assert!(!url_allowed("https://digital-bypass.site.evil.com"));
        assert!(!url_allowed("https://t.me/digital_bypass/x \"&calc"));
        assert!(!url_allowed("file:///C:/Windows/System32/calc.exe"));
    }

    /// Показать уведомление с кнопками (то же, что при сбое сайта):
    /// `cargo test live_toast -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_toast() {
        let r = tauri_winrt_notification::Toast::new(tauri_winrt_notification::Toast::POWERSHELL_APP_ID)
            .title("digital-bypass · проверка")
            .text1("example.com не открывается. Пустить его через другой путь?")
            .add_button("Через Xray", "xray")
            .add_button("Через Tor", "tor")
            .add_button("Ничего не делать", "none")
            .on_activated(|a| {
                println!("activated: {a:?}");
                Ok(())
            })
            .show();
        println!("show: {r:?}");
        assert!(r.is_ok());
        std::thread::sleep(std::time::Duration::from_secs(6));
    }

    #[test]
    fn tray_families() {
        assert_eq!(tray_family("general (ALT13)"), "ALT");
        assert_eq!(tray_family("general (ALT)"), "ALT");
        assert_eq!(tray_family("general (K-ALT14e)"), "K-ALT");
        assert_eq!(tray_family("general (K-CIRCULAR1)"), "K-CIRCULAR");
        assert_eq!(tray_family("general (FAKE TLS AUTO ALT2)"), "FAKE");
        assert_eq!(tray_family("general (AUTO 1)"), "AUTO");
        assert_eq!(tray_family("general (AUTO ROTATE)"), "AUTO");
        assert_eq!(tray_family("general"), "general");
    }
}
