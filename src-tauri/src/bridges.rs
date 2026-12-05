//! Поиск рабочих мостов Tor (идея — TorBridgeMaster, тот же автор).
//!
//! 1. Мосты из API Tor (`MOAT`) и списки сборщиков из BridgeDB (`SOURCES`):
//!    obfs4 и webtunnel, без повторов по отпечатку.
//! 2. obfs4 — TCP-connect параллельно, по задержке: мёртвые порты отсеиваются сразу.
//! 3. Настоящая проверка — через один `lyrebird` в режиме managed PT: SOCKS5 к нему
//!    с параметрами моста в логине и пароле (pt-spec), затем TLS ClientHello —
//!    реле Tor отвечает записью Handshake (0x16). Так видно, что проходит и
//!    рукопожатие obfs4/webtunnel, и связь с самим реле, — за доли секунды вместо
//!    полного bootstrap tor на каждый мост.
//! 4. Останавливаемся, когда найдено `want` мостов: кандидаты идут по задержке.
//!
//! Параллельно не больше 8: часть провайдеров ограничивает число соединений.
use serde::Serialize;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Списки мостов: (транспорт, URL). Сборщики берут мосты из BridgeDB в разное
/// время и с разных адресов, поэтому пересекаются лишь частично — повторы по
/// отпечатку отсеиваются. webtunnel в BridgeDB мало, отсюда несколько источников.
pub const SOURCES: &[(&str, &str)] = &[
    ("obfs4", "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/bridges/obfs4_tested.txt"),
    ("webtunnel", "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/bridges/webtunnel_tested.txt"),
    ("webtunnel", "https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/main/bridge/webtunnel_tested.txt"),
    ("webtunnel", "https://raw.githubusercontent.com/javadz501/Tor-Bridges-Collector/main/bridge/webtunnel_tested.txt"),
    ("webtunnel", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/TOR-BRIDGES/TOR_BRIDGES_WEBTUNNEL.txt"),
    // igareck проверяет мосты с сервера в России раз в несколько часов.
    ("obfs4", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/TOR-BRIDGES/TOR_BRIDGES_OBFS4.txt"),
];

/// Официальный API Tor (им пользуется «Помощник подключения» Tor Browser):
/// рекомендуемые для страны мосты — свежие настройки Snowflake (фронты, STUN),
/// пара webtunnel и obfs4 из отдельного пула BridgeDB.
pub const MOAT: &str = "https://bridges.torproject.org/moat/circumvention/settings";
/// Кэш настроек Snowflake из `MOAT` (в папке данных приложения).
const SNOWFLAKE_FILE: &str = "snowflake.json";
/// Настройки Snowflake старше этого обновляются при запуске Tor.
pub const SNOWFLAKE_TTL: u64 = 24 * 3600;

/// Мосты из `MOAT` по транспортам.
#[derive(Debug, Default)]
pub struct Moat {
    pub snowflake: Vec<String>,
    pub webtunnel: Vec<String>,
    pub obfs4: Vec<String>,
}

pub fn parse_moat(text: &str) -> Moat {
    let v: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let mut m = Moat::default();
    for s in v["settings"].as_array().into_iter().flatten() {
        let lines = s["bridges"]["bridge_strings"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).filter_map(crate::tor::clean_bridge);
        for l in lines {
            match crate::tor::bridge_transport(&l) {
                "snowflake" => m.snowflake.push(l),
                "webtunnel" => m.webtunnel.push(l),
                "obfs4" => m.obfs4.push(l),
                _ => {}
            }
        }
    }
    m
}

/// Спросить `MOAT` о мостах для России. Страну задаём явно: по адресу API
/// может определить не ту (VPN, прокси) и для «свободной» страны отдаёт пусто.
pub fn moat(proxy: Option<u16>) -> Result<Moat, String> {
    let body = r#"{"version":"0.1.0","country":"ru","transports":["snowflake","webtunnel","obfs4"]}"#;
    let t = crate::util::fetch_post(&crate::tr!("мосты Tor Project", "Tor Project bridges"), MOAT, "application/vnd.api+json", body, 20, proxy)?;
    Ok(parse_moat(&t))
}

/// Сохранённые настройки Snowflake и их возраст, с.
pub fn cached_snowflake(work_dir: &Path) -> Option<(Vec<String>, u64)> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(work_dir.join(SNOWFLAKE_FILE)).ok()?).ok()?;
    let at = v["at"].as_u64()?;
    let lines: Vec<String> = v["bridges"].as_array()?.iter().filter_map(|x| x.as_str()).filter_map(crate::tor::clean_bridge).filter(|l| crate::tor::bridge_transport(l) == "snowflake").collect();
    (!lines.is_empty()).then(|| (lines, crate::util::now_secs().saturating_sub(at)))
}

pub fn save_snowflake(work_dir: &Path, lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    let v = serde_json::json!({ "at": crate::util::now_secs(), "source": MOAT, "bridges": lines });
    let _ = std::fs::create_dir_all(work_dir);
    let _ = std::fs::write(work_dir.join(SNOWFLAKE_FILE), serde_json::to_vec_pretty(&v).unwrap_or_default());
}

/// Обновить настройки Snowflake, если их нет или они старше `SNOWFLAKE_TTL`.
pub fn refresh_snowflake(work_dir: &Path, proxy: Option<u16>) -> Result<usize, String> {
    if cached_snowflake(work_dir).is_some_and(|(_, age)| age < SNOWFLAKE_TTL) {
        return Ok(0);
    }
    let m = moat(proxy)?;
    save_snowflake(work_dir, &m.snowflake);
    Ok(m.snowflake.len())
}

const PARALLEL: usize = 8;
/// Голый TCP-connect лимиту TLS-соединений не подпадает.
const TCP_PARALLEL: usize = 32;
const TCP_TIMEOUT: Duration = Duration::from_secs(4);
const CHECK_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, Serialize)]
pub struct Found {
    pub line: String,
    pub transport: String,
    /// Время до ответа реле, мс.
    pub ms: u64,
    /// Отвечает только через zapret2 с этой стратегией.
    pub zapret: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub found: Vec<Found>,
    pub checked: usize,
    pub candidates: usize,
    /// Скачано по транспортам.
    pub downloaded: Vec<(String, usize)>,
    pub errors: Vec<String>,
    pub cancelled: bool,
    pub secs: u64,
    /// webtunnel, у которых TCP проходит, а реле не ответило, — похоже на DPI:
    /// их перепроверяют через zapret2.
    #[serde(skip)]
    pub suspects: Vec<String>,
    /// Стратегия zapret2, с которой ожили мосты из `suspects`.
    pub zapret: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Progress {
    pub stage: &'static str,
    pub done: usize,
    pub total: usize,
    pub found: usize,
}

/// Скачать список (при неудаче — через прокси-обходчик, если он запущен).
fn download(kind: &str, url: &str, proxy: Option<u16>) -> Result<String, String> {
    crate::util::fetch(&crate::tr!("список мостов {kind}", "{kind} bridge list"), url, 25, proxy)
}

/// Разобрать список: только нужные транспорты, без повторов по отпечатку.
pub fn parse_list(text: &str, kinds: &[&str]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    text.lines()
        .filter_map(crate::tor::clean_bridge)
        .filter(|l| kinds.contains(&crate::tor::bridge_transport(l)))
        .filter(|l| seen.insert(l.split_whitespace().nth(2).unwrap_or(l).to_ascii_uppercase()))
        .collect()
}

/// Адрес моста (`1.2.3.4:443`, `[2001:db8::1]:443`).
fn bridge_addr(line: &str) -> Option<SocketAddr> {
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Параметры моста для SOCKS5-логина lyrebird: `k=v;k=v` (без адреса и отпечатка).
pub fn pt_args(line: &str) -> String {
    line.split_whitespace().skip(3).filter(|w| w.contains('=')).map(|w| w.replace('\\', "\\\\").replace(';', "\\;")).collect::<Vec<_>>().join(";")
}

/// Хост из `url=` моста webtunnel.
fn webtunnel_host(line: &str) -> Option<String> {
    let url = line.split_whitespace().find_map(|w| w.strip_prefix("url="))?;
    let rest = url.split_once("://")?.1;
    Some(rest.split(['/', '?']).next()?.to_string())
}

/// Минимальный TLS 1.2 ClientHello без SNI — реле Tor отвечает на любой.
pub fn probe_hello() -> Vec<u8> {
    let mut random = [0u8; 32];
    let _ = getrandom::getrandom(&mut random);
    let suites: &[u8] = &[0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35];
    let mut ext = Vec::new();
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]); // группы: x25519
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]); // форматы точек
    ext.extend_from_slice(&[0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x01, 0x05, 0x01, 0x08, 0x04]); // подписи
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&random);
    body.push(0);
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(suites);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// lyrebird в режиме клиента: порты SOCKS по транспортам.
struct Lyrebird {
    child: std::process::Child,
    ports: std::collections::HashMap<String, u16>,
    _state: tempdir::Dir,
}

mod tempdir {
    /// Временная папка, удаляется при Drop.
    pub struct Dir(pub std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

impl Lyrebird {
    fn start(tor_dir: &Path, proxy: Option<u16>) -> Result<Lyrebird, String> {
        let state = std::env::temp_dir().join(format!("digital-bypass-pt-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&state);
        let mut cmd = crate::util::hidden(tor_dir.join("pluggable_transports").join("lyrebird.exe"));
        cmd.env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
            .env("TOR_PT_CLIENT_TRANSPORTS", "obfs4,webtunnel")
            .env("TOR_PT_STATE_LOCATION", &state)
            .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(p) = proxy {
            cmd.env("TOR_PT_PROXY", format!("socks5://127.0.0.1:{p}"));
        }
        let mut child = cmd.spawn().map_err(|e| format!("lyrebird: {e}"))?;
        let out = child.stdout.take().ok_or("lyrebird: no stdout")?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut ports = std::collections::HashMap::new();
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                let w: Vec<&str> = l.split_whitespace().collect();
                if w.len() >= 4 && w[0] == "CMETHOD" && w[2] == "socks5" {
                    if let Some(p) = w[3].rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
                        ports.insert(w[1].to_string(), p);
                    }
                } else if w.first() == Some(&"CMETHODS") || w.first().is_some_and(|x| x.ends_with("-ERROR")) {
                    let _ = tx.send((ports.clone(), l.clone()));
                    break;
                }
            }
        });
        // Процесс завернём сразу: при ошибке Drop его завершит и уберёт папку.
        let mut lb = Lyrebird { child, ports: Default::default(), _state: tempdir::Dir(state) };
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok((ports, _)) if !ports.is_empty() => {
                lb.ports = ports;
                Ok(lb)
            }
            Ok((_, line)) => Err(format!("lyrebird: {line}")),
            Err(_) => Err(crate::tr!(
                "lyrebird не запустился (брандмауэр вроде simplewall?)",
                "lyrebird did not start (a firewall such as simplewall?)"
            )),
        }
    }
}

impl Drop for Lyrebird {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Проверить мост через lyrebird: SOCKS5 + ClientHello → ответ реле. Время в мс.
fn check_one(pt_port: u16, line: &str) -> Result<u64, String> {
    let t0 = Instant::now();
    let target = bridge_addr(line).ok_or("bad address")?;
    let mut s = TcpStream::connect_timeout(&([127, 0, 0, 1], pt_port).into(), Duration::from_secs(3)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(CHECK_TIMEOUT)).ok();
    s.set_nodelay(true).ok();
    let io = |e: std::io::Error| e.to_string();
    s.write_all(&[5, 1, 2]).map_err(io)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).map_err(io)?;
    if r != [5, 2] {
        return Err("pt: method".into());
    }
    // pt-spec: аргументы в логине (до 255 байт) и пароле (остаток или NUL).
    let args = pt_args(line).into_bytes();
    let (u, p) = args.split_at(args.len().min(255));
    let u: &[u8] = if u.is_empty() { &[0] } else { u };
    let p: &[u8] = if p.is_empty() { &[0] } else { p };
    let mut auth = vec![1, u.len() as u8];
    auth.extend_from_slice(u);
    auth.push(p.len().min(255) as u8);
    auth.extend_from_slice(&p[..p.len().min(255)]);
    s.write_all(&auth).map_err(io)?;
    s.read_exact(&mut r).map_err(io)?;
    if r[1] != 0 {
        return Err("pt: args rejected".into());
    }
    let mut req = vec![5, 1, 0];
    match target {
        SocketAddr::V4(a) => {
            req.push(1);
            req.extend_from_slice(&a.ip().octets());
        }
        SocketAddr::V6(a) => {
            req.push(4);
            req.extend_from_slice(&a.ip().octets());
        }
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req).map_err(io)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep[..4]).map_err(io)?;
    if rep[1] != 0 {
        return Err(format!("pt: socks {}", rep[1]));
    }
    let rest = if rep[3] == 4 { 18 } else { 6 };
    let mut skip = vec![0u8; rest];
    s.read_exact(&mut skip).map_err(io)?;
    s.write_all(&probe_hello()).map_err(io)?;
    let mut b = [0u8; 1];
    s.read_exact(&mut b).map_err(io)?;
    if b[0] == 0x16 {
        Ok(t0.elapsed().as_millis() as u64)
    } else {
        Err(format!("relay answered 0x{:02x}", b[0]))
    }
}

/// TCP-задержка до адреса (для webtunnel — до хоста из url).
fn tcp_ms(line: &str) -> Option<u64> {
    let addr = if crate::tor::bridge_transport(line) == "webtunnel" {
        let h = webtunnel_host(line)?;
        (h.as_str(), 443).to_socket_addrs().ok()?.find(|a| a.is_ipv4())?
    } else {
        bridge_addr(line)?
    };
    let t = Instant::now();
    TcpStream::connect_timeout(&addr, TCP_TIMEOUT).ok()?;
    Some(t.elapsed().as_millis() as u64)
}

/// Обычный мост: ClientHello напрямую → ответ реле. Время в мс.
fn direct_hello(line: &str) -> Result<u64, String> {
    let addr: SocketAddr = line.split_whitespace().next().and_then(|a| a.parse().ok()).ok_or("bad address")?;
    let t0 = Instant::now();
    let mut s = TcpStream::connect_timeout(&addr, TCP_TIMEOUT).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(CHECK_TIMEOUT)).ok();
    s.set_nodelay(true).ok();
    s.write_all(&probe_hello()).map_err(|e| e.to_string())?;
    let mut b = [0u8; 1];
    s.read_exact(&mut b).map_err(|e| e.to_string())?;
    if b[0] == 0x16 {
        Ok(t0.elapsed().as_millis() as u64)
    } else {
        Err(format!("relay answered 0x{:02x}", b[0]))
    }
}

/// Проверка своих мостов раз за разом (подбор стратегии zapret2): lyrebird для
/// obfs4 и webtunnel запускается один раз, обычные мосты — напрямую.
pub struct Checker {
    lb: Option<Lyrebird>,
}

impl Checker {
    pub fn start(tor_dir: &Path, lines: &[String], proxy: Option<u16>) -> Result<Checker, String> {
        let need = lines.iter().any(|l| matches!(crate::tor::bridge_transport(l), "obfs4" | "webtunnel"));
        Ok(Checker { lb: if need { Some(Lyrebird::start(tor_dir, proxy)?) } else { None } })
    }

    /// Время ответа реле каждого моста, мс; None — не ответил.
    pub fn check(&self, lines: &[String]) -> Vec<Option<u64>> {
        let out = Mutex::new(vec![None; lines.len()]);
        par_each(PARALLEL, lines, &|| false, &|l: &String| self.one(l), &|i, r| out.lock().unwrap()[i] = r);
        out.into_inner().unwrap()
    }

    fn one(&self, l: &str) -> Option<u64> {
        match crate::tor::bridge_transport(l) {
            "vanilla" => direct_hello(l).ok(),
            t => check_one(*self.lb.as_ref()?.ports.get(t)?, l).ok(),
        }
    }
}

/// Выполнить `f` над элементами в `PARALLEL` потоков; `stop` прерывает раздачу.
fn par_each<T: Send + Sync, R: Send>(n: usize, items: &[T], stop: &(dyn Fn() -> bool + Sync), f: &(dyn Fn(&T) -> R + Sync), on: &(dyn Fn(usize, R) + Sync)) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..n.min(items.len()) {
            sc.spawn(|| loop {
                if stop() {
                    break;
                }
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(it) = items.get(i) else { break };
                let r = f(it);
                on(i, r);
            });
        }
    });
}

/// Найти до `want` рабочих мостов среди `kinds` (obfs4, webtunnel).
/// `proxy` — порт работающего прокси-обходчика (запасной путь для скачивания);
/// `via_proxy` — и сами проверки вести через него.
/// `work_dir` — папка данных: туда же сохраняются свежие настройки Snowflake.
pub fn find(tor_dir: &Path, work_dir: &Path, kinds: &[&str], want: usize, proxy: Option<u16>, via_proxy: bool, cancel: &AtomicBool, progress: impl Fn(Progress) + Sync) -> Result<Report, String> {
    let t0 = Instant::now();
    let mut rep = Report::default();
    progress(Progress { stage: "download", done: 0, total: 0, found: 0 });
    // Все источники — параллельно; мосты из API Tor — первыми (самые свежие).
    let sources: Vec<&(&str, &str)> = SOURCES.iter().filter(|(k, _)| kinds.contains(k)).collect();
    let (moat_r, got) = std::thread::scope(|s| {
        let m = s.spawn(|| moat(proxy));
        let hs: Vec<_> = sources.iter().map(|(kind, url)| s.spawn(move || (*kind, *url, download(kind, url, proxy)))).collect();
        (m.join().unwrap_or_else(|_| Err("moat".into())), hs.into_iter().filter_map(|h| h.join().ok()).collect::<Vec<_>>())
    });
    let mut per_kind: Vec<(&str, Vec<String>)> = kinds.iter().map(|k| (*k, Vec::new())).collect();
    match moat_r {
        Ok(m) => {
            save_snowflake(work_dir, &m.snowflake);
            for (k, v) in per_kind.iter_mut() {
                v.extend(match *k {
                    "webtunnel" => m.webtunnel.clone(),
                    "obfs4" => m.obfs4.clone(),
                    _ => Vec::new(),
                });
            }
        }
        Err(e) => rep.errors.push(e),
    }
    for (kind, url, r) in got {
        match r {
            Ok(t) => {
                let v = parse_list(&t, &[kind]);
                if v.is_empty() {
                    let host = url.split('/').nth(2).unwrap_or(url);
                    rep.errors.push(crate::tr!(
                        "список мостов {kind} ({host}) скачан, но в нём нет мостов — формат источника изменился",
                        "the {kind} bridge list ({host}) downloaded but has no bridges — the source format changed"
                    ));
                }
                if let Some((_, l)) = per_kind.iter_mut().find(|(k, _)| *k == kind) {
                    l.extend(v);
                }
            }
            Err(e) => rep.errors.push(e),
        }
    }
    let mut lists: Vec<Vec<String>> = Vec::new();
    for (kind, l) in per_kind {
        let v = parse_list(&l.join("\n"), &[kind]); // повторы между источниками
        rep.downloaded.push((kind.to_string(), v.len()));
        lists.push(v);
    }
    // Чередуем транспорты, чтобы оба получили шанс до остановки по `want`.
    let mut all = Vec::new();
    let longest = lists.iter().map(Vec::len).max().unwrap_or(0);
    for i in 0..longest {
        for l in &lists {
            if let Some(x) = l.get(i) {
                all.push(x.clone());
            }
        }
    }
    if all.is_empty() {
        return Err(if rep.errors.is_empty() { crate::tr!("списки мостов пусты", "bridge lists are empty") } else { rep.errors.join("\n") });
    }

    // 1. TCP: живые адреса, по задержке.
    let done = AtomicUsize::new(0);
    let alive: Mutex<Vec<(u64, String)>> = Mutex::new(Vec::new());
    let total = all.len();
    par_each(
        TCP_PARALLEL,
        &all,
        &|| cancel.load(Ordering::SeqCst),
        &|l: &String| tcp_ms(l),
        &|i, r| {
            if let Some(ms) = r {
                alive.lock().unwrap().push((ms, all[i].clone()));
            }
            let d = done.fetch_add(1, Ordering::SeqCst) + 1;
            progress(Progress { stage: "tcp", done: d, total, found: 0 });
        },
    );
    if cancel.load(Ordering::SeqCst) {
        rep.cancelled = true;
        rep.secs = t0.elapsed().as_secs();
        return Ok(rep);
    }
    let mut alive = alive.into_inner().unwrap();
    alive.sort_by_key(|(ms, _)| *ms);
    let cands: Vec<String> = alive.into_iter().map(|(_, l)| l).collect();
    rep.candidates = cands.len();

    // 2. Через lyrebird до ответа реле.
    let lb = Lyrebird::start(tor_dir, proxy.filter(|_| via_proxy))?;
    let found: Mutex<Vec<Found>> = Mutex::new(Vec::new());
    let suspects: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let checked = AtomicUsize::new(0);
    let enough = Arc::new(AtomicBool::new(false));
    let ctotal = cands.len();
    par_each(
        PARALLEL,
        &cands,
        &|| cancel.load(Ordering::SeqCst) || enough.load(Ordering::SeqCst),
        &|l: &String| {
            let t = crate::tor::bridge_transport(l);
            lb.ports.get(t).map(|p| check_one(*p, l))
        },
        &|i, r| {
            if let Some(Ok(ms)) = r {
                let mut f = found.lock().unwrap();
                f.push(Found { line: cands[i].clone(), transport: crate::tor::bridge_transport(&cands[i]).to_string(), ms, zapret: None });
                if f.len() >= want {
                    enough.store(true, Ordering::SeqCst);
                }
            } else if matches!(r, Some(Err(_))) && crate::tor::bridge_transport(&cands[i]) == "webtunnel" {
                suspects.lock().unwrap().push(cands[i].clone());
            }
            let d = checked.fetch_add(1, Ordering::SeqCst) + 1;
            let n = found.lock().unwrap().len();
            progress(Progress { stage: "check", done: d, total: ctotal, found: n });
        },
    );
    drop(lb);
    let mut found = found.into_inner().unwrap();
    found.sort_by_key(|f| f.ms);
    found.truncate(want.max(1));
    rep.found = found;
    rep.suspects = suspects.into_inner().unwrap();
    rep.checked = checked.into_inner();
    rep.cancelled = cancel.load(Ordering::SeqCst);
    rep.secs = t0.elapsed().as_secs();
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_and_args() {
        let text = "obfs4 1.2.3.4:443 AAAA cert=x/y+z iat-mode=0\nobfs4 1.2.3.5:443 aaaa cert=q iat-mode=1\n\
                    webtunnel [2001:db8::1]:443 BBBB url=https://w.example/p ver=0.0.1\njunk\n";
        assert_eq!(parse_list(text, &["obfs4"]).len(), 1, "повтор отпечатка отброшен");
        let w = parse_list(text, &["webtunnel"]);
        assert_eq!(w.len(), 1);
        assert_eq!(pt_args("obfs4 1.2.3.4:443 AAAA cert=x/y+z iat-mode=0"), "cert=x/y+z;iat-mode=0");
        assert_eq!(pt_args(&w[0]), "url=https://w.example/p;ver=0.0.1");
        assert_eq!(pt_args("obfs4 1.2.3.4:1 A k=a;b"), "k=a\\;b");
        assert_eq!(webtunnel_host(&w[0]).as_deref(), Some("w.example"));
        assert_eq!(bridge_addr(&w[0]), Some("[2001:db8::1]:443".parse().unwrap()));
    }

    #[test]
    fn hello_shape() {
        let h = probe_hello();
        assert_eq!(&h[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5);
        assert_eq!(h[5], 1);
    }

    #[test]
    fn moat_and_snowflake_cache() {
        let t = r#"{"settings":[{"bridges":{"type":"snowflake","bridge_strings":["snowflake 192.0.2.3:80 2B28 fingerprint=2B28 url=https://x.example fronts=a.example  ice=stun:s:3478"]}},
            {"bridges":{"type":"webtunnel","bridge_strings":["webtunnel [2001:db8::1]:443 AAAA url=https://w.example/p ver=0.0.1"]}},
            {"bridges":{"type":"obfs4","bridge_strings":["obfs4 1.2.3.4:443 BBBB cert=c iat-mode=0","junk"]}}],"country":"ru"}"#;
        let m = parse_moat(t);
        assert_eq!((m.snowflake.len(), m.webtunnel.len(), m.obfs4.len()), (1, 1, 1));
        assert!(!m.snowflake[0].contains("  "));
        assert_eq!(parse_moat("not json").snowflake.len(), 0);
        let wd = std::env::temp_dir().join(format!("db-sf-{}", std::process::id()));
        assert!(cached_snowflake(&wd).is_none());
        save_snowflake(&wd, &m.snowflake);
        let (v, age) = cached_snowflake(&wd).unwrap();
        assert_eq!(v, m.snowflake);
        assert!(age < 5);
        let _ = std::fs::remove_dir_all(&wd);
    }

    /// `cargo test live_bridges -- --ignored --nocapture` — сеть, ~30–90 с.
    #[test]
    #[ignore]
    fn live_bridges() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tor");
        let wd = std::env::temp_dir().join("digital-bypass-bridges-test");
        let r = find(&dir, &wd, &["obfs4", "webtunnel"], 8, None, false, &AtomicBool::new(false), |p| eprintln!("{p:?}")).unwrap();
        println!("snowflake from moat: {:?}", cached_snowflake(&wd).map(|(v, _)| v.len()));
        for f in &r.found {
            println!("{} ms  {}", f.ms, &f.line[..f.line.len().min(70)]);
        }
        println!("checked {} of {}, {:?}, {} s", r.checked, r.candidates, r.downloaded, r.secs);
        assert!(!r.found.is_empty());
    }
}
