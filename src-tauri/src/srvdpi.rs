//! Обход zapret2 для серверов Xray, мостов Tor и своих Worker'ов Telegram. Это отдельный winws2 со
//! стратегиями Golden из igareck/anti-dpi-for-russia (GPL-3.0, Igor Krauch),
//! импорт: scripts/import-igareck-golden.py.
//!
//! Он дополняет нарезку через прокси (fragment у Xray, `via_proxy` у Tor): фейковые
//! пакеты (низкий TCP timestamp, MD5, сдвиг seq) отправляет только winws2.
//! Нагрузки нет: фильтр WinDivert пропускает в winws2 лишь пакеты к адресам
//! серверов (`--wf-raw-filter`), остальной трафик его не касается. Приоритет
//! фильтра выше, чем у основного zapret2: пакет к серверу первым обрабатывает
//! этот процесс, основному он уходит уже после.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const CATALOG_JSON: &str = include_str!("../addons/igareck/golden.json");
const GUARD_LUA: &str = include_str!("../addons/igareck/actual-tls-guard.lua");
/// Больше адресов фильтр WinDivert не вместит (ограничение на размер выражения).
pub const MAX_TARGETS: usize = 60;
/// Приоритет фильтра: выше основного zapret2 (0).
const PRIORITY: i32 = 100;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// Для серверов Xray.
    pub xray: bool,
    /// Для мостов Tor (webtunnel и обычных: у obfs4 нет TLS, стратегиям не за что зацепиться).
    pub tor: bool,
    /// Для своих Cloudflare Worker'ов Telegram-прокси: провайдер замораживает
    /// WebSocket к workers.dev после первого обмена.
    pub tg: bool,
    /// Номер стратегии из каталога.
    pub strategy: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config { xray: false, tor: false, tg: false, strategy: 1 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Strategy {
    pub n: u32,
    pub family: String,
    pub chain: String,
    /// Способ обмана фейком: TS, MD5, SEQ.
    pub kind: String,
    pub name: String,
    pub args: Vec<String>,
    pub init: Option<String>,
}

#[derive(Deserialize)]
struct Catalog {
    strategies: Vec<Strategy>,
}

pub fn catalog() -> &'static [Strategy] {
    static C: OnceLock<Vec<Strategy>> = OnceLock::new();
    C.get_or_init(|| serde_json::from_str::<Catalog>(CATALOG_JSON).map(|c| c.strategies).unwrap_or_default())
}

pub fn find(n: u32) -> Option<&'static Strategy> {
    catalog().iter().find(|s| s.n == n)
}

// ---------- адреса ----------

/// Серверы Xray, к которым он подключается: выбранный или все (авто).
/// Цепочки (dialerProxy) не учитываются: первый прыжок у них свой.
pub fn xray_hosts(cfg: &crate::xray::Config) -> Vec<(String, u16)> {
    let all = cfg.selected == crate::xray::AUTO || !cfg.servers.iter().any(|e| e.id == cfg.selected);
    cfg.servers
        .iter()
        .filter(|e| all || e.id == cfg.selected)
        .map(|e| (e.server.address.clone(), e.server.port))
        .filter(|(a, p)| !a.is_empty() && *p > 0)
        .collect()
}

/// Мосты Tor с TLS: обычные (адрес в строке) и webtunnel (хост из `url=`;
/// адрес в строке у него условный).
pub fn tor_hosts(cfg: &crate::tor::Config) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    for l in cfg.bridges.iter().chain(cfg.found.iter()) {
        match crate::tor::bridge_transport(l) {
            "vanilla" => {
                if let Some(a) = l.split_whitespace().next().and_then(|a| a.parse::<SocketAddr>().ok()) {
                    out.push((a.ip().to_string(), a.port()));
                }
            }
            "webtunnel" => {
                if let Some(hp) = l.split_whitespace().find_map(|w| w.strip_prefix("url=")).and_then(url_host_port) {
                    out.push(hp);
                }
            }
            _ => {}
        }
    }
    out
}

/// `https://host[:port]/path` → (host, port).
fn url_host_port(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let auth = rest.split(['/', '?', '#']).next()?;
    let def = if scheme.eq_ignore_ascii_case("http") { 80 } else { 443 };
    if let Some(v6) = auth.strip_prefix('[') {
        let (h, p) = v6.split_once(']')?;
        return Some((h.to_string(), p.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(def)));
    }
    match auth.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((auth.to_string(), def)),
    }
    .filter(|(h, _)| !h.is_empty())
}

/// Глобальный адрес: локальные сети WinDivert всё равно не пропустит.
fn global(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_multicast() || a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64),
        IpAddr::V6(a) => !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80),
    }
}

/// Адреса серверов: IP как есть, домены — через системный DNS. Без повторов,
/// не больше `MAX_TARGETS`.
pub fn resolve(hosts: &[(String, u16)]) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    let mut ips: Vec<IpAddr> = Vec::new();
    for (h, p) in hosts {
        let h = h.trim_start_matches('[').trim_end_matches(']');
        let addrs: Vec<SocketAddr> = match h.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, *p)],
            // Домен уже известного адреса не резолвим заново, если места нет.
            Err(_) if ips.len() >= MAX_TARGETS => continue,
            Err(_) => (h, *p).to_socket_addrs().map(|a| a.collect()).unwrap_or_default(),
        };
        for a in addrs.into_iter().filter(|a| global(&a.ip())) {
            if out.contains(&a) || (!ips.contains(&a.ip()) && ips.len() >= MAX_TARGETS) {
                continue;
            }
            if !ips.contains(&a.ip()) {
                ips.push(a.ip());
            }
            out.push(a);
        }
    }
    out
}

// ---------- аргументы ----------

/// Фильтр WinDivert по адресам: исходящие к серверу и ответы от него.
pub fn raw_filter(targets: &[SocketAddr]) -> String {
    let mut ips: Vec<IpAddr> = Vec::new();
    for a in targets {
        if !ips.contains(&a.ip()) {
            ips.push(a.ip());
        }
    }
    let parts: Vec<String> = ips
        .into_iter()
        .map(|ip| {
            let f = if ip.is_ipv4() { "ip" } else { "ipv6" };
            format!("{f}.DstAddr == {ip} or {f}.SrcAddr == {ip}")
        })
        .collect();
    format!("({})", parts.join(" or "))
}

/// Порты серверов через запятую, по возрастанию.
fn ports(targets: &[SocketAddr]) -> String {
    let mut p: Vec<u16> = targets.iter().map(|a| a.port()).collect();
    p.sort_unstable();
    p.dedup();
    p.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")
}

/// Аргументы winws2. `lua` — папка lua сборки zapret, `guard` — защита ActualTLS.
pub fn args(lua: &Path, guard: &Path, s: &Strategy, targets: &[SocketAddr]) -> Vec<String> {
    let ports = ports(targets);
    let mut a = vec![
        format!("--wf-tcp-out={ports}"),
        "--wf-tcp-empty=0".into(),
        format!("--wf-raw-filter={}", raw_filter(targets)),
        format!("--wf-priority={PRIORITY}"),
        // Основной zapret2 запущен со своим фильтром — проверка дублей не нужна.
        "--wf-dup-check=0".into(),
        format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
    ];
    if s.args.iter().any(|x| x.starts_with("--lua-desync=fake:") && x.contains("blob=reasm_data") && x.contains(":tls_mod=")) {
        a.push(format!("--lua-init=@{}", guard.display()));
    }
    if let Some(init) = &s.init {
        a.push(format!("--lua-init={init}"));
    }
    a.push(format!("--filter-tcp={ports}"));
    a.push("--filter-l7=tls".into());
    a.extend(s.args.iter().cloned());
    a
}

// ---------- процесс ----------

/// PID своего winws2 (0 — нет). Его не трогает остановка основного zapret2.
static OWN_PID: AtomicU32 = AtomicU32::new(0);

pub fn own_pid() -> u32 {
    OWN_PID.load(Ordering::SeqCst)
}

pub struct Shield {
    child: Child,
    pub strategy: u32,
    pub targets: Vec<SocketAddr>,
    log: Arc<Mutex<VecDeque<String>>>,
}

impl Shield {
    /// Запустить winws2 из сборки zapret `dir`; `work` — куда положить защиту ActualTLS.
    pub fn start(dir: &Path, work: &Path, s: &Strategy, targets: &[SocketAddr]) -> Result<Shield, String> {
        if targets.is_empty() {
            return Err(crate::tr!("нет адресов серверов", "no server addresses"));
        }
        std::fs::create_dir_all(work).map_err(|e| e.to_string())?;
        let guard: PathBuf = work.join("igareck-actual-tls-guard.lua");
        if std::fs::read_to_string(&guard).ok().as_deref() != Some(GUARD_LUA) {
            std::fs::write(&guard, GUARD_LUA).map_err(|e| e.to_string())?;
        }
        // Стратегии TS подменяют TCP timestamp — их нужно включить в Windows.
        crate::runner::tcp_timestamps_enable();
        let bin = dir.join("bin");
        let mut child = crate::util::hidden(bin.join("winws2.exe"))
            .args(args(&dir.join("lua"), &guard, s, targets))
            .current_dir(&bin)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| crate::tr!("не удалось запустить winws2.exe: {e}", "failed to start winws2.exe: {e}"))?;
        OWN_PID.store(child.id(), Ordering::SeqCst);
        let log = Arc::new(Mutex::new(VecDeque::new()));
        if let Some(o) = child.stdout.take() {
            crate::runner::pipe_to_log(o, log.clone());
        }
        if let Some(e) = child.stderr.take() {
            crate::runner::pipe_to_log(e, log.clone());
        }
        let mut sh = Shield { child, strategy: s.n, targets: targets.to_vec(), log };
        // Неверные аргументы или Lua — winws2 завершается сразу.
        std::thread::sleep(Duration::from_millis(700));
        if !sh.alive() {
            std::thread::sleep(Duration::from_millis(150));
            let tail = sh.log_tail(6).join("\n");
            let hint = crate::runner::windivert_hint(&tail);
            return Err(crate::tr!("winws2 сразу завершился\n{tail}{hint}", "winws2 exited immediately\n{tail}{hint}").trim().to_string());
        }
        Ok(sh)
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn log_tail(&self, n: usize) -> Vec<String> {
        let l = self.log.lock().unwrap();
        l.iter().skip(l.len().saturating_sub(n)).cloned().collect()
    }
}

impl Drop for Shield {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = OWN_PID.compare_exchange(self.child.id(), 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

// ---------- подбор ----------

/// Итог одной стратегии при подборе (0 — без обхода, для сравнения).
#[derive(Debug, Clone, Serialize)]
pub struct PickRow {
    pub n: u32,
    /// Сколько серверов ответило.
    pub alive: usize,
    pub total: usize,
    /// Средняя задержка ответивших, мс.
    pub avg_ms: Option<u64>,
    pub error: Option<String>,
}

/// Быстрая перепроверка (поиск мостов, проверка задержки): по первой стратегии
/// каждого семейства, текущая — первой.
pub fn quick(current: Option<u32>) -> Vec<u32> {
    let mut v: Vec<u32> = current.into_iter().collect();
    let mut fams: Vec<&str> = Vec::new();
    for s in catalog() {
        if !fams.contains(&s.family.as_str()) {
            fams.push(&s.family);
            if !v.contains(&s.n) {
                v.push(s.n);
            }
        }
    }
    v
}

/// Адреса, к которым xray и tor ходят через прокси-обходчик (`via_proxy`): все
/// серверы Xray, мосты Tor (у webtunnel — хост из `url=`). Прокси их не заворачивает.
pub fn upstream_hosts(xray: Option<&crate::xray::Config>, tor: Option<&crate::tor::Config>) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if let Some(x) = xray.filter(|x| x.via_proxy && !x.tun) {
        v.extend(x.servers.iter().map(|e| e.server.address.clone()));
    }
    if let Some(t) = tor.filter(|t| t.via_proxy) {
        for l in t.bridges.iter().chain(t.found.iter()) {
            match crate::tor::bridge_transport(l) {
                "webtunnel" => v.extend(l.split_whitespace().find_map(|w| w.strip_prefix("url=")).and_then(url_host_port).map(|(h, _)| h)),
                "vanilla" => v.extend(l.split_whitespace().next().and_then(|a| a.parse::<SocketAddr>().ok()).map(|a| a.ip().to_string())),
                _ => v.extend(l.split_whitespace().nth(1).and_then(|a| a.parse::<SocketAddr>().ok()).map(|a| a.ip().to_string())),
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

/// Мосты, к которым обход применим (обычные и webtunnel): для подбора.
pub fn tor_pick_lines(cfg: &crate::tor::Config) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for l in cfg.bridges.iter().chain(cfg.found.iter()) {
        if matches!(crate::tor::bridge_transport(l), "vanilla" | "webtunnel") && !v.contains(l) {
            v.push(l.clone());
        }
    }
    v
}

/// Строки подбора Xray без zapret2: «нарезка в xray» (finalmask fragment) и
/// «через прокси-обходчик».
pub const FRAGMENT_ROW: u32 = 1000;
pub const PROXY_ROW: u32 = 1001;

fn base_row(n: u32) -> bool {
    matches!(n, 0 | FRAGMENT_ROW | PROXY_ROW)
}

/// Лучшая стратегия: больше ответивших, при равенстве — меньше задержка.
/// Не лучше варианта без обхода (и нарезки в xray) — None.
pub fn best(rows: &[PickRow]) -> Option<&PickRow> {
    let base = rows.iter().filter(|r| base_row(r.n)).map(|r| r.alive).max().unwrap_or(0);
    rows.iter()
        .filter(|r| !base_row(r.n) && r.error.is_none() && r.alive > base)
        .max_by(|a, b| a.alive.cmp(&b.alive).then(b.avg_ms.unwrap_or(u64::MAX).cmp(&a.avg_ms.unwrap_or(u64::MAX))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_loads() {
        let c = catalog();
        assert_eq!(c.len(), 45);
        assert!(c.iter().all(|s| s.args.iter().any(|a| a.starts_with("--lua-desync="))));
        assert_eq!(find(1).unwrap().n, 1);
        assert_eq!(quick(None), vec![1, 14, 21, 22, 33]);
        assert_eq!(quick(Some(14)), vec![14, 1, 21, 22, 33]);
    }

    #[test]
    fn filter_and_args() {
        let t: Vec<SocketAddr> = vec!["1.2.3.4:443".parse().unwrap(), "1.2.3.4:8443".parse().unwrap(), "[2a00::1]:443".parse().unwrap()];
        assert_eq!(raw_filter(&t), "(ip.DstAddr == 1.2.3.4 or ip.SrcAddr == 1.2.3.4 or ipv6.DstAddr == 2a00::1 or ipv6.SrcAddr == 2a00::1)");
        let s = find(33).unwrap();
        let a = args(Path::new("L"), Path::new("G.lua"), s, &t);
        assert!(a.contains(&"--wf-tcp-out=443,8443".to_string()));
        assert!(a.contains(&"--filter-tcp=443,8443".to_string()));
        assert!(a.contains(&"--lua-init=@G.lua".to_string()), "{a:?}");
        assert_eq!(a.last(), s.args.last());
        // Без reasm_data защита не подключается.
        assert!(!args(Path::new("L"), Path::new("G.lua"), find(1).unwrap(), &t).contains(&"--lua-init=@G.lua".to_string()));
    }

    #[test]
    fn hosts() {
        let mut t = crate::tor::Config::default();
        t.bridges = vec![
            "1.2.3.4:9001 AAAA".into(),
            "webtunnel [2001:db8::1]:443 BBBB url=https://wt.example.org:8443/path ver=0.0.1".into(),
            "obfs4 5.6.7.8:443 CCCC cert=x iat-mode=0".into(),
        ];
        assert_eq!(tor_pick_lines(&t).len(), 2, "obfs4 не проверяем");
        assert_eq!(tor_hosts(&t), vec![("1.2.3.4".to_string(), 9001), ("wt.example.org".to_string(), 8443)]);
        assert_eq!(url_host_port("https://h.ex/p"), Some(("h.ex".into(), 443)));
        assert_eq!(url_host_port("https://[2a00::1]:444/"), Some(("2a00::1".into(), 444)));
        let r = resolve(&[("192.168.1.1".into(), 443), ("8.8.8.8".into(), 443), ("8.8.8.8".into(), 443)]);
        assert_eq!(r, vec!["8.8.8.8:443".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn best_beats_baseline() {
        let row = |n, alive, ms: Option<u64>| PickRow { n, alive, total: 10, avg_ms: ms, error: None };
        let rows = vec![row(0, 3, Some(100)), row(1, 5, Some(300)), row(2, 5, Some(200)), row(3, 2, Some(50))];
        assert_eq!(best(&rows).unwrap().n, 2);
        assert!(best(&[row(0, 5, None), row(1, 5, None)]).is_none());
        // Нарезка в xray тоже точка отсчёта.
        assert!(best(&[row(0, 1, None), row(FRAGMENT_ROW, 6, None), row(1, 5, None)]).is_none());
        // И прокси-обходчик; сами эти строки не выбираются.
        assert!(best(&[row(0, 1, None), row(PROXY_ROW, 7, None), row(1, 6, None)]).is_none());
        assert_eq!(best(&[row(0, 1, None), row(PROXY_ROW, 4, None), row(1, 6, None)]).unwrap().n, 1);
    }
}
