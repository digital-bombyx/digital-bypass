//! Xray: `xray.exe` и базы geoip/geosite из официального релиза XTLS
//! (`scripts/sync-xray.mjs`), свои серверы и подписки, маршрутизация.
//!
//! Конфиг собирается заново при каждом запуске:
//! - вход `mixed` (SOCKS5 + HTTP) на 127.0.0.1:`port`, sniffing для правил по доменам;
//! - выбранный сервер (`proxy`) или «авто» — все серверы под балансировщиком
//!   `leastPing` с наблюдателем (observatory);
//! - правила: блок → свои «через сервер» → свои «напрямую» → частные сети →
//!   RU (geosite:category-ru, .ru/.su/.рф, geoip:ru) → остальное через сервер;
//! - DNS без утечек: российские домены — системным резолвером, остальные — DoH
//!   через сервер; `IPIfNonMatch` — чтобы geoip:ru срабатывал и для доменов.
//!   Системный DNS для остальных нельзя: провайдер отвечает заглушками из РФ,
//!   и заблокированный сайт ушёл бы «напрямую».
//! - TUN (`Config.tun`): вход `tun` самого Xray-core на адаптере Wintun (wintun.dll
//!   рядом с xray.exe). Xray сам прописывает маршрут 0.0.0.0/0 в адаптер
//!   (`autoSystemRoutingTable`), а свои соединения привязывает к основному
//!   интерфейсу (`autoOutboundsInterface`) — без петли. DNS системы идёт на адрес в
//!   подсети адаптера и отвечается выходом `dns`; фильтры WFP (`autoSystemWfpBlockLeak`)
//!   не дают DNS и IPv6 уйти мимо. Нужны права администратора.
use crate::xraylinks::{Server, SubInfo};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// User-Agent подписок: панели (Marzban, 3x-ui, Remnawave) выбирают формат по нему.
pub const SUB_UA: &str = "v2rayN/7.0 digital-bypass";
/// «Сервер» `auto` — балансировщик по задержке.
pub const AUTO: &str = "auto";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sub {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub info: SubInfo,
    /// Unix-время последнего удачного обновления.
    #[serde(default)]
    pub updated: u64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub id: String,
    /// Подписка (None — добавлен вручную).
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(flatten)]
    pub server: Server,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Routing {
    /// Российские сайты и адреса — напрямую.
    pub ru_direct: bool,
    /// Реклама (geosite:category-ads-all) — блок.
    pub ads_block: bool,
    /// Свои списки: домены, `geosite:…`, `geoip:…`, IP/CIDR.
    pub direct: Vec<String>,
    pub proxy: Vec<String>,
    pub block: Vec<String>,
}

impl Default for Routing {
    fn default() -> Self {
        Routing { ru_direct: true, ads_block: false, direct: Vec::new(), proxy: Vec::new(), block: Vec::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub port: u16,
    pub subs: Vec<Sub>,
    pub servers: Vec<Entry>,
    /// id сервера или `auto`.
    pub selected: String,
    pub routing: Routing,
    /// Нарезка ClientHello к серверу (finalmask fragment) — если сервер режут по SNI.
    pub fragment: bool,
    /// Подключаться к серверам через прокси-обходчик (его нарезка, как у Tor).
    /// В режиме TUN не действует: соединения прокси-обходчика ушли бы в TUN — петля.
    pub via_proxy: bool,
    /// Порт работающего прокси-обходчика, если `via_proxy` (ставит приложение при запуске).
    #[serde(skip)]
    pub via_port: Option<u16>,
    /// Режим TUN: весь трафик ПК (TCP и UDP) через Xray, не только через прокси.
    pub tun: bool,
    pub enabled: bool,
}

impl Default for Config {
    fn default() -> Self {
        // 10808/10809 обычно заняты v2rayN — берём свой порт.
        Config { port: 10820, subs: Vec::new(), servers: Vec::new(), selected: AUTO.into(), routing: Routing::default(), fragment: false, via_proxy: false, via_port: None, tun: false, enabled: false }
    }
}

/// Короткий id по содержимому (sha256, 12 hex).
pub fn short_id(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes()).iter().take(6).map(|b| format!("{b:02x}")).collect()
}

pub fn entry(server: Server, sub: Option<String>) -> Entry {
    let id = short_id(&format!("{}{}", sub.as_deref().unwrap_or(""), server.outbound));
    Entry { id, sub, server }
}

// ---------- конфиг ----------

/// Свои правила: домены → `domain:`, IP/CIDR → ip, `geosite:/geoip:/regexp:/full:/keyword:/domain:` — как есть.
fn split_rules(list: &[String]) -> (Vec<String>, Vec<String>) {
    let (mut dom, mut ip) = (Vec::new(), Vec::new());
    for x in list.iter().map(|x| x.trim()).filter(|x| !x.is_empty() && !x.starts_with('#')) {
        let low = x.to_ascii_lowercase();
        if low.starts_with("geoip:") || x.parse::<std::net::IpAddr>().is_ok() || (x.contains('/') && x.split('/').next().is_some_and(|a| a.parse::<std::net::IpAddr>().is_ok())) {
            ip.push(x.to_string());
        } else if ["geosite:", "regexp:", "full:", "keyword:", "domain:", "ext:"].iter().any(|p| low.starts_with(p)) {
            dom.push(x.to_string());
        } else {
            dom.push(format!("domain:{}", low.trim_start_matches("*.").trim_start_matches('.')));
        }
    }
    (dom, ip)
}

fn rule(out: &str, dom: Vec<String>, ip: Vec<String>, balancer: bool) -> Vec<Value> {
    let key = if balancer && out == "proxy" { "balancerTag" } else { "outboundTag" };
    let target = if balancer && out == "proxy" { AUTO } else { out };
    let mut v = Vec::new();
    if !dom.is_empty() {
        v.push(json!({ "type": "field", "domain": dom, key: target }));
    }
    if !ip.is_empty() {
        v.push(json!({ "type": "field", "ip": ip, key: target }));
    }
    v
}

/// Соединение с тегом; теги цепочки — с префиксом, ссылки dialerProxy переписаны.
/// Как подключаться к серверу: нарезка в xray, через прокси-обходчик.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Dial {
    pub fragment: bool,
    /// Порт прокси-обходчика.
    pub via: Option<u16>,
}

impl Dial {
    pub fn of(cfg: &Config) -> Dial {
        Dial { fragment: cfg.fragment, via: cfg.via_port.filter(|_| cfg.via_proxy && !cfg.tun) }
    }
}

/// Выход SOCKS на прокси-обходчик (dialerProxy соединений к серверам).
const VIA_TAG: &str = "via-bypass";

fn via_outbound(port: u16) -> Value {
    json!({ "tag": VIA_TAG, "protocol": "socks", "settings": { "servers": [{ "address": "127.0.0.1", "port": port }] } })
}

fn tagged(e: &Entry, tag: &str, dial: Dial) -> Vec<Value> {
    let fragment = dial.fragment;
    let mut main = e.server.outbound.clone();
    main["tag"] = json!(tag);
    let mut out = Vec::new();
    let rename = |t: &str| format!("{tag}-{t}");
    if let Some(dp) = main["streamSettings"]["sockopt"]["dialerProxy"].as_str().map(String::from) {
        main["streamSettings"]["sockopt"]["dialerProxy"] = json!(rename(&dp));
    }
    for c in &e.server.chain {
        let mut c = c.clone();
        let t = c["tag"].as_str().unwrap_or("x").to_string();
        c["tag"] = json!(rename(&t));
        if let Some(dp) = c["streamSettings"]["sockopt"]["dialerProxy"].as_str().map(String::from) {
            c["streamSettings"]["sockopt"]["dialerProxy"] = json!(rename(&dp));
        }
        out.push(c);
    }
    // Через прокси-обходчик: соединение к серверу (первый прыжок) — его SOCKS.
    if dial.via.is_some() && main["streamSettings"]["sockopt"]["dialerProxy"].is_null() && e.server.chain.is_empty() {
        main["streamSettings"]["sockopt"]["dialerProxy"] = json!(VIA_TAG);
    }
    // Нарезка первого пакета к серверу — только если у сервера своей нет и нет цепочки
    // (и не через прокси-обходчик: он режет сам).
    let ss = &main["streamSettings"];
    let tls = matches!(ss["security"].as_str(), Some("tls" | "reality"));
    if fragment && tls && ss["finalmask"].is_null() && ss["sockopt"]["dialerProxy"].is_null() {
        main["streamSettings"]["finalmask"] = json!({ "tcp": [{ "type": "fragment", "settings": { "packets": "1-3", "length": "100-200", "delay": "5-15", "maxSplit": "2-4" } }] });
    }
    out.insert(0, main);
    out
}

/// Адрес, к которому Xray пускает VLESS без шифрования: частный IP, loopback,
/// link-local, одно имя без точки и служебные зоны. Сверено с `xray run -test` 26.11.
fn private_address(a: &str) -> bool {
    let a = a.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = a.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
            std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
        };
    }
    let a = a.trim_end_matches('.').to_ascii_lowercase();
    match a.rsplit_once('.') {
        None => true,
        Some((_, tld)) => matches!(tld, "lan" | "local" | "localhost" | "internal" | "test" | "example" | "invalid"),
    }
}

/// VLESS без TLS, REALITY и VLESS Encryption к публичному адресу: свежий Xray
/// такой конфиг не загружает целиком.
fn insecure_vless(ob: &Value) -> bool {
    if ob["protocol"].as_str() != Some("vless") {
        return false;
    }
    if matches!(ob["streamSettings"]["security"].as_str(), Some("tls" | "reality")) {
        return false;
    }
    let s = &ob["settings"];
    let (addr, enc) = match s["vnext"].get(0) {
        Some(v) => (v["address"].as_str(), v["users"][0]["encryption"].as_str()),
        None => (s["address"].as_str(), s["encryption"].as_str()),
    };
    matches!(enc, None | Some("" | "none")) && !private_address(addr.unwrap_or(""))
}

/// Серверы, которые Xray отверг при разборе конфига (id → его причина). Живёт до
/// перезапуска приложения: версия Xray та же, правило то же.
static REJECTED: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

fn reject(id: &str, why: String) {
    REJECTED.lock().unwrap().get_or_insert_with(HashMap::new).insert(id.to_string(), why);
}

/// Почему сервер нельзя отдать Xray (None — можно).
pub fn unusable(e: &Entry) -> Option<String> {
    if insecure_vless(&e.server.outbound) || e.server.chain.iter().any(insecure_vless) {
        return Some(crate::tr!(
            "VLESS без TLS и шифрования — Xray такие серверы запрещает, пропущен",
            "VLESS without TLS or encryption — Xray forbids such servers, skipped"
        ));
    }
    REJECTED.lock().unwrap().as_ref().and_then(|m| m.get(&e.id)).map(|why| crate::tr!("Xray не принял сервер, пропущен: {why}", "Xray rejected the server, skipped: {why}"))
}

/// Тег соединения, на котором Xray споткнулся: «… failed to build outbound config
/// with tag p107 > …» → `p107` (теги цепочки `p107-x` — тоже `p107`).
fn rejected_tag(err: &str) -> Option<String> {
    let rest = err.split("outbound config with tag ").nth(1)?;
    let tag: String = rest.chars().take_while(|c| !c.is_whitespace() && *c != '>').collect();
    Some(tag.split('-').next()?.to_string()).filter(|t| !t.is_empty())
}

/// Причина без обёртки: последняя часть после «>».
fn rejected_reason(err: &str) -> String {
    err.rsplit(" > ").next().unwrap_or(err).trim().to_string()
}

/// Проверить конфиг; если Xray отверг соединение с тегом `{prefix}{i}`, запомнить
/// этот сервер как непригодный и вернуть его номер — вызывающий пересоберёт без него.
fn check_or_reject(dir: &Path, path: &Path, entries: &[&Entry], prefix: &str) -> Result<Option<usize>, String> {
    let Err(e) = check_config(dir, path) else { return Ok(None) };
    let i = rejected_tag(&e).and_then(|t| t.strip_prefix(prefix).and_then(|n| n.parse::<usize>().ok())).filter(|i| *i < entries.len());
    match i {
        Some(i) => {
            reject(&entries[i].id, rejected_reason(&e));
            Ok(Some(i))
        }
        None => Err(e),
    }
}

/// Адаптер TUN: имя, подсеть (адрес адаптера — первый), адрес, на который Windows шлёт DNS.
pub const TUN_NAME: &str = "digital-bypass";

/// Ошибка запуска входа TUN (адаптер Wintun не создался).
fn tun_failed(e: &str) -> bool {
    e.contains("proxyman/inbound") || e.contains("adapter") || e.contains("TUN")
}
const TUN_GATEWAY: &str = "172.19.77.1/30";
const TUN_DNS: &str = "172.19.77.2";

fn tun_inbound(sniffing: &Value) -> Value {
    json!({
        "tag": "tun", "protocol": "tun", "port": 0,
        "settings": {
            "name": TUN_NAME,
            "mtu": 1500,
            "gateway": [TUN_GATEWAY],
            "dns": [TUN_DNS],
            // Весь IPv4 — в адаптер; IPv6 без маршрута блокирует misconfigtun, чтобы не шёл мимо.
            "autoSystemRoutingTable": ["0.0.0.0/0"],
            "autoOutboundsInterface": "auto",
            "autoSystemWfpBlockLeak": ["dns", "misconfigtun"]
        },
        "sniffing": sniffing
    })
}

/// Полный конфиг Xray. `selected` — один сервер или несколько (авто).
pub fn build(cfg: &Config, selected: &[&Entry], auto: bool) -> Value {
    let balancer = auto && selected.len() > 1;
    let mut outbounds: Vec<Value> = Vec::new();
    if balancer {
        for (i, e) in selected.iter().enumerate() {
            outbounds.extend(tagged(e, &format!("p{i}"), Dial::of(cfg)));
        }
    } else if let Some(e) = selected.first() {
        outbounds.extend(tagged(e, "proxy", Dial::of(cfg)));
    }
    if let Some(p) = Dial::of(cfg).via {
        outbounds.push(via_outbound(p));
    }
    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));

    let r = &cfg.routing;
    let mut rules: Vec<Value> = Vec::new();
    if cfg.tun {
        // DNS системы приходит в адаптер на TUN_DNS:53 — отвечает DNS самого Xray.
        outbounds.push(json!({ "tag": "dns-out", "protocol": "dns" }));
        rules.push(json!({ "type": "field", "inboundTag": ["tun"], "port": "53", "outboundTag": "dns-out" }));
    }
    let (bd, bi) = split_rules(&r.block);
    rules.extend(rule("block", bd, bi, balancer));
    if r.ads_block {
        rules.extend(rule("block", vec!["geosite:category-ads-all".into()], vec![], balancer));
    }
    let (pd, pi) = split_rules(&r.proxy);
    rules.extend(rule("proxy", pd, pi, balancer));
    let (dd, di) = split_rules(&r.direct);
    rules.extend(rule("direct", dd, di, balancer));
    rules.extend(rule("direct", vec!["geosite:private".into()], vec!["geoip:private".into()], balancer));
    let ru_domains: Vec<String> = ["geosite:category-ru", "geosite:category-gov-ru", "domain:ru", "domain:su", "domain:xn--p1ai"].iter().map(|s| s.to_string()).collect();
    if r.ru_direct {
        rules.extend(rule("direct", ru_domains.clone(), vec!["geoip:ru".into()], balancer));
    }
    rules.push(if balancer { json!({ "type": "field", "network": "tcp,udp", "balancerTag": AUTO }) } else { json!({ "type": "field", "network": "tcp,udp", "outboundTag": "proxy" }) });

    let mut routing = json!({ "domainStrategy": if r.ru_direct { "IPIfNonMatch" } else { "AsIs" }, "rules": rules });
    let sniffing = json!({ "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true });
    let mut inbounds = vec![json!({
        "tag": "in", "listen": "127.0.0.1", "port": cfg.port, "protocol": "mixed",
        "settings": { "udp": true },
        "sniffing": sniffing
    })];
    if cfg.tun {
        inbounds.push(tun_inbound(&sniffing));
    }
    let mut cfgv = json!({
        "log": { "loglevel": "warning" },
        "inbounds": inbounds,
        "outbounds": outbounds,
    });
    if r.ru_direct {
        // DoH к Cloudflare идёт через сервер (по правилам), российские домены — системным DNS.
        cfgv["dns"] = json!({
            "servers": [
                { "address": "localhost", "domains": ru_domains, "skipFallback": true },
                "https://1.1.1.1/dns-query",
                "https://8.8.8.8/dns-query"
            ],
            "queryStrategy": "UseIPv4"
        });
    } else if cfg.tun {
        // В TUN DNS системы отвечает Xray — ему нужны свои серверы, иначе петля через адаптер.
        cfgv["dns"] = json!({ "servers": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"], "queryStrategy": "UseIPv4" });
    }
    if balancer {
        routing["balancers"] = json!([{ "tag": AUTO, "selector": ["p"], "strategy": { "type": "leastPing" }, "fallbackTag": "p0" }]);
        cfgv["observatory"] = json!({ "subjectSelector": ["p"], "probeURL": "https://www.gstatic.com/generate_204", "probeInterval": "1m", "enableConcurrency": true });
    }
    cfgv["routing"] = routing;
    cfgv
}

/// Конфиг проверки задержки: по входу SOCKS на сервер, без своих правил.
/// `dial` — нарезка и прокси-обходчик, как в рабочем конфиге.
pub fn build_test(entries: &[&Entry], ports: &[u16], dial: Dial) -> Value {
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    for (i, (e, p)) in entries.iter().zip(ports).enumerate() {
        inbounds.push(json!({ "tag": format!("t{i}"), "listen": "127.0.0.1", "port": p, "protocol": "socks", "settings": { "udp": false } }));
        outbounds.extend(tagged(e, &format!("o{i}"), dial));
        rules.push(json!({ "type": "field", "inboundTag": [format!("t{i}")], "outboundTag": format!("o{i}") }));
    }
    if let Some(p) = dial.via {
        outbounds.push(via_outbound(p));
    }
    json!({ "log": { "loglevel": "warning" }, "inbounds": inbounds, "outbounds": outbounds, "routing": { "rules": rules } })
}

// ---------- процесс ----------

/// Порт готового xray (0 — не запущен). Читает прокси-обходчик.
static READY_PORT: AtomicU16 = AtomicU16::new(0);

pub fn ready_port() -> Option<u16> {
    match READY_PORT.load(Ordering::SeqCst) {
        0 => None,
        p => Some(p),
    }
}

pub fn find_dir(resource_dir: Option<&Path>) -> Option<PathBuf> {
    let mut c: Vec<PathBuf> = resource_dir.map(|r| vec![r.join("xray")]).unwrap_or_default();
    if cfg!(debug_assertions) {
        c.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("xray"));
    }
    c.into_iter().find(|d| d.join("xray.exe").is_file() && d.join("geoip.dat").is_file())
}

pub fn version(dir: &Path) -> Option<String> {
    let v: Value = serde_json::from_slice(&std::fs::read(dir.join("bundle.json")).ok()?).ok()?;
    v["version"].as_str().map(String::from)
}

fn xray_cmd(dir: &Path) -> std::process::Command {
    let mut c = crate::util::hidden(dir.join("xray.exe"));
    c.current_dir(dir).env("XRAY_LOCATION_ASSET", dir);
    c
}

/// Проверка конфига самим xray (`run -test`): понятная ошибка до запуска.
/// Конфиг, уже принятый в прошлый раз, не проверяется заново: с базами geosite
/// это сотни миллисекунд на каждый перезапуск.
pub fn check_config(dir: &Path, path: &Path) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    static OK: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new(None);
    let key = std::fs::read(path).ok().map(|b| {
        let mut h = Sha256::new();
        h.update(dir.to_string_lossy().as_bytes());
        h.update(&b);
        h.finalize().to_vec()
    });
    if key.is_some() && *OK.lock().unwrap() == key {
        return Ok(());
    }
    let out = xray_cmd(dir).args(["run", "-test", "-c"]).arg(path).output().map_err(|e| format!("xray.exe: {e}"))?;
    if out.status.success() {
        *OK.lock().unwrap() = key;
        return Ok(());
    }
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let line = text.lines().rev().find(|l| l.contains("Failed") || l.contains("failed") || l.contains("error")).unwrap_or(text.trim()).trim().to_string();
    Err(crate::tr!("xray не принял конфиг: {line}", "xray rejected the config: {line}"))
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub running: bool,
    pub ready: bool,
    pub port: u16,
    /// Имя сервера или «авто (N)».
    pub server: String,
    pub error: Option<String>,
    pub uptime: u64,
    /// Запущен с TUN.
    pub tun: bool,
}

pub struct Xray {
    child: Arc<Mutex<Option<Child>>>,
    log: Arc<Mutex<VecDeque<String>>>,
    error: Arc<Mutex<Option<String>>>,
    alive: Arc<AtomicBool>,
    port: u16,
    server: String,
    started: Instant,
    tun: bool,
}

const LOG_CAP: usize = 300;

impl Xray {
    /// Запуск. В TUN адаптер Wintun на медленных системах (или рядом с драйвером
    /// Wintun другой программы) иногда не успевает подняться с первого раза —
    /// Xray тогда завершается с «failed to start proxy». Со второй попытки обычно
    /// поднимается: пробуем ещё раз сами.
    pub fn start(cfg: &Config, dir: &Path, work: &Path) -> Result<Xray, String> {
        match Self::start_once(cfg, dir, work) {
            Err(e) if cfg.tun && tun_failed(&e) => {
                std::thread::sleep(Duration::from_secs(2));
                Self::start_once(cfg, dir, work).map_err(|e| {
                    if tun_failed(&e) {
                        crate::tr!(
                            "{e} — адаптер TUN не создался: закройте программы с режимом TUN (FlClash, Clash, sing-box, v2rayN, OnionHop) и попробуйте снова",
                            "{e} — the TUN adapter was not created: close apps with a TUN mode (FlClash, Clash, sing-box, v2rayN, OnionHop) and try again"
                        )
                    } else {
                        e
                    }
                })
            }
            r => r,
        }
    }

    fn start_once(cfg: &Config, dir: &Path, work: &Path) -> Result<Xray, String> {
        if cfg.port < 1024 {
            return Err(crate::tr!("порт должен быть от 1024 до 65535", "port must be 1024–65535"));
        }
        let port = cfg.port;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_err() {
            return Err(crate::tr!(
                "порт {port} занят (v2rayN или другая программа?) — смените порт",
                "port {port} is busy (v2rayN or another program?) — change the port"
            ));
        }
        select(cfg)?;
        if cfg.tun {
            if !dir.join("wintun.dll").is_file() {
                return Err(crate::tr!("для TUN нужен wintun.dll рядом с xray.exe — пересоберите приложение (npm run sync-xray)", "TUN needs wintun.dll next to xray.exe — rebuild the app (npm run sync-xray)"));
            }
            if !crate::winapi::is_admin() {
                return Err(crate::tr!("режим TUN требует прав администратора", "TUN mode needs administrator rights"));
            }
        }
        std::fs::create_dir_all(work).map_err(|e| e.to_string())?;
        let path = work.join("xray.json");
        let label = write_checked(cfg, dir, &path)?;
        let mut child = xray_cmd(dir)
            .args(["run", "-c"])
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("xray.exe: {e}"))?;
        let log = Arc::new(Mutex::new(VecDeque::new()));
        let error = Arc::new(Mutex::new(None));
        for out in [child.stdout.take().map(|o| Box::new(o) as Box<dyn std::io::Read + Send>), child.stderr.take().map(|o| Box::new(o) as Box<dyn std::io::Read + Send>)].into_iter().flatten() {
            let (log, error) = (log.clone(), error.clone());
            std::thread::spawn(move || {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    let line = redact(&line);
                    if line.contains("[Error]") || line.contains("failed to") && !line.contains("[Info]") {
                        *error.lock().unwrap() = Some(line.split_once("] ").map_or(line.as_str(), |(_, m)| m).to_string());
                    }
                    let mut l = log.lock().unwrap();
                    if l.len() >= LOG_CAP {
                        l.pop_front();
                    }
                    l.push_back(line);
                }
            });
        }
        let child = Arc::new(Mutex::new(Some(child)));
        let alive = Arc::new(AtomicBool::new(true));
        // Готов — когда порт принимает соединения.
        let t0 = Instant::now();
        loop {
            if TcpStream::connect_timeout(&([127, 0, 0, 1], cfg.port).into(), Duration::from_millis(200)).is_ok() {
                break;
            }
            let exited = child.lock().unwrap().as_mut().map(|c| c.try_wait().ok().flatten().is_some()).unwrap_or(true);
            if exited || t0.elapsed() > Duration::from_secs(8) {
                if let Some(mut c) = child.lock().unwrap().take() {
                    let _ = c.kill();
                }
                std::thread::sleep(Duration::from_millis(150));
                let e = error.lock().unwrap().clone().unwrap_or_else(|| {
                    crate::tr!(
                        "xray.exe не запустился — проверьте, не блокирует ли его антивирус или брандмауэр (например, simplewall)",
                        "xray.exe did not start — check whether an antivirus or firewall (e.g. simplewall) blocks it"
                    )
                });
                return Err(e);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Вход TUN стартует после SOCKS/HTTP: ждём адаптер (создание бывает
        // долгим — Wintun сам ждёт до 15 с) или завершения xray с ошибкой.
        if cfg.tun {
            let t1 = Instant::now();
            while !crate::dns::adapters().iter().any(|a| a.name == TUN_NAME && a.up) && t1.elapsed() < Duration::from_secs(40) {
                let exited = child.lock().unwrap().as_mut().map(|c| c.try_wait().ok().flatten().is_some()).unwrap_or(true);
                if exited {
                    std::thread::sleep(Duration::from_millis(150));
                    return Err(error.lock().unwrap().clone().unwrap_or_else(|| crate::tr!("xray завершился при запуске TUN", "xray exited while starting TUN")));
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        READY_PORT.store(cfg.port, Ordering::SeqCst);
        // Следим за процессом: упал — порт закрыт для прокси-обходчика.
        let (c2, a2, e2) = (child.clone(), alive.clone(), error.clone());
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(500));
            let mut g = c2.lock().unwrap();
            match g.as_mut().map(|c| c.try_wait().ok().flatten()) {
                None => break,
                Some(Some(code)) => {
                    a2.store(false, Ordering::SeqCst);
                    READY_PORT.store(0, Ordering::SeqCst);
                    let mut e = e2.lock().unwrap();
                    if e.is_none() {
                        *e = Some(crate::tr!("xray завершился ({code})", "xray exited ({code})"));
                    }
                    *g = None;
                    break;
                }
                Some(None) => {}
            }
        });
        Ok(Xray { child, log, error, alive, port: cfg.port, server: label, started: Instant::now(), tun: cfg.tun })
    }

    pub fn status(&self) -> Status {
        let alive = self.alive.load(Ordering::SeqCst);
        Status { running: alive, ready: alive, port: self.port, server: self.server.clone(), error: self.error.lock().unwrap().clone(), uptime: self.started.elapsed().as_secs(), tun: self.tun }
    }

    pub fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().iter().cloned().collect()
    }
}

impl Drop for Xray {
    fn drop(&mut self) {
        READY_PORT.store(0, Ordering::SeqCst);
        if let Some(mut c) = self.child.lock().unwrap().take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Серверы для запуска: выбранный или все (авто), и подпись.
fn select(cfg: &Config) -> Result<(Vec<&Entry>, bool, String), String> {
    if cfg.servers.is_empty() {
        return Err(crate::tr!("нет серверов — добавьте ссылку или подписку", "no servers — add a link or a subscription"));
    }
    if cfg.selected == AUTO {
        // Один запрещённый сервер в конфиге — и Xray не запускается целиком.
        let all: Vec<&Entry> = cfg.servers.iter().filter(|e| unusable(e).is_none()).collect();
        if all.is_empty() {
            return Err(crate::tr!("все серверы — VLESS без TLS и шифрования, Xray такие запрещает", "all servers are VLESS without TLS or encryption, Xray forbids them"));
        }
        let n = all.len();
        let label = if n == 1 { all[0].server.name.clone() } else { crate::tr!("авто: лучший из {n}", "auto: best of {n}") };
        return Ok((all, true, label));
    }
    let e = cfg.servers.iter().find(|e| e.id == cfg.selected).ok_or_else(|| crate::tr!("выбранного сервера больше нет — выберите другой", "the selected server is gone — pick another"))?;
    if let Some(why) = unusable(e) {
        return Err(format!("{}: {why}", e.server.name));
    }
    Ok((vec![e], false, e.server.name.clone()))
}

/// Скрыть UUID в строках журнала xray.
pub fn redact(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        // `get`, а не срез: конец может прийтись внутрь буквы (русские сообщения Windows в журнале TUN).
        if s.get(i..i + 36).is_some_and(is_uuid) {
            out.push_str("<uuid>");
            i += 36;
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36 && s.char_indices().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() })
}

// ---------- подписки ----------

/// Скачать подписку: серверы, сведения из заголовков, ошибки строк.
pub fn fetch_sub(url: &str, proxy: Option<u16>) -> Result<(Vec<Server>, SubInfo, Vec<String>), String> {
    let (body, headers) = crate::util::fetch_full(&crate::tr!("подписка", "subscription"), url, 25, proxy, Some(SUB_UA))?;
    let mut info = crate::xraylinks::parse_headers(&headers);
    crate::xraylinks::fill_from_body(&mut info, &body);
    let (servers, errors) = crate::xraylinks::parse_subscription(&body);
    if servers.is_empty() {
        let why = errors.first().cloned().unwrap_or_default();
        return Err(crate::tr!("в подписке нет подходящих серверов: {why}", "no usable servers in the subscription: {why}"));
    }
    Ok((servers, info, errors))
}

/// Заменить серверы подписки, сохранив выбор, если такой сервер остался.
pub fn apply_sub(cfg: &mut Config, sub_id: &str, servers: Vec<Server>) {
    cfg.servers.retain(|e| e.sub.as_deref() != Some(sub_id));
    for s in servers {
        let e = entry(s, Some(sub_id.to_string()));
        if !cfg.servers.iter().any(|x| x.id == e.id) {
            cfg.servers.push(e);
        }
    }
    if cfg.selected != AUTO && !cfg.servers.iter().any(|e| e.id == cfg.selected) {
        cfg.selected = AUTO.into();
    }
}

/// Пора ли обновить подписку (по Profile-Update-Interval, иначе раз в 12 ч).
pub fn sub_due(s: &Sub, now: u64) -> bool {
    let h = if s.info.update_hours > 0 { s.info.update_hours } else { 12 } as u64;
    now.saturating_sub(s.updated) >= h * 3600
}

// ---------- проверка задержки ----------

#[derive(Debug, Clone, Serialize)]
pub struct Ping {
    pub id: String,
    /// мс до ответа generate_204 через сервер; None — не ответил.
    pub ms: Option<u64>,
    pub error: Option<String>,
    /// Проверено через zapret2 с этой стратегией.
    #[serde(default)]
    pub zapret: Option<u32>,
    /// Ответил только благодаря zapret2 (без него молчал).
    #[serde(default)]
    pub revived: bool,
    /// Проверено через прокси-обходчик.
    #[serde(default)]
    pub proxy: bool,
    /// Проверено с нарезкой в xray.
    #[serde(default)]
    pub fragment: bool,
}

fn free_port() -> Option<u16> {
    std::net::TcpListener::bind(("127.0.0.1", 0)).ok()?.local_addr().ok().map(|a| a.port())
}

/// Временный xray для проверок: SOCKS-вход на каждый сервер. Убивается при `drop`.
struct TestXray {
    child: Child,
    ports: Vec<u16>,
    path: PathBuf,
}

impl TestXray {
    /// Свободный порт узнаётся заранее и отпускается: между этим и запуском xray
    /// его может занять другая программа. Тогда xray завершается — пробуем с
    /// новыми портами; а если на порту отвечает чужой, а xray уже нет, проверка
    /// не идёт через чужую программу.
    fn start(dir: &Path, work: &Path, entries: &[&Entry], dial: Dial) -> Result<TestXray, String> {
        for _ in 0..3 {
            if let Some(t) = Self::start_once(dir, work, entries, dial)? {
                return Ok(t);
            }
        }
        Err(crate::tr!("xray для проверки не запустился (порты заняты?)", "xray for the test did not start (ports busy?)"))
    }

    fn start_once(dir: &Path, work: &Path, entries: &[&Entry], dial: Dial) -> Result<Option<TestXray>, String> {
        let ports: Vec<u16> = entries.iter().map(|_| free_port()).collect::<Option<_>>().ok_or("no free port")?;
        let conf = build_test(entries, &ports, dial);
        std::fs::create_dir_all(work).map_err(|e| e.to_string())?;
        let path = work.join("xray-test.json");
        std::fs::write(&path, serde_json::to_vec(&conf).unwrap_or_default()).map_err(|e| e.to_string())?;
        check_config(dir, &path)?;
        let child = xray_cmd(dir).args(["run", "-c"]).arg(&path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e| format!("xray.exe: {e}"))?;
        let mut t = TestXray { child, ports, path };
        // Ждём, пока поднимется последний вход.
        let t0 = Instant::now();
        while TcpStream::connect_timeout(&([127, 0, 0, 1], *t.ports.last().unwrap()).into(), Duration::from_millis(200)).is_err() {
            if t.child.try_wait().ok().flatten().is_some() {
                return Ok(None);
            }
            if t0.elapsed() > Duration::from_secs(8) {
                return Err(crate::tr!("xray для проверки не запустился", "xray for the test did not start"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Порт занятый чужим отвечает сразу, а xray в это время завершается.
        std::thread::sleep(Duration::from_millis(200));
        if t.child.try_wait().ok().flatten().is_some() {
            return Ok(None);
        }
        Ok(Some(t))
    }
}

impl Drop for TestXray {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Записать рабочий конфиг и проверить его в Xray; вернуть подпись сервера.
/// «Авто»: сервер, который Xray отверг (новые правила Xray), пропускается и
/// конфиг собирается заново без него — а не падает целиком.
fn write_checked(cfg: &Config, dir: &Path, path: &Path) -> Result<String, String> {
    let (mut sel, auto, mut label) = select(cfg)?;
    let mut tries = sel.len();
    loop {
        std::fs::write(path, serde_json::to_vec_pretty(&build(cfg, &sel, auto)).unwrap_or_default()).map_err(|e| e.to_string())?;
        if !(auto && sel.len() > 1) || tries == 0 {
            check_config(dir, path)?;
            return Ok(label);
        }
        tries -= 1;
        match check_or_reject(dir, path, &sel, "p")? {
            None => return Ok(label),
            Some(_) => (sel, _, label) = select(cfg)?,
        }
    }
}

/// Отсеять серверы, которые Xray не примет: разбор конфига проверки, отвергнутый
/// запоминается (`unusable`), и так до чистого конфига.
fn screen(dir: &Path, work: &Path, entries: &[&Entry], dial: Dial) {
    if std::fs::create_dir_all(work).is_err() {
        return;
    }
    let path = work.join("xray-screen.json");
    for _ in 0..entries.len() {
        let ok: Vec<&Entry> = entries.iter().copied().filter(|e| unusable(e).is_none()).collect();
        if ok.is_empty() {
            break;
        }
        // Порты для разбора не занимаются — любые.
        let ports: Vec<u16> = (0..ok.len()).map(|i| 20000u16.wrapping_add(i as u16)).collect();
        if std::fs::write(&path, serde_json::to_vec(&build_test(&ok, &ports, dial)).unwrap_or_default()).is_err() {
            break;
        }
        if !matches!(check_or_reject(dir, &path, &ok, "o"), Ok(Some(_))) {
            break;
        }
    }
    let _ = std::fs::remove_file(&path);
}

/// Настоящая задержка: один xray с входом на каждый сервер, запрос через каждый.
pub fn test(dir: &Path, work: &Path, entries: &[&Entry], timeout: u32, dial: Dial) -> Result<Vec<Ping>, String> {
    screen(dir, work, entries, dial);
    // Запрещённые Xray серверы — сразу с причиной, иначе не запустится проверка всех.
    let mut skipped: Vec<(usize, Ping)> = Vec::new();
    let all = entries;
    let entries: Vec<&Entry> = all
        .iter()
        .enumerate()
        .filter_map(|(i, e)| match unusable(e) {
            Some(why) => {
                skipped.push((i, Ping { id: e.id.clone(), ms: None, error: Some(why), zapret: None, revived: false, proxy: false, fragment: false }));
                None
            }
            None => Some(*e),
        })
        .collect();
    if entries.is_empty() {
        return Ok(skipped.into_iter().map(|(_, p)| p).collect());
    }
    let entries = &entries[..];
    let tx = TestXray::start(dir, work, entries, dial)?;
    let ports = &tx.ports;
    let results: Mutex<HashMap<usize, Ping>> = Mutex::new(HashMap::new());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..8.min(entries.len()) {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(e) = entries.get(i) else { break };
                let p = probe(ports[i], timeout);
                results.lock().unwrap().insert(i, Ping { id: e.id.clone(), ms: p.as_ref().ok().copied(), error: p.err(), zapret: None, revived: false, proxy: dial.via.is_some(), fragment: dial.fragment && dial.via.is_none() });
            });
        }
    });
    drop(tx);
    let mut r = results.into_inner().unwrap();
    let mut out: Vec<Ping> = (0..entries.len()).filter_map(|i| r.remove(&i)).collect();
    // Вернуть пропущенные на их места.
    for (i, p) in skipped {
        out.insert(i.min(out.len()), p);
    }
    Ok(out)
}

// ---------- проверка скорости ----------

/// Файл для замера: Cloudflare отдаёт столько байт, сколько попросили.
pub const SPEED_URL: &str = "https://speed.cloudflare.com/__down?bytes=50000000";
/// Меньше этого за отведённое время — замер не считается.
const SPEED_MIN_BYTES: f64 = 256.0 * 1024.0;

#[derive(Debug, Clone, Serialize)]
pub struct Speed {
    pub id: String,
    /// Мбит/с, средняя за время загрузки; None — не скачалось.
    pub mbps: Option<f64>,
    pub error: Option<String>,
}

/// Скорость загрузки через каждый сервер — по очереди, чтобы замеры не делили канал.
/// `on` получает результат сразу, `stop` прерывает между серверами.
pub fn speed_test(dir: &Path, work: &Path, entries: &[&Entry], secs: u32, dial: Dial, stop: &dyn Fn() -> bool, on: &dyn Fn(Speed)) -> Result<(), String> {
    screen(dir, work, entries, dial);
    let entries: Vec<&Entry> = entries.iter().copied().filter(|e| unusable(e).is_none()).collect();
    if entries.is_empty() {
        return Ok(());
    }
    let tx = TestXray::start(dir, work, &entries, dial)?;
    for (e, port) in entries.iter().zip(&tx.ports) {
        if stop() {
            break;
        }
        let r = speed_probe(*port, secs);
        on(Speed { id: e.id.clone(), mbps: r.as_ref().ok().copied(), error: r.err() });
    }
    Ok(())
}

/// Качать `secs` секунд через SOCKS; средняя скорость в Мбит/с.
fn speed_probe(port: u16, secs: u32) -> Result<f64, String> {
    let out = crate::util::curl()
        .args(["-s", "-o", "NUL", "-m", &secs.to_string(), "-w", "%{http_code} %{speed_download} %{size_download}", "-x", &format!("socks5h://127.0.0.1:{port}"), SPEED_URL])
        .output()
        .map_err(|e| e.to_string())?;
    parse_speed(&String::from_utf8_lossy(&out.stdout), out.status.code().unwrap_or(-1), secs)
}

/// Вывод curl `код скорость_байт/с размер` → Мбит/с. Код 28 (время вышло) — нормально:
/// качаем ровно `secs` секунд, файл больше.
fn parse_speed(text: &str, exit: i32, secs: u32) -> Result<f64, String> {
    let num = |s: Option<&str>| s.unwrap_or("0").replace(',', ".").parse::<f64>().unwrap_or(0.0);
    let mut it = text.split_whitespace();
    let code = it.next().unwrap_or("000");
    let (bps, size) = (num(it.next()), num(it.next()));
    if code == "200" && size >= SPEED_MIN_BYTES {
        return Ok((bps * 8.0 / 1_000_000.0 * 10.0).round() / 10.0);
    }
    if code == "200" || exit == 28 {
        return Err(crate::tr!("почти ничего не скачалось за {secs} с", "almost nothing downloaded in {secs} s"));
    }
    Err(crate::util::fetch_reason(exit, code.parse().unwrap_or(0), secs))
}

/// Запрос generate_204 через SOCKS (имя разрешает сервер); время в мс.
fn probe(port: u16, timeout: u32) -> Result<u64, String> {
    let out = crate::util::curl()
        .args(["-s", "-o", "NUL", "-m", &timeout.to_string(), "-w", "%{http_code} %{time_total}", "-x", &format!("socks5h://127.0.0.1:{port}"), "https://www.gstatic.com/generate_204"])
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut it = text.split_whitespace();
    let code = it.next().unwrap_or("000");
    let secs: f64 = it.next().unwrap_or("0").replace(',', ".").parse().unwrap_or(0.0);
    if code == "204" || code == "200" {
        Ok((secs * 1000.0) as u64)
    } else if out.status.code() == Some(28) {
        Err(crate::tr!("нет ответа за {timeout} с", "no answer in {timeout} s"))
    } else {
        Err(crate::util::fetch_reason(out.status.code().unwrap_or(-1), code.parse().unwrap_or(0), timeout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xraylinks::parse_link;

    const U: &str = "11111111-2222-3333-4444-555555555555";

    fn cfg_with(links: &[&str]) -> Config {
        let mut c = Config::default();
        for l in links {
            c.servers.push(entry(parse_link(l).unwrap(), None));
        }
        c
    }

    #[test]
    fn config_single_and_rules() {
        let mut c = cfg_with(&[&format!("vless://{U}@a.ex:443?type=ws&security=tls&sni=a.ex#A")]);
        c.selected = c.servers[0].id.clone();
        c.routing.direct = vec!["example.org".into(), "10.0.0.0/8".into()];
        c.routing.block = vec!["geosite:category-ads".into()];
        c.fragment = true;
        let (sel, auto, label) = select(&c).unwrap();
        assert_eq!((auto, label.as_str()), (false, "A"));
        let v = build(&c, &sel, auto);
        assert_eq!(v["inbounds"][0]["port"], 10820);
        assert_eq!(v["inbounds"][0]["protocol"], "mixed");
        assert_eq!(v["outbounds"][0]["tag"], "proxy");
        assert_eq!(v["outbounds"][0]["streamSettings"]["finalmask"]["tcp"][0]["type"], "fragment");
        // Через прокси-обходчик: dialerProxy на его SOCKS, своя нарезка не нужна; в TUN — нет.
        let mut cv = c.clone();
        (cv.via_proxy, cv.via_port) = (true, Some(8881));
        let vv = build(&cv, &sel, auto);
        assert_eq!(vv["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"], VIA_TAG);
        assert!(vv["outbounds"][0]["streamSettings"]["finalmask"].is_null());
        assert!(vv["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == VIA_TAG && o["settings"]["servers"][0]["port"] == 8881));
        cv.tun = true;
        assert!(build(&cv, &sel, auto)["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"].is_null());
        let rules = v["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "block");
        assert!(rules.iter().any(|r| r["domain"] == json!(["domain:example.org"]) && r["outboundTag"] == "direct"));
        assert!(rules.iter().any(|r| r["ip"] == json!(["10.0.0.0/8"])));
        assert!(rules.iter().any(|r| r["ip"] == json!(["geoip:ru"])));
        assert_eq!(rules.last().unwrap()["outboundTag"], "proxy");
        assert_eq!(v["routing"]["domainStrategy"], "IPIfNonMatch");
        assert!(v["dns"]["servers"][0]["domains"].as_array().unwrap().contains(&json!("geosite:category-ru")));
        // Без RU — без своего DNS и AsIs.
        let mut c2 = c.clone();
        c2.routing.ru_direct = false;
        let v = build(&c2, &sel, false);
        assert!(v.get("dns").is_none());
        assert_eq!(v["routing"]["domainStrategy"], "AsIs");
    }

    #[test]
    fn config_auto_and_chain() {
        let mut c = cfg_with(&[&format!("vless://{U}@a:1?security=none#A"), &format!("vless://{U}@b:2?type=grpc&serviceName=g&security=tls#B")]);
        let mut chained = parse_link(&format!("vless://{U}@c:3?security=tls#C")).unwrap();
        chained.outbound["streamSettings"]["sockopt"] = json!({ "dialerProxy": "frag" });
        chained.chain = vec![json!({ "tag": "frag", "protocol": "freedom" })];
        c.servers.push(entry(chained, None));
        let (sel, auto, label) = select(&c).unwrap();
        assert!(auto && label.contains('3'));
        let v = build(&c, &sel, auto);
        let tags: Vec<&str> = v["outbounds"].as_array().unwrap().iter().map(|o| o["tag"].as_str().unwrap()).collect();
        assert_eq!(tags, ["p0", "p1", "p2", "p2-frag", "direct", "block"]);
        assert_eq!(v["outbounds"][2]["streamSettings"]["sockopt"]["dialerProxy"], "p2-frag");
        assert_eq!(v["routing"]["balancers"][0]["strategy"]["type"], "leastPing");
        assert_eq!(v["routing"]["rules"].as_array().unwrap().last().unwrap()["balancerTag"], AUTO);
        assert!(v["observatory"]["subjectSelector"] == json!(["p"]));
    }

    #[test]
    fn config_tun() {
        let mut c = cfg_with(&[&format!("vless://{U}@a.ex:443?security=tls#A")]);
        c.selected = c.servers[0].id.clone();
        let built = |c: &Config| {
            let (sel, auto, _) = select(c).unwrap();
            build(c, &sel, auto)
        };
        // Без TUN — один вход, без выхода dns.
        let v = built(&c);
        assert_eq!(v["inbounds"].as_array().unwrap().len(), 1);
        assert!(!v["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "dns-out"));
        c.tun = true;
        let v = built(&c);
        let tun = &v["inbounds"][1];
        assert_eq!((tun["protocol"].as_str(), tun["tag"].as_str()), (Some("tun"), Some("tun")));
        assert_eq!(tun["settings"]["autoSystemRoutingTable"], json!(["0.0.0.0/0"]));
        assert_eq!(tun["settings"]["dns"], json!([TUN_DNS]));
        // DNS из адаптера — первым правилом, в выход dns.
        let r0 = &v["routing"]["rules"][0];
        assert_eq!((r0["inboundTag"][0].as_str(), r0["outboundTag"].as_str()), (Some("tun"), Some("dns-out")));
        // Свои серверы DNS есть и без «RU напрямую».
        c.routing.ru_direct = false;
        let v = built(&c);
        assert!(v["dns"]["servers"].as_array().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn insecure_vless_skipped() {
        for a in ["192.168.1.5", "10.0.0.1", "127.0.0.1", "169.254.1.1", "fd00::1", "localhost", "sub.localhost", "foo.lan", "host.local", "foo.internal", "single"] {
            assert!(private_address(a), "{a}");
        }
        for a in ["1.2.3.4", "100.64.1.1", "example.com", "foo.ru", "foo.home", "2001:db8::1"] {
            assert!(!private_address(a), "{a}");
        }
        let mut c = cfg_with(&[
            &format!("vless://{U}@1.2.3.4:80?type=ws#Plain"),
            &format!("vless://{U}@192.168.1.5:80#Lan"),
            &format!("vless://{U}@a.ex:443?security=tls#Tls"),
            &format!("vless://{U}@a.ex:443?security=none&encryption=mlkem768x25519plus.native.0rtt.KEY#Enc"),
        ]);
        let bad: Vec<bool> = c.servers.iter().map(|e| unusable(e).is_some()).collect();
        assert_eq!(bad, [true, false, false, false]);
        // «Авто» — без него; выбран он сам — понятная ошибка, а не отказ Xray.
        let (sel, auto, _) = select(&c).unwrap();
        assert!(auto && sel.len() == 3 && sel.iter().all(|e| e.server.name != "Plain"));
        c.selected = c.servers[0].id.clone();
        assert!(select(&c).unwrap_err().contains("Plain"));
    }

    /// Xray 26 принимает «Авто» с VLESS без шифрования в подписке и согласен с
    /// `private_address`: `cargo test insecure_vless_matches_xray -- --ignored`.
    #[test]
    #[ignore]
    fn insecure_vless_matches_xray() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("xray");
        let path = std::env::temp_dir().join("db-vless-test.json");
        for a in ["1.2.3.4", "100.64.1.1", "example.com", "foo.home", "192.168.1.5", "169.254.1.1", "localhost", "foo.lan", "foo.test", "single"] {
            let c = cfg_with(&[&format!("vless://{U}@{a}:80#X")]);
            std::fs::write(&path, serde_json::to_vec_pretty(&build_test(&[&c.servers[0]], &[1], Dial::default())).unwrap()).unwrap();
            assert_eq!(check_config(&dir, &path).is_ok(), private_address(a), "{a}");
        }
        let c = cfg_with(&[&format!("vless://{U}@1.2.3.4:80?type=ws#Plain"), &format!("vless://{U}@a.ex:443?security=tls#Tls"), &format!("vless://{U}@b.ex:443?security=tls#Tls2")]);
        let (sel, auto, _) = select(&c).unwrap();
        std::fs::write(&path, serde_json::to_vec_pretty(&build(&c, &sel, auto)).unwrap()).unwrap();
        check_config(&dir, &path).unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rejected_tags() {
        let e = "xray не принял конфиг: Failed to start: main: failed to load config files: [x.json] > infra/conf: failed to build outbound config with tag p107 > infra/conf: vless without TLS";
        assert_eq!(rejected_tag(e).as_deref(), Some("p107"));
        assert_eq!(rejected_tag("failed to build outbound config with tag o3-dialer > x").as_deref(), Some("o3"));
        assert_eq!(rejected_tag("other error"), None);
        assert_eq!(rejected_reason(e), "infra/conf: vless without TLS");
    }

    /// Сервер, который отверг сам Xray (не наше правило), пропускается в «Авто»
    /// и в проверках: `cargo test rejected_server_skipped -- --ignored`.
    #[test]
    #[ignore]
    fn rejected_server_skipped() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("xray");
        let work = std::env::temp_dir().join("db-xray-reject");
        std::fs::create_dir_all(&work).unwrap();
        let mut c = cfg_with(&[&format!("vless://{U}@a.ex:443?security=tls#A"), &format!("vless://{U}@b.ex:443?security=tls#Bad"), &format!("vless://{U}@c.ex:443?security=tls#C")]);
        c.servers[1].server.outbound["streamSettings"]["network"] = json!("bogus");
        let label = write_checked(&c, &dir, &work.join("xray.json")).unwrap();
        assert!(label.contains('2'), "{label}");
        assert!(unusable(&c.servers[1]).is_some_and(|w| w.contains("bogus")));
        assert!(unusable(&c.servers[0]).is_none() && unusable(&c.servers[2]).is_none());
        // Проверка задержки: тот же сервер другим id — отсеивается на разборе.
        c.servers[1].id = "other".into();
        let all: Vec<&Entry> = c.servers.iter().collect();
        screen(&dir, &work, &all, Dial::default());
        assert!(unusable(&c.servers[1]).is_some());
    }

    /// Xray принимает конфиг с TUN (`run -test` только разбирает его, адаптер не создаётся):
    /// `cargo test tun_config_accepted -- --ignored`.
    #[test]
    #[ignore]
    fn tun_config_accepted() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("xray");
        let mut c = cfg_with(&[&format!("vless://{U}@a.ex:443?type=ws&security=tls&sni=a.ex#A"), &format!("vless://{U}@b.ex:443?security=tls#B")]);
        c.tun = true;
        for ru in [true, false] {
            c.routing.ru_direct = ru;
            let (sel, auto, _) = select(&c).unwrap();
            let path = std::env::temp_dir().join(format!("db-tun-test-{ru}.json"));
            std::fs::write(&path, serde_json::to_vec_pretty(&build(&c, &sel, auto)).unwrap()).unwrap();
            check_config(&dir, &path).unwrap();
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn subs_and_ids() {
        let mut c = Config::default();
        let s1 = parse_link(&format!("vless://{U}@a:1#A")).unwrap();
        let s2 = parse_link(&format!("vless://{U}@b:2#B")).unwrap();
        apply_sub(&mut c, "s", vec![s1.clone(), s2.clone()]);
        assert_eq!(c.servers.len(), 2);
        c.selected = c.servers[1].id.clone();
        apply_sub(&mut c, "s", vec![s2.clone()]);
        assert_eq!(c.servers.len(), 1);
        assert_ne!(c.selected, AUTO, "сервер остался — выбор сохранён");
        apply_sub(&mut c, "s", vec![s1]);
        assert_eq!(c.selected, AUTO);
        let s = Sub { id: "s".into(), name: "n".into(), url: "u".into(), info: SubInfo { update_hours: 12, ..Default::default() }, updated: 0, error: None };
        assert!(sub_due(&s, 13 * 3600));
        assert!(!sub_due(&Sub { updated: 3600, ..s }, 4 * 3600));
        assert_eq!(redact(&format!("x {U} y")), "x <uuid> y");
        // Многобайтовые буквы рядом: срез по 36 байтам попадал внутрь «Э» — паника.
        let ru = "[Warning] tun: не удалось задать метрику интерфейса: Элемент не найден.";
        assert_eq!(redact(ru), ru);
        assert_eq!(redact(&format!("Э{U}Э")), "Э<uuid>Э");
    }

    #[test]
    fn speed_parse() {
        // 2,5 МБ/с за 8 с (время вышло, код 28) → 20 Мбит/с.
        assert_eq!(parse_speed("200 2500000 20000000", 28, 8), Ok(20.0));
        assert_eq!(parse_speed("200 1250000.5 50000000", 0, 8), Ok(10.0));
        assert!(parse_speed("200 1000 8000", 28, 8).is_err(), "слишком мало данных");
        assert!(parse_speed("000 0 0", 28, 8).is_err());
    }

    /// Живая проверка подписки: `XRAY_SUB=<url> cargo test live_xray -- --ignored --nocapture`.
    /// Ссылка — только из переменной окружения: в коде её быть не должно.
    #[test]
    #[ignore]
    fn live_xray() {
        let Ok(url) = std::env::var("XRAY_SUB") else { return };
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("xray");
        let (servers, info, errs) = fetch_sub(&url, None).unwrap();
        println!("servers {} info {info:?} errors {errs:?}", servers.len());
        let mut c = Config { port: 10899, ..Default::default() };
        apply_sub(&mut c, "s", servers);
        let work = std::env::temp_dir().join("digital-bypass-xray-test");
        let entries: Vec<&Entry> = c.servers.iter().collect();
        for p in test(&dir, &work, &entries, 10, Dial::default()).unwrap() {
            let name = &c.servers.iter().find(|e| e.id == p.id).unwrap().server.name;
            println!("{:>6} {name} {}", p.ms.map(|m| format!("{m} ms")).unwrap_or("—".into()), p.error.unwrap_or_default());
        }
        let x = Xray::start(&c, &dir, &work).unwrap();
        println!("{:?}", x.status());
        for u in ["https://www.gstatic.com/generate_204", "https://ya.ru", "https://ifconfig.me/ip"] {
            let o = crate::util::hidden(crate::util::system32("curl.exe")).args(["-s", "-m", "20", "-o", "NUL", "-w", "%{http_code} %{time_total}", "-x", "socks5h://127.0.0.1:10899", u]).output().unwrap();
            println!("{u}: {}", String::from_utf8_lossy(&o.stdout));
        }
        let o = crate::util::hidden(crate::util::system32("curl.exe")).args(["-s", "-m", "20", "-x", "socks5h://127.0.0.1:10899", "https://ifconfig.me/ip"]).output().unwrap();
        println!("exit ip via xray: {}", String::from_utf8_lossy(&o.stdout));
        println!("log: {:?}", x.log().iter().rev().take(5).collect::<Vec<_>>());
    }
}
