//! Проверка объёмом: сколько данных проходит по одному соединению до обрыва.
//! С 2025 года соединения к зарубежным хостингам (Hetzner, OVH, DigitalOcean…)
//! режут или замораживают после ~16–20 КБ — по сети назначения, а не по имени.
//!
//! По одному keep-alive соединению идут HEAD-запросы, каждый со своим заголовком
//! X-Pad по 4000 байт; запоминаем, на каком килобайте соединение умерло. Таймаут
//! ответа — 3×RTT (не меньше 1,5 с): обычная задержка не путается с заморозкой.
//! Идея и порог 12 КБ — из dpi-detector (github.com/Runnin4ik/dpi-detector, MIT).
//!
//! Сертификат не проверяется: важна только передача байт, к хостингам с чужим SNI
//! он заведомо не подходит. Никаких данных пользователя по этим соединениям нет.

use serde::Serialize;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CHUNK: usize = 4000;
const CHUNKS: usize = 10;
/// Обрыв раньше 12 КБ — не похоже на ограничение объёма (обычная ошибка).
const MIN_DETECT_KB: usize = 12;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_READ_TIMEOUT: Duration = Duration::from_secs(5);
const PARALLEL: usize = 8;

const TARGETS_TXT: &str = include_str!("data/volume_targets.txt");
const WHITELIST_TXT: &str = include_str!("data/whitelist_sni.txt");

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Vol {
    /// Все 40 КБ прошли.
    Ok,
    /// После порога соединение сбросили.
    Cut,
    /// После порога — тишина (заморозка).
    Stall,
    /// Оборвалось раньше порога — на ограничение объёма не похоже.
    Early,
    /// TCP не подключился.
    NoTcp,
    /// TLS-рукопожатие не прошло.
    NoTls,
}

#[derive(Debug, Clone, Serialize)]
pub struct Probe {
    pub target: String,
    pub sni: Option<String>,
    pub result: Vol,
    /// Сколько КБ ушло без ответа на последний запрос (для cut/stall/early).
    pub at_kb: Option<u32>,
    pub rtt_ms: Option<u64>,
    pub detail: Option<String>,
}

impl Probe {
    /// Похоже на ограничение объёма.
    pub fn limited(&self) -> bool {
        matches!(self.result, Vol::Cut | Vol::Stall)
    }
}

/// Хостинг/CDN из списка проверки.
#[derive(Debug, Clone, Serialize)]
pub struct Target {
    pub id: String,
    pub provider: String,
    pub asn: String,
    pub addr: String,
}

pub fn targets() -> Vec<Target> {
    TARGETS_TXT
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let mut p = l.split(';');
            Some(Target { id: p.next()?.into(), provider: p.next()?.into(), asn: p.next()?.into(), addr: p.next()?.trim().into() })
        })
        .collect()
}

/// Имена из белых списков (188).
pub fn whitelist() -> Vec<String> {
    crate::sniscan::parse_snis(WHITELIST_TXT)
}

/// Чем закончилась одна ошибка: сброс или тишина.
fn silent(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
}

/// Прочитать заголовки ответа (HEAD — без тела). Ok(true) — сервер просит закрыть.
fn read_head<S: Read>(s: &mut S) -> std::io::Result<bool> {
    let mut buf = Vec::with_capacity(1024);
    let mut b = [0u8; 512];
    loop {
        let n = s.read(&mut b)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&b[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
            return Ok(head.lines().any(|l| l.starts_with("connection:") && l.contains("close")));
        }
        if buf.len() > 64 * 1024 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "too long header"));
        }
    }
}

/// Итог по номеру запроса, на котором соединение умерло.
pub fn judge(i: usize, silent: bool) -> (Vol, Option<u32>) {
    let kb = (i * CHUNK / 1024) as u32;
    if i == 0 {
        return (Vol::Early, Some(0));
    }
    if i < MIN_DETECT_KB * 1024 / CHUNK {
        return (Vol::Early, Some(kb));
    }
    (if silent { Vol::Stall } else { Vol::Cut }, Some(kb))
}

/// Таймаут чтения по измеренному RTT: 3×RTT, от 1,5 до 5 с.
pub fn read_timeout(rtt: Duration) -> Duration {
    (rtt * 3).clamp(Duration::from_millis(1500), MAX_READ_TIMEOUT)
}

/// Проверка одного адреса. `sni` — имя в ClientHello и Host (None — без SNI, Host = адрес).
pub fn probe(addr: SocketAddr, sni: Option<&str>) -> Probe {
    let mk = |result, at_kb, rtt: Option<Duration>, detail: Option<String>| Probe {
        target: addr.to_string(),
        sni: sni.map(str::to_string),
        result,
        at_kb,
        rtt_ms: rtt.map(|d| d.as_millis() as u64),
        detail,
    };
    let tcp = match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return mk(Vol::NoTcp, None, None, Some(e.to_string())),
    };
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(MAX_READ_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(MAX_READ_TIMEOUT));
    let name = sni.map(str::to_string).unwrap_or_else(|| addr.ip().to_string());
    let server = match rustls::pki_types::ServerName::try_from(name.clone()) {
        Ok(n) => n,
        Err(e) => return mk(Vol::NoTls, None, None, Some(e.to_string())),
    };
    let conn = match rustls::ClientConnection::new(crate::doh::tls_config_insecure(), server) {
        Ok(c) => c,
        Err(e) => return mk(Vol::NoTls, None, None, Some(e.to_string())),
    };
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        if let Err(e) = tls.conn.complete_io(&mut tls.sock) {
            return mk(Vol::NoTls, None, None, Some(e.to_string()));
        }
    }
    let pad: String = "abcdefghijklmnopqrstuvwxyz0123456789".chars().cycle().take(CHUNK).collect();
    let mut rtts: Vec<Duration> = Vec::new();
    for i in 0..CHUNKS {
        let extra = if i == 0 { String::new() } else { format!("X-Pad: {pad}\r\n") };
        let req = format!("HEAD / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n{extra}Connection: keep-alive\r\n\r\n");
        let t0 = Instant::now();
        let r = tls.write_all(req.as_bytes()).and_then(|_| tls.flush()).and_then(|_| read_head(&mut tls));
        let rtt = rtts.iter().max().copied();
        match r {
            Ok(close) => {
                if rtts.len() < 2 {
                    rtts.push(t0.elapsed());
                    if rtts.len() == 2 {
                        let _ = tls.sock.set_read_timeout(Some(read_timeout(*rtts.iter().max().unwrap())));
                    }
                }
                // Сервер сам закрывает соединение — дальше мерить нечего.
                if close && i + 1 < CHUNKS {
                    let kb = ((i + 1) * CHUNK / 1024) as u32;
                    let res = if kb as usize >= MIN_DETECT_KB { Vol::Ok } else { Vol::Early };
                    return mk(res, Some(kb), rtt.or(rtts.first().copied()), Some("server closed (Connection: close)".into()));
                }
            }
            Err(e) => {
                let (res, kb) = judge(i, silent(&e));
                return mk(res, kb, rtt, Some(e.to_string()));
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    mk(Vol::Ok, Some((CHUNKS * CHUNK / 1024) as u32), rtts.iter().max().copied(), None)
}

/// Строка проверки по сети (AS): адрес без SNI и, если он режется, — какое имя из
/// белого списка спасает.
#[derive(Debug, Clone, Serialize)]
pub struct AsRow {
    pub target: Target,
    pub plain: Probe,
    /// Имя из белого списка, с которым объём прошёл (если без SNI резало).
    pub white_pass: Option<String>,
    /// Сколько имён из белого списка пробовали.
    pub white_tried: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsReport {
    pub rows: Vec<AsRow>,
    pub ok: usize,
    pub limited: usize,
    pub rescued: usize,
}

/// Сколько имён из белого списка пробовать на одну сеть.
const WHITE_TRIES: usize = 6;

fn as_row(t: Target, white: &[String]) -> AsRow {
    let addr: SocketAddr = match t.addr.parse() {
        Ok(a) => a,
        Err(_) => {
            let p = Probe { target: t.addr.clone(), sni: None, result: Vol::NoTcp, at_kb: None, rtt_ms: None, detail: Some("bad address".into()) };
            return AsRow { target: t, plain: p, white_pass: None, white_tried: 0 };
        }
    };
    let plain = probe(addr, None);
    let mut white_pass = None;
    let mut white_tried = 0;
    if plain.limited() {
        for sni in white.iter().take(WHITE_TRIES) {
            white_tried += 1;
            let p = probe(addr, Some(sni));
            if p.result == Vol::Ok {
                white_pass = Some(sni.clone());
                break;
            }
            if p.result == Vol::NoTcp {
                break;
            }
        }
    }
    AsRow { target: t, plain, white_pass, white_tried }
}

/// По одному адресу на каждого провайдера (или все, если `all`), параллельно.
pub fn scan_as(all: bool, stop: &std::sync::atomic::AtomicBool) -> AsReport {
    let mut list = targets();
    if !all {
        let mut seen: Vec<String> = Vec::new();
        list.retain(|t| {
            let k = t.provider.clone();
            if seen.contains(&k) {
                false
            } else {
                seen.push(k);
                true
            }
        });
    }
    // Белый список: в случайном порядке у каждого запуска не нужен — берём «самые
    // белые» имена из начала файла (крупные российские сервисы).
    let white = Arc::new(whitelist());
    let list = Arc::new(list);
    let next = Arc::new(AtomicUsize::new(0));
    let out: Arc<Mutex<Vec<Option<AsRow>>>> = Arc::new(Mutex::new(vec![None; list.len()]));
    std::thread::scope(|sc| {
        for _ in 0..PARALLEL.min(list.len()) {
            let (list, next, out, white) = (list.clone(), next.clone(), out.clone(), white.clone());
            sc.spawn(move || loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(t) = list.get(i) else { break };
                let row = as_row(t.clone(), &white);
                out.lock().unwrap()[i] = Some(row);
            });
        }
    });
    let rows: Vec<AsRow> = Arc::try_unwrap(out).map(|m| m.into_inner().unwrap()).unwrap_or_default().into_iter().flatten().collect();
    let ok = rows.iter().filter(|r| r.plain.result == Vol::Ok).count();
    let limited = rows.iter().filter(|r| r.plain.limited()).count();
    let rescued = rows.iter().filter(|r| r.white_pass.is_some()).count();
    AsReport { rows, ok, limited, rescued }
}

/// Проверка своего адреса (например, сервера Xray): без SNI и с каждым из `snis`.
pub fn check_target(target: &str, snis: &[String]) -> Result<Vec<Probe>, String> {
    let addr = crate::sniscan::parse_target(target)?;
    let mut jobs: Vec<Option<String>> = vec![None];
    jobs.extend(snis.iter().take(20).cloned().map(Some));
    let handles: Vec<_> = jobs.into_iter().map(|s| std::thread::spawn(move || probe(addr, s.as_deref()))).collect();
    Ok(handles.into_iter().filter_map(|h| h.join().ok()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_files() {
        let t = targets();
        assert!(t.len() >= 50, "{}", t.len());
        assert!(t.iter().all(|x| x.addr.parse::<SocketAddr>().is_ok() && !x.provider.is_empty()), "bad target line");
        let w = whitelist();
        assert!(w.len() >= 150, "{}", w.len());
        assert!(w.contains(&"vk.com".to_string()));
    }

    #[test]
    fn judging() {
        assert_eq!(judge(0, true), (Vol::Early, Some(0)));
        assert_eq!(judge(2, false), (Vol::Early, Some(7)));
        // С третьего запроса (≈11 КБ) — уже зона ограничения, как в dpi-detector.
        assert_eq!(judge(3, true), (Vol::Stall, Some(11)));
        assert_eq!(judge(5, false), (Vol::Cut, Some(19)));
        assert_eq!(read_timeout(Duration::from_millis(100)), Duration::from_millis(1500));
        assert_eq!(read_timeout(Duration::from_millis(900)), Duration::from_millis(2700));
        assert_eq!(read_timeout(Duration::from_secs(4)), MAX_READ_TIMEOUT);
    }

    #[test]
    fn head_parsing() {
        let mut r: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
        assert!(read_head(&mut r).unwrap());
        let mut r: &[u8] = b"HTTP/1.1 403 Forbidden\r\nServer: x\r\n\r\n";
        assert!(!read_head(&mut r).unwrap());
        let mut r: &[u8] = b"HTTP/1.1 200";
        assert!(read_head(&mut r).is_err());
    }

    /// Сеть: `VOLUME_TARGET=1.2.3.4 cargo test live_volume -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_volume() {
        match std::env::var("VOLUME_TARGET") {
            Ok(t) => println!("{:#?}", check_target(&t, &[]).unwrap()),
            Err(_) => {
                let r = scan_as(false, &std::sync::atomic::AtomicBool::new(false));
                for x in &r.rows {
                    println!("{:<22} {:<16} {:?} {:?} {:?}", x.target.provider, x.target.addr, x.plain.result, x.plain.at_kb, x.white_pass);
                }
                println!("ok {} limited {} rescued {}", r.ok, r.limited, r.rescued);
            }
        }
    }
}
