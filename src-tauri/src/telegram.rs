//! Telegram: локальный MTProto-прокси, который ведёт трафик Telegram Desktop
//! через WebSocket к веб-адресам Telegram (`kws{N}.web.telegram.org`).
//!
//! Порт идеи tg-ws-proxy (Flowseal, MIT): https://github.com/Flowseal/tg-ws-proxy
//!
//! 1. Telegram Desktop подключается к `127.0.0.1:port` с секретом (`dd…`).
//! 2. Первые 64 байта — init obfuscated2: ключ = SHA-256(prekey + secret),
//!    внутри — тег протокола и номер дата-центра.
//! 3. Прокси создаёт свой init (обычная обфускация, без секрета) и открывает
//!    WebSocket через TLS к `kws{dc}.web.telegram.org` по IP веб-фронта
//!    Telegram. Каждый MTProto-пакет уходит отдельным кадром WebSocket.
//! 4. Трафик перешифровывается в обе стороны (AES-256-CTR).
//! 5. Свой Cloudflare Worker (`/apiws?dst=IP&dc=N`): Worker открывает TCP к DC.
//! 6. Если WS-маршрута нет или он не работает — через CF-прокси: домены за
//!    Cloudflare (`kws{dc}.домен`), которые пересылают WebSocket к Telegram.
//! 7. Последний запасной путь — обычное TCP-подключение к DC.
//!
//! TLS к Telegram можно открывать с нарезкой ClientHello — как в прокси-обходчике.
//! Подмена SNI (как в tg-ws-proxy): в ClientHello прямого маршрута уходит
//! другое имя (например, из белого списка), заголовок Host остаётся
//! `kws{dc}.web.telegram.org`. Сертификат проверяется по цепочке без сверки
//! имени — сообщения всё равно защищены собственным шифрованием MTProto.

use aes::cipher::{BlockEncrypt, KeyInit};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SKIP_LEN: usize = 8;
const PREKEY_LEN: usize = 32;
const IV_LEN: usize = 16;
const PROTO_TAG_POS: usize = 56;
const DC_IDX_POS: usize = 60;
const TAG_ABRIDGED: [u8; 4] = [0xef; 4];
const TAG_INTERMEDIATE: [u8; 4] = [0xee; 4];
const TAG_SECURE: [u8; 4] = [0xdd; 4];
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Ожидание TCP-подключения к WS/CF: заблокированный адрес не должен съедать
/// время запасных путей.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Прямые адреса дата-центров (запасной путь по TCP).
pub fn dc_ip(dc: i32, test: bool) -> Option<&'static str> {
    if test {
        return match dc {
            1 => Some("149.154.175.10"),
            2 => Some("149.154.167.40"),
            3 => Some("149.154.175.117"),
            _ => None,
        };
    }
    match dc {
        1 => Some("149.154.175.50"),
        2 => Some("149.154.167.51"),
        3 => Some("149.154.175.100"),
        4 => Some("149.154.167.91"),
        5 => Some("149.154.171.5"),
        203 => Some("91.105.192.100"),
        _ => None,
    }
}

/// Имена WS-эндпоинтов для дата-центра.
pub fn ws_domains(dc: i32, media: bool) -> Vec<String> {
    let dc = if dc == 203 { 2 } else { dc };
    if media {
        vec![format!("kws{dc}-1.web.telegram.org"), format!("kws{dc}.web.telegram.org")]
    } else {
        vec![format!("kws{dc}.web.telegram.org")]
    }
}

// ---------- настройки ----------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub port: u16,
    /// 16 байт в hex. Пусто — сгенерировать.
    pub secret: String,
    /// `dc:ip` — через какой IP веб-фронта ходить к дата-центру по WebSocket.
    pub dc_ip: Vec<String>,
    /// Нарезать ClientHello при TLS к Telegram (против DPI).
    pub fragment: bool,
    /// Запасной путь через CF-прокси (домены за Cloudflare).
    pub cf_proxy: bool,
    /// Свои CF-домены; пусто — встроенный список tg-ws-proxy.
    pub cf_domains: Vec<String>,
    /// Свои Cloudflare Worker'ы (`имя.аккаунт.workers.dev`).
    pub cf_workers: Vec<String>,
    /// Свой Worker — раньше прямого WebSocket: не ждать, пока тот отвалится
    /// по таймауту (5–20 с на каждое соединение к DC из маршрутов).
    pub worker_first: bool,
    /// Подменное имя в TLS для прямого WebSocket (пусто — без подмены).
    /// Сначала пробуется с подменой, затем с настоящим именем.
    pub sni: String,
    /// Включать при запуске приложения.
    pub enabled: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            port: 1443,
            secret: String::new(),
            dc_ip: vec!["2:149.154.167.220".into(), "4:149.154.167.220".into()],
            fragment: true,
            cf_proxy: true,
            cf_domains: Vec::new(),
            cf_workers: Vec::new(),
            worker_first: false,
            sni: String::new(),
            enabled: false,
        }
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("getrandom");
    b
}

pub fn new_secret() -> String {
    random_bytes::<16>().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_secret(s: &str) -> Result<[u8; 16], String> {
    let s = s.trim().trim_start_matches("dd").trim_start_matches("ee");
    let bad = || crate::tr!("секрет — 32 шестнадцатеричных символа", "the secret is 32 hex characters");
    if s.len() != 32 {
        return Err(bad());
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// `2:149.154.167.220` → (2, ip).
pub fn parse_dc_ip(list: &[String]) -> Result<Vec<(i32, IpAddr)>, String> {
    list.iter()
        .map(|e| {
            let (dc, ip) = e.trim().split_once(':').ok_or_else(|| crate::tr!("запись «{e}»: нужно dc:ip", "entry \"{e}\": dc:ip expected"))?;
            let dc: i32 = dc.trim().parse().map_err(|_| crate::tr!("запись «{e}»: номер DC", "entry \"{e}\": DC number"))?;
            let ip: IpAddr = ip.trim().parse().map_err(|_| crate::tr!("запись «{e}»: IP-адрес", "entry \"{e}\": IP address"))?;
            Ok((dc, ip))
        })
        .collect()
}

/// Встроенные CF-домены tg-ws-proxy (зашифрованы сдвигом, как в оригинале,
/// чтобы их не вычищали автоматически). Список может устареть — свои домены
/// задаются в настройках.
const CF_ENCODED: [&str; 20] = [
    "virkgj.com", "vmmzovy.com", "mkuosckvso.com", "zaewayzmplad.com", "twdmbzcm.com", "awzwsldi.com", "clngqrflngqin.com",
    "tjacxbqtj.com", "bxaxtxmrw.com", "dmohrsgmohcrwb.com", "vwbmtmoi.com", "khgrre.com", "ulihssf.com", "tmhqsdqmfpmk.com",
    "xwuwoqbm.com", "orgcnunpj.com", "zhkuldz.com", "zypoljnslxa.com", "efabnxaowuzs.com", "zaftuzsftqdq.com",
];

/// Расшифровка домена: сдвиг назад на число букв, суффикс `.com` → `.co.uk`.
pub fn decode_cf_domain(s: &str) -> String {
    let Some(p) = s.strip_suffix(".com") else { return s.to_string() };
    let n = p.chars().filter(|c| c.is_ascii_alphabetic()).count() as i32;
    let body: String = p
        .chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                let base = if c.is_ascii_lowercase() { b'a' } else { b'A' } as i32;
                (((c as i32 - base - n).rem_euclid(26)) + base) as u8 as char
            } else {
                c
            }
        })
        .collect();
    format!("{body}.co.uk")
}

pub fn default_cf_domains() -> Vec<String> {
    CF_ENCODED.iter().map(|d| decode_cf_domain(d)).collect()
}

pub fn link(host: &str, port: u16, secret: &str) -> String {
    format!("tg://proxy?server={host}&port={port}&secret=dd{secret}")
}

// ---------- AES-256-CTR ----------

/// AES-256 в режиме CTR (счётчик — 128-битное big-endian число, как в OpenSSL).
pub struct AesCtr {
    cipher: aes::Aes256,
    counter: [u8; 16],
    ks: [u8; 16],
    pos: usize,
}

impl AesCtr {
    pub fn new(key: &[u8], iv: &[u8]) -> Self {
        let mut counter = [0u8; 16];
        counter.copy_from_slice(&iv[..16]);
        AesCtr { cipher: aes::Aes256::new_from_slice(&key[..32]).expect("key"), counter, ks: [0; 16], pos: 16 }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                let mut block = aes::Block::from(self.counter);
                self.cipher.encrypt_block(&mut block);
                self.ks.copy_from_slice(&block);
                self.pos = 0;
                for c in self.counter.iter_mut().rev() {
                    *c = c.wrapping_add(1);
                    if *c != 0 {
                        break;
                    }
                }
            }
            *b ^= self.ks[self.pos];
            self.pos += 1;
        }
    }

}

fn sha256(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

// ---------- рукопожатие ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    /// Номер дата-центра (для тестовых — без +10000).
    pub dc: i32,
    pub media: bool,
    pub test: bool,
    pub tag: [u8; 4],
}

/// Разобрать init клиента. Возвращает параметры и расшифровщик потока клиента
/// (уже сдвинутый на 64 байта).
pub fn client_hello(init: &[u8; 64], secret: &[u8; 16]) -> Option<(Hello, AesCtr)> {
    let prekey = &init[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let iv = &init[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
    let mut dec = AesCtr::new(&sha256(prekey, secret), iv);
    let mut plain = *init;
    dec.apply(&mut plain);
    let tag: [u8; 4] = plain[PROTO_TAG_POS..PROTO_TAG_POS + 4].try_into().ok()?;
    if tag != TAG_ABRIDGED && tag != TAG_INTERMEDIATE && tag != TAG_SECURE {
        return None;
    }
    let idx = i16::from_le_bytes([plain[DC_IDX_POS], plain[DC_IDX_POS + 1]]) as i32;
    let mut dc = idx.abs();
    let test = dc >= 10000;
    if test {
        dc -= 10000;
    }
    Some((Hello { dc, media: idx < 0, test, tag }, dec))
}

/// Шифровщик потока к клиенту: ключ из перевёрнутых prekey+iv клиента.
pub fn client_encryptor(init: &[u8; 64], secret: &[u8; 16]) -> AesCtr {
    let mut rev = init[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN].to_vec();
    rev.reverse();
    AesCtr::new(&sha256(&rev[..PREKEY_LEN], secret), &rev[PREKEY_LEN..])
}

/// Случайный init без «зарезервированных» начал (как у официальных клиентов).
pub fn random_init() -> [u8; 64] {
    loop {
        let r = random_bytes::<64>();
        let bad_start = [b"HEAD", b"POST", b"GET ", &[0xee; 4], &[0xdd; 4], &[0x16, 3, 1, 2], b"OPTI"]
            .iter()
            .any(|s| r[..4] == s[..]);
        if r[0] == 0xef || bad_start || r[4..8] == [0, 0, 0, 0] {
            continue;
        }
        return r;
    }
}

/// Init к Telegram (без секрета) с тегом и номером DC; шифровщики в обе стороны.
pub fn relay_init(tag: [u8; 4], dc_idx: i16) -> ([u8; 64], AesCtr, AesCtr) {
    let mut init = random_init();
    let key = init[SKIP_LEN..SKIP_LEN + PREKEY_LEN].to_vec();
    let iv = init[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN].to_vec();
    let mut enc = AesCtr::new(&key, &iv);
    let mut tail = [0u8; 8];
    tail[..4].copy_from_slice(&tag);
    tail[4..6].copy_from_slice(&dc_idx.to_le_bytes());
    tail[6..].copy_from_slice(&random_bytes::<2>());
    init[PROTO_TAG_POS..].copy_from_slice(&tail);
    let mut enc_full = init;
    enc.apply(&mut enc_full);
    // Первые 56 байт уходят как есть, последние 8 — зашифрованными.
    init[PROTO_TAG_POS..].copy_from_slice(&enc_full[PROTO_TAG_POS..]);
    let mut rev = init[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN].to_vec();
    // Расшифровщик ответа строится из исходных (не зашифрованных) байт 8..56 — они не менялись.
    rev.reverse();
    let dec = AesCtr::new(&rev[..PREKEY_LEN], &rev[PREKEY_LEN..]);
    (init, enc, dec)
}

// ---------- свой Worker и zapret2 ----------

/// Адреса своих Worker'ов, к которым подключается прокси (DoH, как в работе, и
/// системный DNS): для фильтра zapret2.
pub fn worker_targets(cfg: &Config) -> Vec<(String, u16)> {
    use std::net::ToSocketAddrs;
    let r = crate::doh::CachedResolver::public(false);
    let mut v: Vec<(String, u16)> = Vec::new();
    for h in cfg.cf_workers.iter().filter_map(|d| crate::proxy::normalize_domain(d)) {
        let mut ips: Vec<IpAddr> = r.resolve(&h).unwrap_or_default();
        ips.extend((h.as_str(), 443).to_socket_addrs().map(|i| i.map(|a| a.ip()).collect::<Vec<_>>()).unwrap_or_default());
        for ip in ips.into_iter().filter(|i| i.is_ipv4()) {
            let t = (ip.to_string(), 443);
            if !v.contains(&t) {
                v.push(t);
            }
        }
    }
    v
}

/// Три открытых req_pq подряд через Worker, затем загрузка 256 КБ: задержки
/// ответов, четвёртый элемент — загрузка прошла. Провайдер может пропустить
/// первый обмен и заморозить соединение — тогда ответ один; может рвать на
/// крупном пакете — тогда ответов три, без четвёртого.
pub fn worker_answers(ip: IpAddr, host: &str) -> Option<Vec<u64>> {
    let (ws, mut buf) = Ws::connect(SocketAddr::new(ip, 443), host, "/apiws?dst=149.154.167.51&dc=2", false).ok()?;
    ws.tls.raw.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    ws.send(&[0xef]).ok()?;
    let mut out = Vec::new();
    for k in 0..3u64 {
        let p = req_pq_packet(k);
        let t = std::time::Instant::now();
        if ws.send(&p).is_err() {
            break;
        }
        let got = loop {
            if let Some((_, op, _, used)) = ws_parse(&buf) {
                buf.drain(..used);
                if op == 2 {
                    break true;
                }
                continue;
            }
            if !ws.tls.recv(&mut buf).is_ok_and(|n| n > 0) {
                break false;
            }
        };
        if !got {
            break;
        }
        out.push(t.elapsed().as_millis() as u64);
    }
    // Короткий обмен прошёл — теперь загрузка, как у фото: провайдер может рвать
    // соединение на первом крупном пакете (issue #4), и тогда стратегия нужна,
    // хотя три запроса проходят и без неё.
    if out.len() == 3 && upload_survives(ws, buf) {
        out.push(out[2]);
    }
    Some(out)
}

/// Объём загрузки в проверке: 256 КБ сообщениями по 16 КБ, как у своего Worker'а.
/// Проверок на адрес: три запроса и загрузка.
const PROBE_STEPS: usize = 4;

const UPLOAD_PROBE: usize = 256 * 1024;

/// Поток req_pq объёмом `UPLOAD_PROBE`: отвечает ли дата-центр после того, как
/// всё ушло. Замороженное или разорванное соединение ответов больше не даёт.
fn upload_survives(ws: Ws, buf: Vec<u8>) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    let ws = ws.into_stream();
    let t0 = std::time::Instant::now();
    // Время последнего ответа от t0, мс (0 — не было).
    let last = Arc::new(AtomicU64::new(0));
    let (tls, l2) = (ws.tls.clone(), last.clone());
    let _ = ws.tls.raw.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = ws.tls.raw.set_write_timeout(Some(Duration::from_secs(5)));
    let reader = std::thread::spawn(move || {
        let mut buf = buf;
        loop {
            while let Some((_, op, _, used)) = ws_parse(&buf) {
                buf.drain(..used);
                if op == 2 {
                    l2.store(t0.elapsed().as_millis() as u64 + 1, Ordering::SeqCst);
                }
            }
            if !tls.recv(&mut buf).is_ok_and(|n| n > 0) {
                break;
            }
        }
    });
    let mut k = 3u64;
    let mut batch = Vec::with_capacity(16 * 1024 + 64);
    let mut sent = 0;
    let ok = loop {
        if sent >= UPLOAD_PROBE {
            break true;
        }
        batch.clear();
        while batch.len() < 16 * 1024 {
            batch.extend_from_slice(&req_pq_packet(k));
            k += 1;
        }
        if ws.send(&batch).is_err() {
            break false;
        }
        sent += batch.len();
        std::thread::sleep(Duration::from_millis(50));
    };
    let done = t0.elapsed().as_millis() as u64;
    // Ответ, пришедший после конца загрузки, — соединение живо.
    let mut alive = false;
    if ok {
        let _ = ws.send(&req_pq_packet(k));
        let wait = std::time::Instant::now();
        while wait.elapsed() < Duration::from_secs(5) {
            if last.load(Ordering::SeqCst) > done {
                alive = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    ws.tls.shutdown();
    let _ = reader.join();
    alive
}

/// Открытый req_pq_multi в abridged (номер k — для msg_id).
fn req_pq_packet(k: u64) -> Vec<u8> {
    let mut body = vec![0u8; 8];
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    body.extend_from_slice(&((now << 32) | (4 + 4 * k)).to_le_bytes());
    body.extend_from_slice(&20u32.to_le_bytes());
    body.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
    body.extend_from_slice(&random_bytes::<16>());
    let mut p = vec![(body.len() / 4) as u8];
    p.extend_from_slice(&body);
    p
}

/// Проверка для подбора стратегии: первый свой Worker, до двух его адресов
/// (как у прокси), по три запроса и загрузке. (задержки ответивших, всего проверок).
pub fn worker_probe(cfg: &Config) -> (Vec<u64>, usize) {
    let Some((host, ips)) = probe_ips(cfg) else { return (vec![], 0) };
    let mut ms = Vec::new();
    for ip in &ips {
        ms.extend(worker_answers(*ip, &host).unwrap_or_default());
    }
    (ms, ips.len() * PROBE_STEPS)
}

/// Сколько запросов в `worker_probe` (без самих запросов).
pub fn worker_probe_total(cfg: &Config) -> usize {
    probe_ips(cfg).map_or(0, |(_, ips)| ips.len() * PROBE_STEPS)
}

fn probe_ips(cfg: &Config) -> Option<(String, Vec<IpAddr>)> {
    let host = cfg.cf_workers.iter().find_map(|d| crate::proxy::normalize_domain(d))?;
    let ips: Vec<IpAddr> = crate::doh::CachedResolver::public(false).resolve(&host).unwrap_or_default().into_iter().filter(|i| i.is_ipv4()).take(2).collect();
    Some((host, ips))
}

// ---------- журнал соединений ----------

static JOURNAL: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

/// Куда писать журнал соединений (одна строка на соединение). Файл больше 1 МБ
/// начинается заново.
pub fn set_journal(path: std::path::PathBuf) {
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 1 << 20) {
        let _ = std::fs::remove_file(&path);
    }
    *JOURNAL.lock().unwrap() = Some(path);
}

fn journal(line: &str) {
    let Some(path) = JOURNAL.lock().unwrap().clone() else { return };
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{ts} {line}");
    }
}

// ---------- заморозка своего Worker'а ----------

/// Кого звать, когда соединения через свой Worker раз за разом замирают
/// (провайдер морозит workers.dev — помогает «telegram через zapret2»).
static ON_WORKER_FREEZE: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>> = std::sync::OnceLock::new();

pub fn on_worker_freeze(f: impl Fn() + Send + Sync + 'static) {
    let _ = ON_WORKER_FREEZE.set(Box::new(f));
}

/// Сколько замерших соединений за `FREEZE_WINDOW` — повод сказать.
const FREEZE_COUNT: usize = 3;
const FREEZE_WINDOW: Duration = Duration::from_secs(180);
/// Тишина после последнего ответа, при которой соединение считается замершим.
const FREEZE_SILENCE_MS: u64 = 8000;

/// Итог соединения через Worker для распознавания заморозки (мс от начала).
struct WsEnd<'a> {
    total_ms: u64,
    up_packets: u64,
    /// Последний ответ Telegram (0 — не было).
    last_down_ms: u64,
    /// Последний пакет клиента.
    last_up_ms: u64,
    down_end: &'a str,
}

/// Замерло: клиент слал после последнего ответа, ответов не было `FREEZE_SILENCE_MS`
/// до самого конца, а закончилось не чистым закрытием со стороны Worker'а.
/// Так выглядит и заморозка после первого обмена, и обрыв на загрузке медиа.
fn frozen(e: &WsEnd) -> bool {
    e.up_packets >= 2
        && e.last_up_ms > e.last_down_ms
        && e.total_ms.saturating_sub(e.last_down_ms) >= FREEZE_SILENCE_MS
        && !(e.down_end == "ws eof" || e.down_end.starts_with("ws close"))
}

// ---------- разбиение на пакеты MTProto ----------

/// Режет поток на транспортные пакеты MTProto (abridged / intermediate),
/// чтобы каждый ушёл отдельным кадром WebSocket. Длина читается из открытого
/// текста, режется зашифрованный поток — смещения у них совпадают.
pub struct Splitter {
    tag: [u8; 4],
    cipher: Vec<u8>,
    plain: Vec<u8>,
    disabled: bool,
}

impl Splitter {
    pub fn new(tag: [u8; 4]) -> Self {
        Splitter { tag, cipher: Vec::new(), plain: Vec::new(), disabled: false }
    }

    fn next_len(&self, off: usize) -> Option<usize> {
        let avail = self.plain.len() - off;
        if avail == 0 {
            return None;
        }
        let (hdr, payload) = if self.tag == TAG_ABRIDGED {
            let first = self.plain[off];
            if first == 0x7f || first == 0xff {
                if avail < 4 {
                    return None;
                }
                (4, u32::from_le_bytes([self.plain[off + 1], self.plain[off + 2], self.plain[off + 3], 0]) as usize * 4)
            } else {
                (1, (first & 0x7f) as usize * 4)
            }
        } else {
            if avail < 4 {
                return None;
            }
            (4, (u32::from_le_bytes(self.plain[off..off + 4].try_into().unwrap()) & 0x7fff_ffff) as usize)
        };
        if payload == 0 {
            return Some(0);
        }
        (avail >= hdr + payload).then_some(hdr + payload)
    }

    pub fn split(&mut self, cipher: &[u8], plain: &[u8]) -> Vec<Vec<u8>> {
        if self.disabled {
            return vec![cipher.to_vec()];
        }
        self.cipher.extend_from_slice(cipher);
        self.plain.extend_from_slice(plain);
        let mut out = Vec::new();
        let mut off = 0;
        while let Some(n) = self.next_len(off) {
            if n == 0 {
                // Непонятный формат — дальше без разбиения.
                out.push(self.cipher[off..].to_vec());
                off = self.cipher.len();
                self.disabled = true;
                break;
            }
            out.push(self.cipher[off..off + n].to_vec());
            off += n;
        }
        self.cipher.drain(..off);
        self.plain.drain(..off);
        out
    }

    pub fn flush(&mut self) -> Option<Vec<u8>> {
        self.plain.clear();
        (!self.cipher.is_empty()).then(|| std::mem::take(&mut self.cipher))
    }
}

// ---------- TLS, который можно читать и писать из разных потоков ----------

/// rustls-соединение: один поток читает, другой пишет. Блокирующее чтение
/// сокета идёт без блокировки, обработка TLS — под мьютексом.
pub struct TlsDuplex {
    conn: Mutex<(rustls::ClientConnection, TcpStream)>,
    rd: Mutex<TcpStream>,
    raw: TcpStream,
    watch: Arc<SendWatch>,
}

/// Сколько запись может стоять без единого отправленного байта. Таймаут записи
/// на сокете не годится (после него Windows считает сокет неисправным, issue #4),
/// а без предела «замороженное» соединение держит `send` — и мьютекс TLS, из-за
/// которого стоит и чтение, — вечно: два потока и сокет на каждое такое соединение.
const SEND_STALL: Duration = Duration::from_secs(60);

/// Состояние записи для сторожа: идёт ли запись и когда ушёл последний кусок.
struct SendWatch {
    raw: TcpStream,
    busy: AtomicBool,
    /// Миллисекунды от старта сторожа.
    last: AtomicU64,
}

fn watch_clock() -> u64 {
    static T0: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    T0.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64
}

/// Один поток на всё приложение: раз в 5 с рвёт соединения, запись в которые
/// стоит дольше `SEND_STALL`. Тогда `send` получает ошибку, и пересылка закрывается.
fn watch_send(w: &Arc<SendWatch>) {
    static LIST: std::sync::OnceLock<Mutex<Vec<std::sync::Weak<SendWatch>>>> = std::sync::OnceLock::new();
    let list = LIST.get_or_init(|| {
        std::thread::spawn(|| loop {
            std::thread::sleep(Duration::from_secs(5));
            let now = watch_clock();
            let mut l = LIST.get().unwrap().lock().unwrap();
            l.retain(|x| x.strong_count() > 0);
            for w in l.iter().filter_map(|x| x.upgrade()) {
                if w.busy.load(Ordering::SeqCst) && now.saturating_sub(w.last.load(Ordering::SeqCst)) > SEND_STALL.as_millis() as u64 {
                    let _ = w.raw.shutdown(Shutdown::Both);
                }
            }
        });
        Mutex::new(Vec::new())
    });
    list.lock().unwrap().push(Arc::downgrade(w));
}

/// TCP keepalive: мёртвый пир (пропал Wi-Fi, NAT забыл соединение) обнаружится
/// примерно за минуту, а не будет держать потоки и сокеты вечно.
pub fn keepalive(s: &TcpStream) {
    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(30)).with_interval(Duration::from_secs(10));
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&ka);
}

impl TlsDuplex {
    /// Обычное подключение (для тестов; в работе — через `connect_as`).
    #[cfg(test)]
    pub fn connect(addr: SocketAddr, sni: &str, fragment: bool) -> std::io::Result<Self> {
        Self::connect_as(addr, sni, None, fragment)
    }

    /// `sni_override` — подменное имя в ClientHello (сертификат тогда
    /// проверяется по цепочке и по настоящему имени `sni`).
    pub fn connect_as(addr: SocketAddr, sni: &str, sni_override: Option<&str>, fragment: bool) -> std::io::Result<Self> {
        let tcp = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
        tcp.set_nodelay(true)?;
        keepalive(&tcp);
        tcp.set_read_timeout(Some(IO_TIMEOUT))?;
        tcp.set_write_timeout(Some(IO_TIMEOUT))?;
        let name = rustls::pki_types::ServerName::try_from(sni_override.unwrap_or(sni).to_string())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let config = if sni_override.is_some() { crate::doh::tls_config_any_name(sni)? } else { crate::doh::tls_config() };
        let mut conn = rustls::ClientConnection::new(config, name).map_err(std::io::Error::other)?;
        let mut io = crate::diag::Fragmenting { inner: tcp.try_clone()?, first: fragment, disorder: false, got: 0 };
        while conn.is_handshaking() {
            conn.complete_io(&mut io)?;
        }
        // Таймаут записи нужен только на рукопожатие. На медленном канале запись
        // крупного пакета может стоять дольше 10 с, а после таймаута сокет
        // Windows считается неисправным — загрузка медиа обрывалась (issue #4).
        // Зависшую запись дальше ловит сторож (`SEND_STALL`). Таймаут чтения
        // снимает вызывающий, когда закончит своё рукопожатие (`ready`): иначе
        // «замороженное» после TLS соединение ждёт ответа WebSocket вечно.
        tcp.set_write_timeout(None)?;
        let watch = Arc::new(SendWatch { raw: tcp.try_clone()?, busy: AtomicBool::new(false), last: AtomicU64::new(0) });
        watch_send(&watch);
        Ok(TlsDuplex { conn: Mutex::new((conn, tcp.try_clone()?)), rd: Mutex::new(tcp.try_clone()?), raw: tcp, watch })
    }

    /// Рукопожатие поверх TLS закончено: дальше чтение без таймаута.
    pub fn ready(&self) -> std::io::Result<()> {
        self.raw.set_read_timeout(None)
    }

    pub fn send(&self, data: &[u8]) -> std::io::Result<()> {
        let mut g = self.conn.lock().unwrap();
        let (c, w) = &mut *g;
        c.writer().write_all(data)?;
        self.watch.last.store(watch_clock(), Ordering::SeqCst);
        self.watch.busy.store(true, Ordering::SeqCst);
        let r = (|| {
            while c.wants_write() {
                c.write_tls(w)?;
                self.watch.last.store(watch_clock(), Ordering::SeqCst);
            }
            Ok(())
        })();
        self.watch.busy.store(false, Ordering::SeqCst);
        r
    }

    /// Дочитать расшифрованные данные в `out`. 0 — соединение закрыто.
    pub fn recv(&self, out: &mut Vec<u8>) -> std::io::Result<usize> {
        let mut buf = [0u8; 16 * 1024];
        loop {
            {
                let mut g = self.conn.lock().unwrap();
                let (c, _) = &mut *g;
                match c.reader().read(&mut buf) {
                    Ok(0) => return Ok(0),
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        return Ok(n);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            let n = self.rd.lock().unwrap().read(&mut buf)?;
            if n == 0 {
                return Ok(0);
            }
            let mut g = self.conn.lock().unwrap();
            let (c, w) = &mut *g;
            let mut slice = &buf[..n];
            while !slice.is_empty() {
                c.read_tls(&mut slice)?;
                c.process_new_packets().map_err(std::io::Error::other)?;
                // Освобождаем буфер расшифрованного, иначе read_tls откажется читать дальше.
                let mut tmp = [0u8; 16 * 1024];
                loop {
                    match c.reader().read(&mut tmp) {
                        Ok(0) => break,
                        Ok(k) => out.extend_from_slice(&tmp[..k]),
                        Err(_) => break,
                    }
                }
            }
            while c.wants_write() {
                c.write_tls(w)?;
            }
            if !out.is_empty() {
                return Ok(out.len());
            }
        }
    }

    pub fn shutdown(&self) {
        let _ = self.raw.shutdown(Shutdown::Both);
    }
}

// ---------- WebSocket (клиент) ----------

pub fn ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    ws_frame_part(true, opcode, payload)
}

/// Наибольший кадр WebSocket, который уходит одним куском (issue #4).
const WS_CHUNK: usize = 16 * 1024;

/// Кадр с явным FIN: сообщение из нескольких кадров — первый с `opcode`,
/// остальные продолжения (0x0), FIN только у последнего.
fn ws_frame_part(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![if fin { 0x80 } else { 0 } | opcode];
    let n = payload.len();
    if n < 126 {
        f.push(0x80 | n as u8);
    } else if n < 65536 {
        f.push(0x80 | 126);
        f.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        f.push(0x80 | 127);
        f.extend_from_slice(&(n as u64).to_be_bytes());
    }
    let mask = random_bytes::<4>();
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    f
}

/// Двоичное сообщение кадрами не больше `WS_CHUNK`. Границы сообщения (для
/// Telegram — пакета MTProto) сохраняются, но запись не держит TLS и сокет
/// на сотни килобайт: между кадрами встречный поток успевает читать ответы.
pub fn ws_message_frames(payload: &[u8]) -> Vec<Vec<u8>> {
    if payload.len() <= WS_CHUNK {
        return vec![ws_frame(0x2, payload)];
    }
    let n = payload.len().div_ceil(WS_CHUNK);
    payload.chunks(WS_CHUNK).enumerate().map(|(i, c)| ws_frame_part(i + 1 == n, if i == 0 { 0x2 } else { 0x0 }, c)).collect()
}

/// Кадр из буфера: (fin, opcode, payload, длина кадра) или None, если мало данных.
pub fn ws_parse(buf: &[u8]) -> Option<(bool, u8, Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let fin = buf[0] & 0x80 != 0;
    let op = buf[0] & 0x0f;
    let masked = buf[1] & 0x80 != 0;
    let mut len = (buf[1] & 0x7f) as usize;
    let mut i = 2;
    if len == 126 {
        len = u16::from_be_bytes(buf.get(2..4)?.try_into().ok()?) as usize;
        i = 4;
    } else if len == 127 {
        len = u64::from_be_bytes(buf.get(2..10)?.try_into().ok()?) as usize;
        i = 10;
    }
    let mask = if masked {
        let m: [u8; 4] = buf.get(i..i + 4)?.try_into().ok()?;
        i += 4;
        Some(m)
    } else {
        None
    };
    let body = buf.get(i..i + len)?;
    let payload = match mask {
        Some(m) => body.iter().enumerate().map(|(k, b)| b ^ m[k % 4]).collect(),
        None => body.to_vec(),
    };
    Some((fin, op, payload, i + len))
}

pub struct Ws {
    tls: Arc<TlsDuplex>,
    /// Поток байт (свой Worker пишет в TCP): крупный пакет — отдельными
    /// сообщениями до 16 КБ. Cloudflare собирает кадры-продолжения в одно
    /// сообщение, и запись в TCP-сокет Worker'а 64 КБ и больше рвёт
    /// соединение — медиа не уходили.
    stream: bool,
}

impl Ws {
    /// WebSocket `wss://domain/path` через IP `addr` (SNI и Host — domain).
    pub fn connect(addr: SocketAddr, domain: &str, path: &str, fragment: bool) -> std::io::Result<(Ws, Vec<u8>)> {
        Self::connect_as(addr, domain, None, path, fragment)
    }

    /// Как `connect`, но в TLS — подменное имя `sni`, в Host — настоящее.
    pub fn connect_as(addr: SocketAddr, domain: &str, sni: Option<&str>, path: &str, fragment: bool) -> std::io::Result<(Ws, Vec<u8>)> {
        let tls = TlsDuplex::connect_as(addr, domain, sni, fragment)?;
        let key = random_bytes::<16>();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {domain}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n",
            b64(&key)
        );
        tls.send(req.as_bytes())?;
        let mut buf = Vec::new();
        let end = loop {
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            if buf.len() > 16 * 1024 || tls.recv(&mut buf)? == 0 {
                return Err(std::io::Error::other("websocket: no handshake response"));
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_string();
        let status = head.split_whitespace().nth(1).unwrap_or("");
        if status != "101" {
            return Err(std::io::Error::other(format!("websocket: HTTP {status}")));
        }
        tls.ready()?;
        // Байты после заголовков — уже кадры.
        Ok((Ws { tls: Arc::new(tls), stream: false }, buf[end..].to_vec()))
    }

    /// Режим потока байт — для своего Worker'а (см. `stream`).
    pub fn into_stream(mut self) -> Self {
        self.stream = true;
        self
    }

    pub fn send(&self, payload: &[u8]) -> std::io::Result<()> {
        if self.stream {
            for c in payload.chunks(WS_CHUNK) {
                self.tls.send(&ws_frame(0x2, c))?;
            }
            return Ok(());
        }
        // Крупный пакет (загрузка файла — до 512 КБ) — частями, issue #4.
        for f in ws_message_frames(payload) {
            self.tls.send(&f)?;
        }
        Ok(())
    }
}

/// Простая пересылка: байты клиента ↔ двоичные кадры WebSocket (туннель через
/// свой Worker в прокси-обходчике). `early` — байты после заголовков ответа
/// WebSocket, `first` — то, что клиент уже прислал.
pub fn ws_pipe(client: TcpStream, ws: Ws, early: Vec<u8>, first: Vec<u8>) -> std::io::Result<()> {
    client.set_read_timeout(None)?;
    keepalive(&client);
    if !first.is_empty() {
        ws.send(&first)?;
    }
    let tls = ws.tls.clone();
    let mut cw = client.try_clone()?;
    let down = std::thread::spawn(move || {
        let mut buf = early;
        loop {
            while let Some((_, op, payload, used)) = ws_parse(&buf) {
                buf.drain(..used);
                match op {
                    0 | 1 | 2 => {
                        if cw.write_all(&payload).is_err() {
                            return;
                        }
                    }
                    8 => {
                        let _ = cw.shutdown(Shutdown::Write);
                        return;
                    }
                    9 => {
                        let _ = tls.send(&ws_frame(0xA, &payload));
                    }
                    _ => {}
                }
            }
            match tls.recv(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = cw.shutdown(Shutdown::Write);
                    return;
                }
                Ok(_) => {}
            }
        }
    });
    let mut cr = client;
    let mut b = [0u8; 16 * 1024];
    loop {
        match cr.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if ws.send(&b[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = ws.tls.send(&ws_frame(0x8, &[]));
    ws.tls.shutdown();
    let _ = down.join();
    Ok(())
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

// ---------- сервер ----------

#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub running: bool,
    pub active: u64,
    pub total: u64,
    pub ws: u64,
    pub cf: u64,
    pub worker: u64,
    /// Из прямых WS — сколько установлено с подменой SNI.
    pub fronted: u64,
    pub tcp: u64,
    pub bad: u64,
    pub failed: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub last_error: Option<String>,
}

struct Shared {
    secret: [u8; 16],
    routes: Vec<(i32, IpAddr)>,
    fragment: bool,
    cf_domains: Vec<String>,
    cf_workers: Vec<String>,
    worker_first: bool,
    worker: AtomicU64,
    sni: Option<String>,
    fronted: AtomicU64,
    /// DC → CF-домен, который сработал в прошлый раз.
    cf_last: Mutex<std::collections::HashMap<i32, String>>,
    /// DC → до какого момента не пробовать прямой WS (он не отвечал).
    ws_down: Mutex<std::collections::HashMap<i32, std::time::Instant>>,
    resolver: crate::doh::CachedResolver,
    cf: AtomicU64,
    stop: AtomicBool,
    active: AtomicU64,
    total: AtomicU64,
    ws: AtomicU64,
    tcp: AtomicU64,
    bad: AtomicU64,
    failed: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
    last_error: Mutex<Option<String>>,
    /// Когда замирали соединения через свой Worker (за последние `FREEZE_WINDOW`).
    freezes: Mutex<Vec<std::time::Instant>>,
    /// Уже сказали про заморозку — до перезапуска прокси больше не говорим.
    freeze_told: AtomicBool,
}

impl Shared {
    /// Соединение через свой Worker замерло: набралось `FREEZE_COUNT` — сказать.
    fn note_freeze(&self) {
        let now = std::time::Instant::now();
        let mut f = self.freezes.lock().unwrap();
        f.retain(|t| now.duration_since(*t) < FREEZE_WINDOW);
        f.push(now);
        if f.len() >= FREEZE_COUNT && !self.freeze_told.swap(true, Ordering::SeqCst) {
            journal("worker: connections keep freezing — zapret2 for Telegram may help");
            if let Some(cb) = ON_WORKER_FREEZE.get() {
                cb();
            }
        }
    }

    fn handle(&self, mut client: TcpStream) -> std::io::Result<()> {
        client.set_nodelay(true)?;
        client.set_read_timeout(Some(IO_TIMEOUT))?;
        let mut init = [0u8; 64];
        client.read_exact(&mut init)?;
        let Some((hello, clt_dec)) = client_hello(&init, &self.secret) else {
            self.bad.fetch_add(1, Ordering::Relaxed);
            return Err(std::io::Error::other(crate::tr!("неверный секрет или протокол", "wrong secret or protocol")));
        };
        client.set_read_timeout(None)?;
        let clt_enc = client_encryptor(&init, &self.secret);
        let dc_idx = (if hello.test { hello.dc + 10000 } else { hello.dc }) as i16 * if hello.media { -1 } else { 1 };
        let (rinit, tg_enc, tg_dec) = relay_init(hello.tag, dc_idx);
        let t0 = std::time::Instant::now();
        let label = |path: &str| format!("dc {dc_idx} tag {:02x} {path} connect {} ms", hello.tag[0], t0.elapsed().as_millis());

        let use_worker = !self.cf_workers.is_empty() && !hello.test;
        // 0. Свой Worker первым, если так настроено.
        if use_worker && self.worker_first {
            if let Some((ws, early)) = self.worker_connect(hello.dc) {
                ws.send(&rinit)?;
                self.worker.fetch_add(1, Ordering::Relaxed);
                return self.bridge_ws(client, ws, early, hello.tag, clt_dec, clt_enc, tg_enc, tg_dec, label("worker"), true);
            }
        }
        // 1. WebSocket к веб-фронту Telegram, если для этого DC есть маршрут
        //    и он недавно не отказывал.
        let ws_ok = self.ws_down.lock().unwrap().get(&hello.dc).is_none_or(|t| *t < std::time::Instant::now());
        if let Some((_, ip)) = self.routes.iter().find(|(d, _)| *d == hello.dc).filter(|_| ws_ok) {
            let path = if hello.test { "/apiws_test" } else { "/apiws" };
            // С подменой SNI (если задана) — первой, затем с настоящим именем.
            let snis: Vec<Option<&str>> = match self.sni.as_deref() {
                Some(s) => vec![Some(s), None],
                None => vec![None],
            };
            for domain in ws_domains(hello.dc, hello.media) {
                for sni in &snis {
                    match Ws::connect_as(SocketAddr::new(*ip, 443), &domain, *sni, path, self.fragment) {
                        Ok((ws, early)) => {
                            ws.send(&rinit)?;
                            self.ws.fetch_add(1, Ordering::Relaxed);
                            if sni.is_some() {
                                self.fronted.fetch_add(1, Ordering::Relaxed);
                            }
                            return self.bridge_ws(client, ws, early, hello.tag, clt_dec, clt_enc, tg_enc, tg_dec, label(&format!("ws {domain}")), false);
                        }
                        Err(e) => {
                            let via = sni.map(|s| format!(" (SNI {s})")).unwrap_or_default();
                            *self.last_error.lock().unwrap() = Some(format!("DC{} {domain}{via}: {e}", hello.dc));
                        }
                    }
                }
            }
            // Не отвечает — минуту не тратим на него время.
            self.ws_down.lock().unwrap().insert(hello.dc, std::time::Instant::now() + Duration::from_secs(60));
        }
        // 2. Свой Cloudflare Worker: он сам открывает TCP к дата-центру.
        if use_worker && !self.worker_first {
            if let Some((ws, early)) = self.worker_connect(hello.dc) {
                ws.send(&rinit)?;
                self.worker.fetch_add(1, Ordering::Relaxed);
                return self.bridge_ws(client, ws, early, hello.tag, clt_dec, clt_enc, tg_enc, tg_dec, label("worker"), true);
            }
        }
        // 3. CF-прокси: домены за Cloudflare пересылают WebSocket к дата-центру.
        if !self.cf_domains.is_empty() && !hello.test {
            if let Some((ws, early)) = self.cf_connect(hello.dc) {
                ws.send(&rinit)?;
                self.cf.fetch_add(1, Ordering::Relaxed);
                return self.bridge_ws(client, ws, early, hello.tag, clt_dec, clt_enc, tg_enc, tg_dec, label("cf"), false);
            }
        }
        // Запасной путь — TCP к дата-центру.
        let ip = dc_ip(hello.dc, hello.test).ok_or_else(|| std::io::Error::other(format!("DC{}: no address", hello.dc)))?;
        let mut up = TcpStream::connect_timeout(&SocketAddr::new(ip.parse().unwrap(), 443), IO_TIMEOUT)?;
        up.set_nodelay(true)?;
        up.write_all(&rinit)?;
        self.tcp.fetch_add(1, Ordering::Relaxed);
        self.bridge_tcp(client, up, clt_dec, clt_enc, tg_enc, tg_dec)
    }

    fn resolve_v4(&self, host: &str) -> Vec<IpAddr> {
        let ips = match self.resolver.resolve(host) {
            Some(v) => v,
            None => {
                use std::net::ToSocketAddrs;
                (host, 443).to_socket_addrs().map(|i| i.map(|a| a.ip()).collect()).unwrap_or_default()
            }
        };
        ips.into_iter().filter(|i| i.is_ipv4()).take(2).collect()
    }

    /// Свой Worker: `wss://worker/apiws?dst=<IP DC>&dc=<N>`.
    fn worker_connect(&self, dc: i32) -> Option<(Ws, Vec<u8>)> {
        let dst = dc_ip(dc, false)?;
        let path = format!("/apiws?dst={dst}&dc={dc}");
        for host in self.cf_workers.iter().take(3) {
            for ip in self.resolve_v4(host) {
                match Ws::connect(SocketAddr::new(ip, 443), host, &path, self.fragment) {
                    Ok((w, early)) => return Some((w.into_stream(), early)),
                    Err(e) => *self.last_error.lock().unwrap() = Some(format!("Worker {host}: {e}")),
                }
            }
        }
        None
    }

    /// Подключиться к `kws{dc}.<домен>` через CF: сначала домен, сработавший
    /// в прошлый раз, затем остальные (до 5 попыток).
    fn cf_connect(&self, dc: i32) -> Option<(Ws, Vec<u8>)> {
        let last = self.cf_last.lock().unwrap().get(&dc).cloned();
        let mut order: Vec<String> = last.iter().cloned().collect();
        let mut rest: Vec<String> = self.cf_domains.iter().filter(|d| Some(*d) != last.as_ref()).cloned().collect();
        // Разные DC — на разные домены: у Cloudflare лимит WS-подключений на домен.
        let shift = (dc as usize + random_bytes::<1>()[0] as usize) % rest.len().max(1);
        rest.rotate_left(shift);
        order.extend(rest);
        let dc_n = if dc == 203 { 2 } else { dc };
        for base in order.into_iter().take(5) {
            let host = format!("kws{dc_n}.{base}");
            for ip in self.resolve_v4(&host) {
                match Ws::connect(SocketAddr::new(ip, 443), &host, "/apiws", self.fragment) {
                    Ok(w) => {
                        self.cf_last.lock().unwrap().insert(dc, base.clone());
                        return Some(w);
                    }
                    Err(e) => *self.last_error.lock().unwrap() = Some(format!("CF {host}: {e}")),
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn bridge_ws(
        &self,
        client: TcpStream,
        ws: Ws,
        early: Vec<u8>,
        tag: [u8; 4],
        mut clt_dec: AesCtr,
        mut clt_enc: AesCtr,
        mut tg_enc: AesCtr,
        mut tg_dec: AesCtr,
        label: String,
        worker: bool,
    ) -> std::io::Result<()> {
        let tls = ws.tls.clone();
        let t0 = std::time::Instant::now();
        let down_n = AtomicU64::new(0);
        let first_down = AtomicU64::new(0);
        // Для распознавания заморозки: последний ответ и последний пакет клиента, мс (+1, 0 — не было).
        let last_down = AtomicU64::new(0);
        let mut last_up = 0u64;
        let mut up_n = 0u64;
        let mut up_packets = 0u64;
        let mut max_packet = 0usize;
        let mut c_w = client.try_clone()?;
        let c_close = client.try_clone()?;
        std::thread::scope(|s| {
            // Telegram → клиент.
            let down = s.spawn(|| -> String {
                let mut buf = early;
                let mut msg: Vec<u8> = Vec::new();
                loop {
                    while let Some((fin, op, payload, used)) = ws_parse(&buf) {
                        buf.drain(..used);
                        match op {
                            0x0 | 0x2 => {
                                msg.extend_from_slice(&payload);
                                if fin {
                                    let mut data = std::mem::take(&mut msg);
                                    tg_dec.apply(&mut data);
                                    clt_enc.apply(&mut data);
                                    self.down.fetch_add(data.len() as u64, Ordering::Relaxed);
                                    if down_n.fetch_add(data.len() as u64, Ordering::Relaxed) == 0 {
                                        first_down.store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
                                    }
                                    last_down.store(t0.elapsed().as_millis() as u64 + 1, Ordering::Relaxed);
                                    if let Err(e) = c_w.write_all(&data) {
                                        return format!("client write: {e}");
                                    }
                                }
                            }
                            0x9 => {
                                let _ = tls.send(&ws_frame(0xA, &payload));
                            }
                            0x8 => return format!("ws close {:02x?}", &payload[..payload.len().min(2)]),
                            0xA => {}
                            op => return format!("ws opcode {op}"),
                        }
                    }
                    match tls.recv(&mut buf) {
                        Ok(0) => return "ws eof".into(),
                        Err(e) => return format!("ws recv: {e}"),
                        Ok(_) => {}
                    }
                }
            });
            // Клиент → Telegram: каждый пакет MTProto — отдельный кадр.
            let mut client = client;
            let mut splitter = Splitter::new(tag);
            let mut buf = vec![0u8; 64 * 1024];
            let up_end = loop {
                let n = match client.read(&mut buf) {
                    Ok(0) => break "client eof".to_string(),
                    Err(e) => break format!("client read: {e}"),
                    Ok(n) => n,
                };
                self.up.fetch_add(n as u64, Ordering::Relaxed);
                up_n += n as u64;
                let mut plain = buf[..n].to_vec();
                clt_dec.apply(&mut plain);
                let mut enc = plain.clone();
                tg_enc.apply(&mut enc);
                let mut failed = None;
                for p in splitter.split(&enc, &plain) {
                    up_packets += 1;
                    max_packet = max_packet.max(p.len());
                    if let Err(e) = ws.send(&p) {
                        failed = Some(format!("ws send: {e}"));
                        break;
                    }
                }
                last_up = t0.elapsed().as_millis() as u64 + 1;
                if let Some(e) = failed {
                    break e;
                }
            };
            if let Some(tail) = splitter.flush() {
                let _ = ws.send(&tail);
            }
            let _ = ws.tls.send(&ws_frame(0x8, &[]));
            ws.tls.shutdown();
            let _ = c_close.shutdown(Shutdown::Both);
            let down_end = down.join().unwrap_or_else(|_| "panic".into());
            let end = WsEnd { total_ms: t0.elapsed().as_millis() as u64 + 1, up_packets, last_down_ms: last_down.load(Ordering::Relaxed), last_up_ms: last_up, down_end: &down_end };
            if worker && frozen(&end) {
                self.note_freeze();
            }
            journal(&format!(
                "{label}: {} ms, up {up_n} B in {up_packets} packets (max {max_packet}), down {} B (first after {} ms), up end: {up_end}, down end: {down_end}",
                t0.elapsed().as_millis(),
                down_n.load(Ordering::Relaxed),
                first_down.load(Ordering::Relaxed),
            ));
        });
        Ok(())
    }

    fn bridge_tcp(&self, client: TcpStream, up: TcpStream, mut clt_dec: AesCtr, mut clt_enc: AesCtr, mut tg_enc: AesCtr, mut tg_dec: AesCtr) -> std::io::Result<()> {
        let (mut c_r, mut c_w) = (client.try_clone()?, client);
        let (mut u_r, mut u_w) = (up.try_clone()?, up);
        std::thread::scope(|s| {
            let down = s.spawn(|| {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = u_r.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let d = &mut buf[..n];
                    tg_dec.apply(d);
                    clt_enc.apply(d);
                    self.down.fetch_add(n as u64, Ordering::Relaxed);
                    if c_w.write_all(d).is_err() {
                        break;
                    }
                }
                let _ = c_w.shutdown(Shutdown::Both);
            });
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = c_r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let d = &mut buf[..n];
                clt_dec.apply(d);
                tg_enc.apply(d);
                self.up.fetch_add(n as u64, Ordering::Relaxed);
                if u_w.write_all(d).is_err() {
                    break;
                }
            }
            let _ = u_w.shutdown(Shutdown::Both);
            let _ = down.join();
        });
        Ok(())
    }
}

pub struct TgProxy {
    shared: Arc<Shared>,
    /// Поток приёма: `Drop` дожидается его, чтобы порт был свободен сразу.
    accept: Option<std::thread::JoinHandle<()>>,
}

impl TgProxy {
    pub fn start(cfg: &Config) -> Result<TgProxy, String> {
        let secret = parse_secret(&cfg.secret)?;
        let routes = parse_dc_ip(&cfg.dc_ip)?;
        let cf_domains: Vec<String> = if !cfg.cf_proxy {
            Vec::new()
        } else if cfg.cf_domains.iter().any(|d| !d.trim().is_empty()) {
            cfg.cf_domains.iter().filter_map(|d| crate::proxy::normalize_domain(d)).collect()
        } else {
            default_cf_domains()
        };
        let port = cfg.port;
        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| crate::tr!("порт {port} занят: {e}", "port {port} is busy: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let shared = Arc::new(Shared {
            secret,
            routes,
            fragment: cfg.fragment,
            cf_domains,
            cf_workers: cfg.cf_workers.iter().filter_map(|d| crate::proxy::normalize_domain(d)).collect(),
            worker_first: cfg.worker_first,
            worker: AtomicU64::new(0),
            sni: crate::proxy::normalize_domain(&cfg.sni),
            fronted: AtomicU64::new(0),
            cf_last: Mutex::new(std::collections::HashMap::new()),
            ws_down: Mutex::new(std::collections::HashMap::new()),
            resolver: crate::doh::CachedResolver::public(false),
            cf: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            active: AtomicU64::new(0),
            total: AtomicU64::new(0),
            ws: AtomicU64::new(0),
            tcp: AtomicU64::new(0),
            bad: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            last_error: Mutex::new(None),
            freezes: Mutex::new(Vec::new()),
            freeze_told: AtomicBool::new(false),
        });
        let sh = shared.clone();
        let accept = std::thread::spawn(move || {
            while !sh.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((s, _)) => {
                        let sh = sh.clone();
                        std::thread::spawn(move || {
                            let _ = s.set_nonblocking(false);
                            keepalive(&s);
                            sh.total.fetch_add(1, Ordering::Relaxed);
                            sh.active.fetch_add(1, Ordering::Relaxed);
                            if let Err(e) = sh.handle(s) {
                                journal(&format!("error: {e}"));
                                if e.kind() != std::io::ErrorKind::UnexpectedEof {
                                    sh.failed.fetch_add(1, Ordering::Relaxed);
                                    *sh.last_error.lock().unwrap() = Some(e.to_string());
                                }
                            }
                            sh.active.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        });
        Ok(TgProxy { shared, accept: Some(accept) })
    }

    pub fn stats(&self) -> Stats {
        let s = &self.shared;
        Stats {
            running: true,
            active: s.active.load(Ordering::Relaxed),
            total: s.total.load(Ordering::Relaxed),
            ws: s.ws.load(Ordering::Relaxed),
            cf: s.cf.load(Ordering::Relaxed),
            worker: s.worker.load(Ordering::Relaxed),
            fronted: s.fronted.load(Ordering::Relaxed),
            tcp: s.tcp.load(Ordering::Relaxed),
            bad: s.bad.load(Ordering::Relaxed),
            failed: s.failed.load(Ordering::Relaxed),
            bytes_up: s.up.load(Ordering::Relaxed),
            bytes_down: s.down.load(Ordering::Relaxed),
            last_error: s.last_error.lock().unwrap().clone(),
        }
    }
}

impl Drop for TgProxy {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Init клиента так, как его делает Telegram Desktop с секретом.
    fn client_init(secret: &[u8; 16], tag: [u8; 4], dc: i16) -> ([u8; 64], AesCtr, AesCtr) {
        let mut init = random_init();
        init[56..60].copy_from_slice(&tag);
        init[60..62].copy_from_slice(&dc.to_le_bytes());
        let mut enc = AesCtr::new(&sha256(&init[8..40], secret), &init[40..56]);
        let mut e = init;
        enc.apply(&mut e);
        let mut wire = init;
        wire[56..].copy_from_slice(&e[56..]);
        let dec = client_encryptor(&init, secret);
        (wire, enc, dec)
    }

    #[test]
    fn aes_ctr_known_vector() {
        // NIST SP 800-38A F.5.5 (CTR-AES256), первый блок.
        let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let mut data = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        AesCtr::new(&key, &iv).apply(&mut data);
        assert_eq!(data, hex("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"));
        // По байту — то же, что целиком.
        let mut a = vec![7u8; 100];
        let mut b = a.clone();
        AesCtr::new(&key, &iv).apply(&mut a);
        let mut c = AesCtr::new(&key, &iv);
        for x in b.chunks_mut(13) {
            c.apply(x);
        }
        assert_eq!(a, b);
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn handshake_roundtrip() {
        let secret = [9u8; 16];
        let (wire, mut c_enc, mut c_dec) = client_init(&secret, TAG_SECURE, -4);
        let (h, mut dec) = client_hello(&wire, &secret).unwrap();
        assert_eq!(h, Hello { dc: 4, media: true, test: false, tag: TAG_SECURE });
        // Поток клиента после init расшифровывается.
        let mut msg = b"hello telegram".to_vec();
        c_enc.apply(&mut msg);
        dec.apply(&mut msg);
        assert_eq!(msg, b"hello telegram");
        // И обратно — к клиенту.
        let mut back = b"answer".to_vec();
        client_encryptor(&wire, &secret).apply(&mut back);
        c_dec.apply(&mut back);
        assert_eq!(back, b"answer");
        // Неверный секрет — нет.
        assert!(client_hello(&wire, &[1u8; 16]).is_none());
        let (wire, _, _) = client_init(&secret, TAG_ABRIDGED, 10002);
        let (h, _) = client_hello(&wire, &secret).unwrap();
        assert!(h.test && h.dc == 2 && !h.media);
    }

    #[test]
    fn relay_init_is_valid() {
        let (init, mut enc, mut dec) = relay_init(TAG_INTERMEDIATE, -2);
        // Сервер Telegram расшифровывает init тем же ключом и видит тег и DC.
        let mut srv = AesCtr::new(&init[8..40], &init[40..56]);
        let mut p = init;
        srv.apply(&mut p);
        assert_eq!(&p[56..60], &TAG_INTERMEDIATE);
        assert_eq!(i16::from_le_bytes([p[60], p[61]]), -2);
        // Шифровщик к серверу уже сдвинут на 64 байта — поток продолжается.
        let mut m = b"data".to_vec();
        enc.apply(&mut m);
        srv.apply(&mut m);
        assert_eq!(m, b"data");
        // Ответ сервера: ключ из перевёрнутых байт 8..56.
        let mut rev = init[8..56].to_vec();
        rev.reverse();
        let mut answer = b"pong".to_vec();
        AesCtr::new(&rev[..32], &rev[32..]).apply(&mut answer);
        dec.apply(&mut answer);
        assert_eq!(answer, b"pong");
        assert!(init[0] != 0xef && init[4..8] != [0, 0, 0, 0]);
    }

    #[test]
    fn splitter_packets() {
        // Intermediate: 4 байта длины + тело. Два пакета, второй приходит частями.
        let mut s = Splitter::new(TAG_SECURE);
        let mut stream = Vec::new();
        for body in [&b"abcdefgh"[..], &b"0123456789ab"[..]] {
            stream.extend_from_slice(&(body.len() as u32).to_le_bytes());
            stream.extend_from_slice(body);
        }
        let parts = s.split(&stream[..15], &stream[..15]);
        assert_eq!(parts, vec![stream[..12].to_vec()]);
        let parts = s.split(&stream[15..], &stream[15..]);
        assert_eq!(parts, vec![stream[12..].to_vec()]);
        assert!(s.flush().is_none());
        // Abridged: длина в словах по 4 байта.
        let mut s = Splitter::new(TAG_ABRIDGED);
        let mut st = vec![2u8];
        st.extend_from_slice(&[1; 8]);
        st.push(0x7f);
        st.extend_from_slice(&[1, 0, 0]);
        st.extend_from_slice(&[2; 4]);
        let parts = s.split(&st, &st);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].len(), 8);
    }

    #[test]
    fn websocket_frames() {
        let f = ws_frame(0x2, &[1, 2, 3]);
        let (fin, op, p, used) = ws_parse(&f).unwrap();
        assert!(fin && op == 2 && p == vec![1, 2, 3] && used == f.len());
        let big = vec![5u8; 70_000];
        let f = ws_frame(0x2, &big);
        assert_eq!(ws_parse(&f).unwrap().2, big);
        assert!(ws_parse(&f[..100]).is_none());
        // Кадр сервера — без маски.
        let srv = [0x82u8, 0x02, 9, 8];
        assert_eq!(ws_parse(&srv).unwrap().2, vec![9, 8]);
        // Крупное сообщение — кадрами по 16 КБ: первый двоичный, дальше продолжения, FIN у последнего.
        let msg: Vec<u8> = (0..40_000u32).map(|i| i as u8).collect();
        let frames = ws_message_frames(&msg);
        assert_eq!(frames.len(), 3);
        let parsed: Vec<_> = frames.iter().map(|f| ws_parse(f).unwrap()).collect();
        assert_eq!(parsed.iter().map(|p| (p.0, p.1)).collect::<Vec<_>>(), vec![(false, 2), (false, 0), (true, 0)]);
        assert!(parsed.iter().all(|p| p.2.len() <= WS_CHUNK));
        assert_eq!(parsed.iter().flat_map(|p| p.2.clone()).collect::<Vec<_>>(), msg);
        assert_eq!(ws_message_frames(&[1, 2]).len(), 1);
        assert_eq!(b64(b"hello"), "aGVsbG8=");
        assert_eq!(b64(&[0u8; 16]), "AAAAAAAAAAAAAAAAAAAAAA==");
    }

    #[test]
    fn config_parsing() {
        let s = new_secret();
        assert_eq!(s.len(), 32);
        assert!(parse_secret(&s).is_ok() && parse_secret(&format!("dd{s}")).is_ok());
        assert!(parse_secret("xyz").is_err());
        assert_eq!(parse_dc_ip(&["2:149.154.167.220".into()]).unwrap(), vec![(2, "149.154.167.220".parse().unwrap())]);
        assert!(parse_dc_ip(&["2-1.1.1.1".into()]).is_err());
        assert_eq!(link("127.0.0.1", 1443, "ab"), "tg://proxy?server=127.0.0.1&port=1443&secret=ddab");
        // Расшифровка совпадает с оригиналом на Python.
        assert_eq!(decode_cf_domain("virkgj.com"), "pclead.co.uk");
        assert_eq!(decode_cf_domain("zaewayzmplad.com"), "noskomnadzor.co.uk");
        assert_eq!(decode_cf_domain("plain.org"), "plain.org");
        assert_eq!(default_cf_domains().len(), 20);
    }

    /// Сеть: подмена SNI. 1.1.1.1 отдаёт сертификат cloudflare-dns.com: с
    /// подменным SNI обычная проверка его отвергает, а `AnyName` принимает
    /// (цепочка настоящая и подходит к настоящему имени), но не для чужого имени.
    /// Только чтение.
    #[test]
    #[ignore]
    fn live_any_name() {
        let a: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let strict = TlsDuplex::connect(a, "sprinthost.ru", false);
        println!("strict: {:?}", strict.as_ref().err().map(|e| e.to_string()));
        assert!(strict.is_err());
        let lenient = TlsDuplex::connect_as(a, "cloudflare-dns.com", Some("sprinthost.ru"), false);
        println!("any-name: {:?}", lenient.as_ref().err().map(|e| e.to_string()));
        assert!(lenient.is_ok());
        assert!(TlsDuplex::connect_as(a, "web.telegram.org", Some("sprinthost.ru"), false).is_err());
    }

    /// Сеть: настоящий запрос к Telegram через прокси, как от Telegram Desktop.
    /// Отправляем req_pq_multi (без авторизации) в DC2, ждём resPQ.
    /// Только запрос, ничего не меняет. `TG_FRAGMENT=0` — без нарезки.
    /// Свой Worker: `TG_WORKER=имя.workers.dev cargo test live_worker -- --ignored --nocapture`
    /// (`TG_IP` — конкретный адрес). Подключение WebSocket к каждому адресу без нарезки и с ней.
    #[test]
    #[ignore]
    fn live_worker() {
        let Ok(host) = std::env::var("TG_WORKER") else { return };
        let ips: Vec<IpAddr> = if let Ok(ip) = std::env::var("TG_IP") { vec![ip.parse().unwrap()] } else {
            use std::net::ToSocketAddrs;
            (host.as_str(), 443).to_socket_addrs().unwrap().map(|a| a.ip()).filter(|i| i.is_ipv4()).collect()
        };
        let rounds: usize = std::env::var("TG_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
        for ip in ips.iter().cycle().take(ips.len() * rounds).copied() {
            for fragment in [false, true] {
                let t = std::time::Instant::now();
                let r = Ws::connect(SocketAddr::new(ip, 443), &host, "/apiws?dst=149.154.167.51&dc=2", fragment);
                println!("{ip} fragment={fragment}: {:?} {} ms", r.as_ref().map(|_| "ok").map_err(|e| e.to_string()), t.elapsed().as_millis());
            }
        }
    }

    /// Куда достаёт Worker: `TG_WORKER=… TG_DST=<IP> cargo test live_worker_dst -- --ignored --nocapture`.
    /// Шлёт открытый req_pq: ответ resPQ (constructor 0x05162463 в байтах 21..25) — дата-центр доступен.
    #[test]
    #[ignore]
    fn live_worker_dst() {
        let (Ok(host), Ok(dsts)) = (std::env::var("TG_WORKER"), std::env::var("TG_DST")) else { return };
        use std::net::ToSocketAddrs;
        let ip = (host.as_str(), 443).to_socket_addrs().unwrap().find(|a| a.is_ipv4()).unwrap().ip();
        for dst in dsts.split(',') {
            let t = std::time::Instant::now();
            let (ws, mut buf) = Ws::connect(SocketAddr::new(ip, 443), &host, &format!("/apiws?dst={dst}&dc=2"), false).unwrap();
            ws.tls.raw.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            // Открытый abridged (0xef) и req_pq_multi: дата-центр сразу отвечает resPQ.
            let mut body = vec![0u8; 8];
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            body.extend_from_slice(&((now << 32) | 4).to_le_bytes());
            body.extend_from_slice(&20u32.to_le_bytes());
            body.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
            body.extend_from_slice(&random_bytes::<16>());
            let mut pkt = vec![0xef, (body.len() / 4) as u8];
            pkt.extend_from_slice(&body);
            ws.send(&pkt).unwrap();
            let r = ws.tls.recv(&mut buf);
            let what = ws_parse(&buf).map(|(_, op, p, _)| format!("op {op}, {} bytes {:?}", p.len(), String::from_utf8_lossy(&p[..p.len().min(40)])));
            println!("{dst}: {r:?} {what:?} {} ms", t.elapsed().as_millis());
        }
    }

    /// obfuscated2 через Worker с разными тегами: `TG_WORKER=… cargo test live_worker_obf -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_worker_obf() {
        let Ok(host) = std::env::var("TG_WORKER") else { return };
        use std::net::ToSocketAddrs;
        let ip = (host.as_str(), 443).to_socket_addrs().unwrap().find(|a| a.is_ipv4()).unwrap().ip();
        let fragment = std::env::var("TG_FRAGMENT").is_ok_and(|v| v != "0");
        for (name, tag) in [("intermediate", TAG_INTERMEDIATE), ("secure", TAG_SECURE)] {
            // TG_EXTRA — добавка к пути (например &mode=ws&dbg=1).
            let path = format!("/apiws?dst=149.154.167.51&dc=2{}", std::env::var("TG_EXTRA").unwrap_or_default());
            // TG_SNI — подменное имя в TLS (Host остаётся именем Worker'а).
            let sni = std::env::var("TG_SNI").ok();
            let (ws, mut buf) = match Ws::connect_as(SocketAddr::new(ip, 443), &host, sni.as_deref(), &path, fragment) {
                Ok(w) => w,
                Err(e) => {
                    println!("{name}: connect failed: {e}");
                    continue;
                }
            };
            ws.tls.raw.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let (rinit, mut enc, mut dec) = relay_init(tag, 2);
            ws.send(&rinit).unwrap();
            let together = std::env::var("TG_TOGETHER").is_ok();
            let mut held = Vec::new();
            for k in 0..3u64 {
                let mut body = vec![0u8; 8];
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                body.extend_from_slice(&((now << 32) | (4 + 4 * k)).to_le_bytes());
                body.extend_from_slice(&20u32.to_le_bytes());
                body.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
                body.extend_from_slice(&random_bytes::<16>());
                let mut pkt = (body.len() as u32).to_le_bytes().to_vec();
                pkt.extend_from_slice(&body);
                enc.apply(&mut pkt);
                if together && k == 0 {
                    // Два первых пакета — одним сообщением WebSocket.
                    held = pkt;
                    continue;
                }
                if together && k == 1 {
                    held.extend_from_slice(&pkt);
                    pkt = std::mem::take(&mut held);
                }
                ws.send(&pkt).unwrap();
                let t = std::time::Instant::now();
                let r = ws.tls.recv(&mut buf);
                // Текстовые кадры (dbg=1) — пропустить, напечатав.
                while let Some((_, 1, p, used)) = ws_parse(&buf) {
                    println!("  dbg: {}", String::from_utf8_lossy(&p));
                    buf.drain(..used);
                    if ws_parse(&buf).is_none() {
                        let _ = ws.tls.recv(&mut buf);
                    }
                }
                let ans = ws_parse(&buf).map(|(_, op, mut p, used)| {
                    if op == 2 {
                        dec.apply(&mut p);
                    }
                    (format!("op {op}, {} bytes, ctor {:02x?}", p.len(), p.get(24..28)), used)
                });
                if let Some((_, used)) = &ans {
                    buf.drain(..*used);
                }
                println!("{name} #{k}: {r:?} {:?} {} ms", ans.map(|a| a.0), t.elapsed().as_millis());
            }
        }
    }

    /// Три req_pq подряд в одном соединении (открытый abridged): напрямую через
    /// SOCKS5 `TG_HTTP_PROXY` или через Worker `TG_WORKER`.
    #[test]
    #[ignore]
    fn live_three_req_pq() {
        let pkt = |k: u64| {
            let mut body = vec![0u8; 8];
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            body.extend_from_slice(&((now << 32) | (4 + 4 * k)).to_le_bytes());
            body.extend_from_slice(&20u32.to_le_bytes());
            body.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
            body.extend_from_slice(&random_bytes::<16>());
            let mut p = vec![(body.len() / 4) as u8];
            p.extend_from_slice(&body);
            p
        };
        if let Ok(px) = std::env::var("TG_HTTP_PROXY") {
            let mut c = TcpStream::connect(px).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            // SOCKS5 без пароля, CONNECT по IPv4.
            c.write_all(&[5, 1, 0]).unwrap();
            let mut r2 = [0u8; 2];
            c.read_exact(&mut r2).unwrap();
            c.write_all(&[5, 1, 0, 1, 149, 154, 167, 51, 1, 187]).unwrap();
            let mut r10 = [0u8; 10];
            c.read_exact(&mut r10).unwrap();
            println!("proxy: socks reply {}", r10[1]);
            c.write_all(&[0xef]).unwrap();
            for k in 0..3 {
                c.write_all(&pkt(k)).unwrap();
                let mut a = [0u8; 1];
                let r = c.read_exact(&mut a).map(|_| {
                    let mut ans = vec![0u8; a[0] as usize * 4];
                    c.read_exact(&mut ans).map(|_| format!("{} bytes ctor {:02x?}", ans.len(), &ans[20..24]))
                });
                println!("direct #{k}: {r:?}");
            }
        }
        if let Ok(host) = std::env::var("TG_WORKER") {
            use std::net::ToSocketAddrs;
            let ip = (host.as_str(), 443).to_socket_addrs().unwrap().find(|a| a.is_ipv4()).unwrap().ip();
            // TG_DBG — Worker (новой версии) шлёт текстовые кадры о каждой записи в TCP.
            let path = if std::env::var("TG_DBG").is_ok() { "/apiws?dst=149.154.167.51&dc=2&dbg=1" } else { "/apiws?dst=149.154.167.51&dc=2" };
            let (ws, mut buf) = Ws::connect(SocketAddr::new(ip, 443), &host, path, false).unwrap();
            ws.tls.raw.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            ws.send(&[0xef]).unwrap();
            if std::env::var("TG_BURST").is_ok() {
                // Все три сразу, потом читать всё, что придёт за 5 с.
                let gap: u64 = std::env::var("TG_GAP_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
                for k in 0..3 {
                    std::thread::sleep(Duration::from_millis(gap));
                    ws.send(&pkt(k)).unwrap();
                }
                ws.tls.raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut got = Vec::new();
                while ws.tls.recv(&mut buf).is_ok_and(|n| n > 0) {}
                while let Some((_, op, p, used)) = ws_parse(&buf) {
                    buf.drain(..used);
                    got.push(if op == 1 { String::from_utf8_lossy(&p).to_string() } else { format!("op {op} {} B", p.len()) });
                }
                println!("worker burst: frames {got:?}");
                return;
            }
            for k in 0..3 {
                ws.send(&pkt(k)).unwrap();
                let r = ws.tls.recv(&mut buf);
                let ans = ws_parse(&buf).map(|(_, op, p, used)| (format!("op {op} {} bytes", p.len()), used));
                if let Some((_, used)) = &ans {
                    buf.drain(..*used);
                }
                println!("worker #{k}: {r:?} {:?}", ans.map(|a| a.0));
            }
        }
    }

    /// Наш клиент WebSocket на эхо-сервере `TG_ECHO` (например echo.websocket.org):
    /// три сообщения с паузой — должны вернуться все три.
    #[test]
    #[ignore]
    fn live_ws_echo() {
        let Ok(host) = std::env::var("TG_ECHO") else { return };
        use std::net::ToSocketAddrs;
        let ip = (host.as_str(), 443).to_socket_addrs().unwrap().find(|a| a.is_ipv4()).unwrap().ip();
        let (ws, mut buf) = Ws::connect(SocketAddr::new(ip, 443), &host, "/", false).unwrap();
        ws.tls.raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for k in 0..3u8 {
            ws.send(&[k; 40]).unwrap();
            let mut got = Vec::new();
            let t = std::time::Instant::now();
            while t.elapsed() < Duration::from_secs(3) && !got.iter().any(|(_, p): &(u8, Vec<u8>)| p.first() == Some(&k)) {
                while let Some((_, op, p, used)) = ws_parse(&buf) {
                    buf.drain(..used);
                    got.push((op, p));
                }
                if got.iter().any(|(_, p)| p.first() == Some(&k)) || ws.tls.recv(&mut buf).is_err() {
                    break;
                }
            }
            println!("echo #{k}: {:?}", got.iter().map(|(op, p)| (*op, p.len(), p.first().copied())).collect::<Vec<_>>());
        }
    }

    /// Перебор стратегий zapret2 на адресах Worker'а (нужны права администратора):
    /// `TG_WORKER=… digital_bypass_lib-….exe live_tg_zapret_pick --ignored --nocapture`.
    /// Пишет «n: пройдено/4» (три запроса и загрузка); без обхода провайдер пропускает 1 или 3.
    #[test]
    #[ignore]
    fn live_tg_zapret_pick() {
        let Ok(host) = std::env::var("TG_WORKER") else { return };
        let dir = std::env::var("TG_ZAPRET").map(std::path::PathBuf::from).unwrap_or_else(|_| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("zapret"));
        let work = std::env::temp_dir().join("db-tg-pick");
        use std::net::ToSocketAddrs;
        let mut ips: Vec<IpAddr> = (host.as_str(), 443).to_socket_addrs().unwrap().map(|a| a.ip()).filter(|i| i.is_ipv4()).collect();
        // И адреса из DoH — их берёт прокси.
        if let Some(v) = crate::doh::CachedResolver::public(false).resolve(&host) {
            ips.extend(v.into_iter().filter(|i| i.is_ipv4()));
        }
        ips.sort();
        ips.dedup();
        let targets: Vec<SocketAddr> = ips.iter().map(|i| SocketAddr::new(*i, 443)).collect();
        println!("targets {targets:?}");
        let ip = ips[0];
        println!("none: {:?}/{PROBE_STEPS}", worker_answers(ip, &host).map(|v| v.len()));
        let only: Option<Vec<u32>> = std::env::var("TG_ONLY").ok().map(|v| v.split(',').filter_map(|x| x.parse().ok()).collect());
        for st in crate::srvdpi::catalog() {
            if only.as_ref().is_some_and(|o| !o.contains(&st.n)) {
                continue;
            }
            let shield = match crate::srvdpi::Shield::start(&dir, &work, st, &targets) {
                Ok(s) => s,
                Err(e) => {
                    println!("#{}: winws2: {e}", st.n);
                    continue;
                }
            };
            std::thread::sleep(Duration::from_millis(500));
            let r = worker_answers(ip, &host).map(|v| v.len());
            println!("#{} {} {}: {:?}/{PROBE_STEPS}", st.n, st.chain, st.kind, r);
            drop(shield);
        }
    }

    /// Много соединений сразу через прокси и Worker, как при запуске Telegram:
    /// `TG_WORKER=… TG_CONNS=20 cargo test live_worker_soak -- --ignored --nocapture`.
    /// Каждое шлёт req_pq (дата-центр отвечает на него один раз за соединение).
    #[test]
    #[ignore]
    fn live_worker_soak() {
        let Ok(host) = std::env::var("TG_WORKER") else { return };
        let env = |k: &str, d: usize| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
        let (conns, reqs) = (env("TG_CONNS", 1), env("TG_REQS", 1));
        let fragment = std::env::var("TG_FRAGMENT").map(|v| v != "0").unwrap_or(true);
        let secret_hex = new_secret();
        let secret = parse_secret(&secret_hex).unwrap();
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let cfg = Config { port, secret: secret_hex.clone(), fragment, cf_workers: vec![host], worker_first: std::env::var("TG_WORKER_FIRST").is_ok(), ..Default::default() };
        if let Ok(j) = std::env::var("TG_JOURNAL") {
            set_journal(j.into());
        }
        let p = TgProxy::start(&cfg).unwrap();
        let t0 = std::time::Instant::now();
        let results: Vec<String> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..conns)
                .map(|i| {
                    let secret = &secret;
                    s.spawn(move || {
                        let dc = [2i16, 4, 1, -2, 5][i % 5];
                        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
                        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                        let (wire, mut enc, mut dec) = client_init(secret, TAG_SECURE, dc);
                        c.write_all(&wire).unwrap();
                        for k in 0..reqs {
                            let mut body = vec![0u8; 8];
                            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                            body.extend_from_slice(&((now << 32) | (4 + 4 * k as u64)).to_le_bytes());
                            body.extend_from_slice(&20u32.to_le_bytes());
                            body.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
                            body.extend_from_slice(&random_bytes::<16>());
                            let mut pkt = (body.len() as u32).to_le_bytes().to_vec();
                            pkt.extend_from_slice(&body);
                            enc.apply(&mut pkt);
                            if let Err(e) = c.write_all(&pkt) {
                                return format!("conn {i} dc {dc}: write failed at {k}: {e}");
                            }
                            let mut len = [0u8; 4];
                            if let Err(e) = c.read_exact(&mut len) {
                                return format!("conn {i} dc {dc}: no answer at {k} after {} ms: {e}", t0.elapsed().as_millis());
                            }
                            dec.apply(&mut len);
                            let mut ans = vec![0u8; (u32::from_le_bytes(len) & 0x7fff_ffff) as usize];
                            c.read_exact(&mut ans).unwrap();
                            dec.apply(&mut ans);
                            std::thread::sleep(Duration::from_millis(200));
                        }
                        format!("conn {i} dc {dc}: all {reqs} ok")
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for r in &results {
            println!("{r}");
        }
        println!("{} ms, stats {:?}", t0.elapsed().as_millis(), p.stats());
    }

    /// Объём, как при загрузке медиа: поток req_pq пачками по `TG_BATCH_KB` (16)
    /// до `TG_UP_KB` (1024), считаем ответы по времени. Где ответы обрываются —
    /// там замораживает. `TG_HTTP_PROXY` — тот же поток напрямую к DC через SOCKS5
    /// (эталон: отвечает ли дата-центр на такой поток вообще). `TG_WORKER` —
    /// через Worker; `TG_STRATEGY=n` — под стратегией zapret2 n (нужен админ).
    #[test]
    #[ignore]
    fn live_tg_volume() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let env = |k: &str, d: usize| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
        let (up_kb, batch_kb, gap) = (env("TG_UP_KB", 1024), env("TG_BATCH_KB", 16), env("TG_GAP_MS", 100) as u64);
        let pkt = |k: u64| {
            let mut body = vec![0u8; 8];
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            body.extend_from_slice(&((now << 32) | (4 + 4 * k)).to_le_bytes());
            body.extend_from_slice(&20u32.to_le_bytes());
            body.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
            body.extend_from_slice(&random_bytes::<16>());
            let mut p = vec![(body.len() / 4) as u8];
            p.extend_from_slice(&body);
            p
        };
        // Гонит поток через send, down считает читатель; печатает кривую.
        let run = |label: &str, send: &dyn Fn(&[u8]) -> std::io::Result<()>, down: &AtomicUsize| {
            let t0 = std::time::Instant::now();
            let (mut up, mut k) = (0usize, 0u64);
            let mut last = 0;
            while up < up_kb * 1024 {
                let mut b = Vec::new();
                while b.len() < batch_kb * 1024 {
                    b.extend_from_slice(&pkt(k));
                    k += 1;
                }
                if let Err(e) = send(&b) {
                    println!("{label}: send failed at up {} KB: {e}", up / 1024);
                    break;
                }
                up += b.len();
                std::thread::sleep(Duration::from_millis(gap));
                let d = down.load(Ordering::Relaxed);
                println!("{label}: {:>6} ms up {:>5} KB down {:>6} KB (+{})", t0.elapsed().as_millis(), up / 1024, d / 1024, d - last);
                last = d;
            }
            std::thread::sleep(Duration::from_secs(5));
            println!("{label}: final up {} KB, down {} B, answers ~{}", up / 1024, down.load(Ordering::Relaxed), down.load(Ordering::Relaxed) / 85);
        };
        if let Ok(px) = std::env::var("TG_HTTP_PROXY") {
            let mut c = TcpStream::connect(px).unwrap();
            c.write_all(&[5, 1, 0]).unwrap();
            let mut r2 = [0u8; 2];
            c.read_exact(&mut r2).unwrap();
            c.write_all(&[5, 1, 0, 1, 149, 154, 167, 51, 1, 187]).unwrap();
            let mut r10 = [0u8; 10];
            c.read_exact(&mut r10).unwrap();
            c.write_all(&[0xef]).unwrap();
            let down = Arc::new(AtomicUsize::new(0));
            let (mut rd, d2) = (c.try_clone().unwrap(), down.clone());
            std::thread::spawn(move || {
                let mut b = [0u8; 65536];
                while let Ok(n) = rd.read(&mut b) {
                    if n == 0 {
                        break;
                    }
                    d2.fetch_add(n, Ordering::Relaxed);
                }
            });
            let w = Mutex::new(c);
            run("direct", &|b| w.lock().unwrap().write_all(b), &down);
        }
        if let Ok(host) = std::env::var("TG_WORKER") {
            use std::net::ToSocketAddrs;
            let ip = (host.as_str(), 443).to_socket_addrs().unwrap().find(|a| a.is_ipv4()).unwrap().ip();
            let _shield = std::env::var("TG_STRATEGY").ok().and_then(|v| v.parse::<u32>().ok()).map(|n| {
                let dir = std::env::var("TG_ZAPRET").map(std::path::PathBuf::from).unwrap_or_else(|_| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("zapret"));
                let st = crate::srvdpi::catalog().iter().find(|s| s.n == n).expect("strategy");
                let mut ips: Vec<IpAddr> = (host.as_str(), 443).to_socket_addrs().unwrap().map(|a| a.ip()).filter(|i| i.is_ipv4()).collect();
                if let Some(v) = crate::doh::CachedResolver::public(false).resolve(&host) {
                    ips.extend(v.into_iter().filter(|i| i.is_ipv4()));
                }
                ips.sort();
                ips.dedup();
                let targets: Vec<SocketAddr> = ips.iter().map(|i| SocketAddr::new(*i, 443)).collect();
                println!("strategy #{} {} {} on {targets:?}", st.n, st.chain, st.kind);
                let s = crate::srvdpi::Shield::start(&dir, &std::env::temp_dir().join("db-tg-vol"), st, &targets).unwrap();
                std::thread::sleep(Duration::from_millis(500));
                s
            });
            let (ws, buf) = Ws::connect(SocketAddr::new(ip, 443), &host, "/apiws?dst=149.154.167.51&dc=2", false).unwrap();
            // TG_STREAM — как в работе: отдельные сообщения до 16 КБ.
            let ws = if std::env::var("TG_STREAM").is_ok() { ws.into_stream() } else { ws };
            ws.send(&[0xef]).unwrap();
            let down = Arc::new(AtomicUsize::new(0));
            let (tls, d2) = (ws.tls.clone(), down.clone());
            std::thread::spawn(move || {
                let mut buf = buf;
                loop {
                    while let Some((_, op, p, used)) = ws_parse(&buf) {
                        buf.drain(..used);
                        if op == 2 {
                            d2.fetch_add(p.len(), Ordering::Relaxed);
                        } else if op == 8 {
                            println!("worker: close {:?}", String::from_utf8_lossy(&p.get(2..).unwrap_or_default()));
                        }
                    }
                    if !tls.recv(&mut buf).is_ok_and(|n| n > 0) {
                        break;
                    }
                }
                println!("worker: reader ended");
            });
            run("worker", &|b| ws.send(b), &down);
        }
    }

    #[test]
    fn worker_freeze_detected() {
        // Из журналов: обрыв на загрузке фото (issue #4) и заморозка после первого обмена.
        let upload = WsEnd { total_ms: 19303, up_packets: 3, last_down_ms: 250, last_up_ms: 1200, down_end: "ws recv: os error 10060" };
        let first = WsEnd { total_ms: 17822, up_packets: 2, last_down_ms: 151, last_up_ms: 300, down_end: "client write: os error 10058" };
        assert!(frozen(&upload) && frozen(&first));
        // Рабочие: загрузка 2 МБ с чистым закрытием; клиент закрыл сам после ответа;
        // запрос без ответа, но закрыто через секунду.
        let ok = WsEnd { total_ms: 60000, up_packets: 39, last_down_ms: 59000, last_up_ms: 58000, down_end: "ws eof" };
        let answered = WsEnd { total_ms: 90000, up_packets: 10, last_down_ms: 80000, last_up_ms: 70000, down_end: "ws recv: os error 10053" };
        let short = WsEnd { total_ms: 1500, up_packets: 2, last_down_ms: 600, last_up_ms: 1000, down_end: "ws recv: os error 10054" };
        assert!(!frozen(&ok) && !frozen(&answered) && !frozen(&short));
    }

    #[test]
    #[ignore]
    fn live_req_pq() {
        let secret_hex = new_secret();
        let secret = parse_secret(&secret_hex).unwrap();
        let fragment = std::env::var("TG_FRAGMENT").map(|v| v != "0").unwrap_or(true);
        for (dc, label) in [(2i16, "WS/CF"), (1, "CF/TCP")] {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            // TG_WORKER — проверить через свой Worker.
            let cf_workers: Vec<String> = std::env::var("TG_WORKER").map(|w| vec![w]).unwrap_or_default();
            let cfg = Config { port, secret: secret_hex.clone(), fragment, cf_workers, ..Default::default() };
            let p = TgProxy::start(&cfg).unwrap();
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(40))).unwrap();
            let (wire, mut enc, mut dec) = client_init(&secret, TAG_SECURE, dc);
            c.write_all(&wire).unwrap();
            // req_pq_multi#be7e8ef1 nonce:int128 в незашифрованном сообщении MTProto.
            let mut body = vec![0u8; 8];
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            body.extend_from_slice(&((now << 32) | 4).to_le_bytes());
            body.extend_from_slice(&20u32.to_le_bytes());
            body.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
            body.extend_from_slice(&random_bytes::<16>());
            let mut pkt = (body.len() as u32).to_le_bytes().to_vec();
            pkt.extend_from_slice(&body);
            enc.apply(&mut pkt);
            c.write_all(&pkt).unwrap();
            let mut len = [0u8; 4];
            let r = c.read_exact(&mut len);
            if r.is_err() {
                println!("{label} DC{dc}: no answer {:?} stats {:?}", r, p.stats());
                continue;
            }
            dec.apply(&mut len);
            let n = (u32::from_le_bytes(len) & 0x7fff_ffff) as usize;
            let mut ans = vec![0u8; n];
            c.read_exact(&mut ans).unwrap();
            dec.apply(&mut ans);
            let ctor = u32::from_le_bytes(ans[20..24].try_into().unwrap());
            println!("{label} DC{dc}: {n} bytes, constructor {ctor:#010x} (resPQ = 0x05162463) stats {:?}", p.stats());
            assert_eq!(ctor, 0x05162463);
        }
    }
}
