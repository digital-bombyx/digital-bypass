//! DNS-over-HTTPS без сторонних HTTP-библиотек: rustls + минимальный HTTP/1.1.
//!
//! - `DohClient` — запросы RFC 8484 (POST application/dns-message) по
//!   keep-alive соединению. Адрес сервера берётся из bootstrap-IP, поэтому
//!   системный DNS не нужен (и не может зациклиться на наш же резолвер).
//! - `Stub` — локальный резолвер на 127.0.0.1:53 (и [::1]:53, если свободен),
//!   UDP и TCP, с кэшем. Даёт шифрованный DNS на Windows 10, где нет
//!   встроенного DoH, и на любом адаптере.
//! - `resolve` — A/AAAA через DoH для диагностики и прокси.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
const TIMEOUT: Duration = Duration::from_secs(5);
/// Свободных соединений DoH/DoT, которые держим открытыми. Обмен идёт без
/// общего замка: одновременные запросы берут разные соединения (или открывают новые).
const POOL: usize = 4;
/// Одновременных запросов к локальному резолверу (поток на каждый); сверх — SERVFAIL.
const STUB_INFLIGHT: usize = 64;
/// Неудач DoH подряд, после которых публичные DoH-серверы на `DOH_COOLDOWN`
/// пропускаются (сеть их не пускает — белые списки, корпоративная сеть).
const DOH_FAILS: u32 = 3;
const DOH_COOLDOWN: Duration = Duration::from_secs(60);

// ---------- DNS-сообщения ----------

/// Запрос с одним вопросом и флагом RD.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut m = Vec::with_capacity(32 + name.len());
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(crate::tr!("некорректное имя: {name}", "invalid name: {name}"));
        }
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    Ok(m)
}

fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *m.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        i += 1 + len;
    }
}

fn u16_at(m: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?]))
}

/// Адреса A/AAAA из ответа и минимальный TTL записей.
pub fn parse_answers(m: &[u8]) -> Option<(Vec<IpAddr>, u32)> {
    let qd = u16_at(m, 4)? as usize;
    let an = u16_at(m, 6)? as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(m, i)? + 4;
    }
    let mut out = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..an {
        i = skip_name(m, i)?;
        let ty = u16_at(m, i)?;
        let ttl = u32::from_be_bytes([*m.get(i + 4)?, *m.get(i + 5)?, *m.get(i + 6)?, *m.get(i + 7)?]);
        let len = u16_at(m, i + 8)? as usize;
        let data = m.get(i + 10..i + 10 + len)?;
        min_ttl = min_ttl.min(ttl);
        match (ty, len) {
            (TYPE_A, 4) => out.push(IpAddr::from([data[0], data[1], data[2], data[3]])),
            (TYPE_AAAA, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(data);
                out.push(IpAddr::from(b));
            }
            _ => {}
        }
        i += 10 + len;
    }
    Some((out, if min_ttl == u32::MAX { 0 } else { min_ttl }))
}

/// Ответ SERVFAIL на запрос — чтобы клиент не ждал таймаута.
pub fn servfail(query: &[u8]) -> Vec<u8> {
    let mut r = query.to_vec();
    if r.len() >= 4 {
        r[2] |= 0x80; // QR
        r[3] = (r[3] & 0xF0) | 2;
    }
    r
}

// ---------- TLS ----------

/// Общая конфигурация rustls с корнями из хранилища Windows.
fn roots() -> Arc<rustls::RootCertStore> {
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(c);
            }
            Arc::new(roots)
        })
        .clone()
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let cfg = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(roots())
            .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}

/// Конфигурация только с одной версией TLS (1.2 или 1.3) — чтобы увидеть, что DPI
/// режет одну из них. Сертификат проверяется как обычно.
pub fn tls_config_version(v13: bool) -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<[Arc<rustls::ClientConfig>; 2]> = OnceLock::new();
    let both = CFG.get_or_init(|| {
        let mk = |v: &'static rustls::SupportedProtocolVersion| {
            Arc::new(
                rustls::ClientConfig::builder_with_provider(provider())
                    .with_protocol_versions(&[v])
                    .expect("tls versions")
                    .with_root_certificates(roots())
                    .with_no_client_auth(),
            )
        };
        [mk(&rustls::version::TLS12), mk(&rustls::version::TLS13)]
    });
    both[v13 as usize].clone()
}

/// Сертификат не проверяется вовсе. Только для измерений (сколько байт пройдёт
/// до обрыва): к адресам хостингов с чужим SNI, где сертификат заведомо не тот.
/// Никаких данных пользователя по такому соединению не идёт.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn tls_config_insecure() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let p = provider();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(p.clone())
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(p)))
                .with_no_client_auth(),
        )
    })
    .clone()
}

/// Проверка сертификата при подмене SNI: в ClientHello — чужое имя, а сервер
/// отвечает своим сертификатом. Цепочка до доверенного корня проверяется как
/// обычно; если имя не совпало с подменным, сертификат должен подходить к
/// настоящему имени (`real`) — любой другой сертификат с доверенной цепочкой
/// (например, от корня антивируса) не принимается.
#[derive(Debug)]
pub struct AnyName(Arc<rustls::client::WebPkiServerVerifier>, rustls::pki_types::ServerName<'static>);

impl rustls::client::danger::ServerCertVerifier for AnyName {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use rustls::{CertificateError, Error};
        match self.0.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            Err(Error::InvalidCertificate(CertificateError::NotValidForName))
            | Err(Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. })) => {
                self.0.verify_server_cert(end_entity, intermediates, &self.1, ocsp, now)
            }
            r => r,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// TLS-конфигурация для подмены SNI (см. `AnyName`): сертификат сверяется с
/// настоящим именем `real`. Конфигурации кешируются по имени (их единицы).
/// Ошибка — если в хранилище Windows нет корней (раньше это была паника).
pub fn tls_config_any_name(real: &str) -> std::io::Result<Arc<rustls::ClientConfig>> {
    static CFG: OnceLock<std::sync::Mutex<std::collections::HashMap<String, Arc<rustls::ClientConfig>>>> = OnceLock::new();
    let map = CFG.get_or_init(Default::default);
    if let Some(c) = map.lock().unwrap().get(real) {
        return Ok(c.clone());
    }
    let name = rustls::pki_types::ServerName::try_from(real.to_string()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let v = rustls::client::WebPkiServerVerifier::builder_with_provider(roots(), provider()).build().map_err(std::io::Error::other)?;
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(std::io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyName(v, name)))
        .with_no_client_auth();
    let cfg = Arc::new(cfg);
    map.lock().unwrap().insert(real.to_string(), cfg.clone());
    Ok(cfg)
}

pub type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// TCP + TLS-рукопожатие с проверкой сертификата.
pub fn tls_connect(addr: SocketAddr, host: &str, timeout: Duration) -> std::io::Result<Tls> {
    let tcp = TcpStream::connect_timeout(&addr, timeout)?;
    tls_handshake(tcp, host, timeout)
}

pub fn tls_handshake(tcp: TcpStream, host: &str, timeout: Duration) -> std::io::Result<Tls> {
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    tcp.set_nodelay(true)?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let conn = rustls::ClientConnection::new(tls_config(), name).map_err(std::io::Error::other)?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    Ok(tls)
}

// ---------- DoH-клиент ----------

#[derive(Debug, Clone, PartialEq)]
pub struct Template {
    pub host: String,
    pub port: u16,
    pub path: String,
    /// DNS over TLS (RFC 7858, `tls://host[:port]`) вместо DoH.
    pub dot: bool,
}

/// `https://host[:port]/path[{?dns}]`.
/// `https://host[:port]/path[{?dns}]` (DoH) или `tls://host[:port]` (DoT, порт 853).
pub fn parse_template(t: &str) -> Result<Template, String> {
    let bad = || crate::tr!("некорректный адрес сервера: {t} (нужно https://… или tls://…)", "invalid server address: {t} (https://… or tls://… expected)");
    let t = t.trim();
    if let Some(rest) = t.strip_prefix("tls://").or_else(|| t.strip_prefix("dot://")) {
        let hostport = rest.trim_end_matches('/');
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().map_err(|_| bad())?),
            _ => (hostport.to_string(), 853),
        };
        if host.is_empty() || host.contains(['/', ' ', '"', '\'']) {
            return Err(bad());
        }
        return Ok(Template { host, port, path: String::new(), dot: true });
    }
    let rest = t.strip_prefix("https://").ok_or_else(bad)?;
    let rest = rest.replace("{?dns}", "");
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest.as_str(), "/dns-query".to_string()),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().map_err(|_| bad())?),
        _ => (hostport.to_string(), 443),
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(bad());
    }
    Ok(Template { host, port, path, dot: false })
}

pub struct DohClient {
    pub template: String,
    tpl: Template,
    addrs: Vec<SocketAddr>,
    /// Свободные соединения (keep-alive). Замок — только чтобы взять или вернуть.
    pool: Mutex<Vec<Tls>>,
}

impl DohClient {
    /// `bootstrap` — IP сервера; пусто — один раз через системный DNS.
    pub fn new(template: &str, bootstrap: &[IpAddr]) -> Result<Self, String> {
        let tpl = parse_template(template)?;
        let addrs: Vec<SocketAddr> = if bootstrap.is_empty() {
            use std::net::ToSocketAddrs;
            (tpl.host.as_str(), tpl.port)
                .to_socket_addrs()
                .map_err(|e| { let h = &tpl.host; crate::tr!("не удалось найти {h}: {e}", "cannot resolve {h}: {e}") })?
                .collect()
        } else {
            bootstrap.iter().map(|ip| SocketAddr::new(*ip, tpl.port)).collect()
        };
        if addrs.is_empty() {
            return Err(crate::tr!("нет адреса DoH-сервера", "no DoH server address"));
        }
        Ok(DohClient { template: template.to_string(), tpl, addrs, pool: Mutex::new(Vec::new()) })
    }

    pub fn bootstrap(&self) -> Vec<IpAddr> {
        self.addrs.iter().map(|a| a.ip()).collect()
    }

    fn connect(&self) -> std::io::Result<Tls> {
        let mut last = std::io::Error::other("no address");
        for a in &self.addrs {
            match tls_connect(*a, &self.tpl.host, TIMEOUT) {
                Ok(t) => return Ok(t),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn post(tls: &mut Tls, tpl: &Template, query: &[u8]) -> std::io::Result<Vec<u8>> {
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            tpl.path,
            tpl.host,
            query.len()
        );
        tls.write_all(head.as_bytes())?;
        tls.write_all(query)?;
        tls.flush()?;
        read_http_body(tls)
    }

    /// DoT: сообщение с 2-байтной длиной впереди, в ответ — так же (RFC 7858).
    fn dot(tls: &mut Tls, query: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut m = (query.len() as u16).to_be_bytes().to_vec();
        m.extend_from_slice(query);
        tls.write_all(&m)?;
        tls.flush()?;
        let mut len = [0u8; 2];
        tls.read_exact(&mut len)?;
        let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
        tls.read_exact(&mut r)?;
        Ok(r)
    }

    /// Обмен «сырым» DNS-сообщением. Одна повторная попытка на новом соединении.
    /// Сетевой обмен идёт без замка: запросы не выстраиваются в очередь за одним
    /// медленным или «мёртвым» соединением.
    pub fn exchange(&self, query: &[u8]) -> Result<Vec<u8>, String> {
        let proto = if self.tpl.dot { "DoT" } else { "DoH" };
        for attempt in 0..2 {
            // Первая попытка — на свободном соединении из пула, повтор — только на новом.
            let pooled = if attempt == 0 { self.pool.lock().unwrap().pop() } else { None };
            let mut tls = match pooled {
                Some(t) => t,
                None => self.connect().map_err(|e| format!("{proto} {}: {e}", self.tpl.host))?,
            };
            let r = if self.tpl.dot { Self::dot(&mut tls, query) } else { Self::post(&mut tls, &self.tpl, query) };
            match r {
                Ok(b) => {
                    let mut p = self.pool.lock().unwrap();
                    if p.len() < POOL {
                        p.push(tls);
                    }
                    return Ok(b);
                }
                Err(e) => {
                    if attempt == 1 {
                        return Err(format!("{proto} {}: {e}", self.tpl.host));
                    }
                }
            }
        }
        unreachable!()
    }

    /// Адреса одного типа и минимальный TTL.
    pub fn query(&self, name: &str, qtype: u16) -> Result<(Vec<IpAddr>, u32), String> {
        let q = build_query(0x4d00 + qtype, name, qtype)?;
        let r = self.exchange(&q)?;
        Ok(parse_answers(&r).unwrap_or_default())
    }

    /// A и AAAA.
    pub fn resolve(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        let mut out = Vec::new();
        for (i, qt) in [TYPE_A, TYPE_AAAA].into_iter().enumerate() {
            let q = build_query(0x4d00 + i as u16, name, qt)?;
            let r = self.exchange(&q)?;
            if let Some((ips, _)) = parse_answers(&r) {
                out.extend(ips);
            }
        }
        Ok(out)
    }
}

fn read_http_body(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(std::io::Error::other("HTTP header too large"));
        }
        let n = r.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "connection closed"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        return Err(std::io::Error::other(format!("HTTP {status}")));
    }
    let mut body = buf[head_end..].to_vec();
    let header = |name: &str| {
        head.lines().find_map(|l| l.strip_prefix(name).map(|v| v.trim_start_matches(':').trim().to_string()))
    };
    if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        while body.len() < len {
            let n = r.read(&mut tmp)?;
            if n == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short body"));
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(len);
        return Ok(body);
    }
    if header("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        return read_chunked(body, r);
    }
    Err(std::io::Error::other("HTTP response without length"))
}

fn read_chunked(mut raw: Vec<u8>, r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut more = |raw: &mut Vec<u8>| -> std::io::Result<()> {
        let n = r.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "chunked eof"));
        }
        raw.extend_from_slice(&tmp[..n]);
        Ok(())
    };
    loop {
        let line_end = loop {
            if let Some(p) = raw.windows(2).position(|w| w == b"\r\n") {
                break p;
            }
            more(&mut raw)?;
        };
        let size_str = String::from_utf8_lossy(&raw[..line_end]).to_string();
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| std::io::Error::other("bad chunk size"))?;
        raw.drain(..line_end + 2);
        if size == 0 {
            return Ok(out);
        }
        while raw.len() < size + 2 {
            more(&mut raw)?;
        }
        out.extend_from_slice(&raw[..size]);
        raw.drain(..size + 2);
    }
}

// ---------- кэширующий резолвер для прокси ----------

/// DoH с кэшем по TTL (30 с … 10 мин). Серверы опрашиваются параллельно, их
/// ответы объединяются: геораспределённые сайты (Facebook, Google) отдают разным
/// серверам разные адреса, и часть из них бывает заблокирована по IP.
/// Без IPv6 запрашивается только A — на одно обращение меньше.
pub struct CachedResolver {
    clients: Vec<Arc<DohClient>>,
    ipv6: bool,
    cache: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
    /// Неудач подряд (ни один сервер не ответил) и до какого момента DoH не пробовать.
    fails: AtomicU32,
    down_until: Mutex<Option<Instant>>,
    /// Имена, которые сейчас разрешаются: одновременные запросы одного имени ждут один ответ.
    inflight: Mutex<HashMap<String, Arc<Pending>>>,
}

/// Ответ, которого ждут несколько потоков.
#[derive(Default)]
struct Pending {
    done: Mutex<Option<Option<Vec<IpAddr>>>>,
    cv: std::sync::Condvar,
}

impl CachedResolver {
    /// Cloudflare, затем Google — по IP, без системного DNS.
    pub fn public(ipv6: bool) -> Self {
        let clients = [
            ("https://cloudflare-dns.com/dns-query", ["1.1.1.1", "1.0.0.1"]),
            ("https://dns.google/dns-query", ["8.8.8.8", "8.8.4.4"]),
        ]
        .iter()
        .filter_map(|(t, ips)| {
            let boot: Vec<IpAddr> = ips.iter().filter_map(|s| s.parse().ok()).collect();
            DohClient::new(t, &boot).ok().map(Arc::new)
        })
        .collect();
        CachedResolver {
            clients,
            ipv6,
            cache: Mutex::new(HashMap::new()),
            fails: AtomicU32::new(0),
            down_until: Mutex::new(None),
            inflight: Mutex::new(HashMap::new()),
        }
    }

    pub fn cached(&self, name: &str) -> Option<Vec<IpAddr>> {
        let c = self.cache.lock().unwrap();
        c.get(name).filter(|(_, exp)| *exp > Instant::now()).map(|(ips, _)| ips.clone())
    }

    pub fn resolve(&self, name: &str) -> Option<Vec<IpAddr>> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if let Some(ips) = self.cached(&name) {
            return Some(ips);
        }
        // DoH недавно не отвечал ни разу подряд — сразу «нет»: вызывающий пойдёт в
        // системный DNS, а не будет ждать таймаута на каждом новом сайте.
        if self.down_until.lock().unwrap().is_some_and(|t| t > Instant::now()) {
            return None;
        }
        // То же имя уже разрешается — ждём его ответа.
        let (pending, mine) = {
            let mut m = self.inflight.lock().unwrap();
            match m.get(&name) {
                Some(p) => (p.clone(), false),
                None => {
                    let p = Arc::new(Pending::default());
                    m.insert(name.clone(), p.clone());
                    (p, true)
                }
            }
        };
        if !mine {
            let g = pending.done.lock().unwrap();
            let (g, _) = pending.cv.wait_timeout_while(g, TIMEOUT + Duration::from_secs(1), |d| d.is_none()).unwrap();
            return g.clone().flatten();
        }
        let r = self.resolve_now(&name);
        *pending.done.lock().unwrap() = Some(r.clone());
        pending.cv.notify_all();
        self.inflight.lock().unwrap().remove(&name);
        r
    }

    fn resolve_now(&self, name: &str) -> Option<Vec<IpAddr>> {
        let name = name.to_string();
        let types: Vec<u16> = if self.ipv6 { vec![TYPE_A, TYPE_AAAA] } else { vec![TYPE_A] };
        let (tx, rx) = std::sync::mpsc::channel();
        for c in &self.clients {
            let (c, tx, name, types) = (c.clone(), tx.clone(), name.clone(), types.clone());
            std::thread::spawn(move || {
                for qt in types {
                    let _ = tx.send(c.query(&name, qt));
                }
            });
        }
        drop(tx);
        let mut ips: Vec<IpAddr> = Vec::new();
        let mut ttl = u32::MAX;
        let mut answered = false;
        let deadline = Instant::now() + TIMEOUT;
        // Ждём все ответы, но не дольше таймаута; если что-то уже есть —
        // медленный сервер ждём не больше 300 мс.
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let wait = if ips.is_empty() { left } else { left.min(Duration::from_millis(300)) };
            match rx.recv_timeout(wait) {
                Ok(Ok((v, t))) => {
                    answered = true;
                    if !v.is_empty() {
                        ttl = ttl.min(t);
                    }
                    for ip in v {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
                Ok(Err(_)) => {}
                Err(_) => break,
            }
        }
        if answered {
            self.fails.store(0, Ordering::SeqCst);
        } else if self.fails.fetch_add(1, Ordering::SeqCst) + 1 >= DOH_FAILS {
            self.fails.store(0, Ordering::SeqCst);
            *self.down_until.lock().unwrap() = Some(Instant::now() + DOH_COOLDOWN);
        }
        if ips.is_empty() {
            return None;
        }
        let ttl = if ttl == u32::MAX { 30 } else { ttl.clamp(30, 600) };
        let mut cache = self.cache.lock().unwrap();
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(name, (ips.clone(), Instant::now() + Duration::from_secs(ttl as u64)));
        Some(ips)
    }

    pub fn len(&self) -> usize {
        self.cache.lock().unwrap().len()
    }
}

// ---------- локальный резолвер ----------

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct StubStats {
    pub queries: u64,
    pub cached: u64,
    /// Запросов HTTPS-записей (с ключами ECH), на которые отдан пустой ответ.
    pub ech_stripped: u64,
    pub errors: u64,
    pub last_error: Option<String>,
    pub ipv6: bool,
    /// Адрес петли, на котором слушает резолвер.
    pub addr: String,
    pub template: String,
}

struct Shared {
    client: DohClient,
    cache: Mutex<HashMap<Vec<u8>, (Vec<u8>, Instant)>>,
    queries: AtomicU64,
    cached: AtomicU64,
    ech_stripped: AtomicU64,
    errors: AtomicU64,
    last_error: Mutex<Option<String>>,
}

/// Тип записи HTTPS (RFC 9460): в ней сайты за CDN публикуют ключ ECH.
pub const QTYPE_HTTPS: u16 = 65;

/// Тип запроса из первого вопроса DNS-сообщения.
pub fn query_type(q: &[u8]) -> Option<u16> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) == 0 {
        return None;
    }
    let mut i = 12;
    loop {
        let l = *q.get(i)? as usize;
        if l == 0 {
            i += 1;
            break;
        }
        if l & 0xc0 != 0 {
            i += 2;
            break;
        }
        i += 1 + l;
    }
    Some(u16::from_be_bytes([*q.get(i)?, *q.get(i + 1)?]))
}

/// Ответ без записей (NOERROR/NODATA) на тот же вопрос.
pub fn empty_answer(q: &[u8]) -> Vec<u8> {
    let mut r = q.to_vec();
    // QR=1, RD как в запросе; RA=1, RCODE=0; ANCOUNT=NSCOUNT=ARCOUNT=0.
    r[2] = 0x80 | (q[2] & 0x01);
    r[3] = 0x80;
    for b in &mut r[6..12] {
        *b = 0;
    }
    // Хвост после вопроса (например, EDNS) не нужен: ARCOUNT=0.
    if let Some(end) = question_end(q) {
        r.truncate(end);
    }
    r
}

fn question_end(q: &[u8]) -> Option<usize> {
    let mut i = 12;
    loop {
        let l = *q.get(i)? as usize;
        if l == 0 {
            i += 1;
            break;
        }
        if l & 0xc0 != 0 {
            i += 2;
            break;
        }
        i += 1 + l;
    }
    (i + 4 <= q.len()).then_some(i + 4)
}

impl Shared {
    fn answer(&self, query: &[u8]) -> Vec<u8> {
        self.queries.fetch_add(1, Ordering::Relaxed);
        if query.len() < 12 {
            return Vec::new();
        }
        // Ключ ECH из HTTPS-записи заставляет браузер слать ClientHello с именем
        // cloudflare-ech.com, а такие ТСПУ отбрасывает (с ноября 2024). Без записи
        // браузер шлёт обычный ClientHello с именем сайта — его можно обойти.
        if query_type(query) == Some(QTYPE_HTTPS) {
            self.ech_stripped.fetch_add(1, Ordering::Relaxed);
            return empty_answer(query);
        }
        let key = query[2..].to_vec();
        if let Some((resp, exp)) = self.cache.lock().unwrap().get(&key) {
            if *exp > Instant::now() {
                self.cached.fetch_add(1, Ordering::Relaxed);
                let mut r = resp.clone();
                r[..2].copy_from_slice(&query[..2]);
                return r;
            }
        }
        match self.client.exchange(query) {
            Ok(mut r) if r.len() >= 12 => {
                r[..2].copy_from_slice(&query[..2]);
                let ttl = parse_answers(&r).map(|(_, t)| t).unwrap_or(0).clamp(10, 300);
                let mut c = self.cache.lock().unwrap();
                if c.len() > 4096 {
                    c.clear();
                }
                c.insert(key, (r.clone(), Instant::now() + Duration::from_secs(ttl as u64)));
                r
            }
            Ok(_) => servfail(query),
            Err(e) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                *self.last_error.lock().unwrap() = Some(e);
                servfail(query)
            }
        }
    }
}

pub struct Stub {
    stop: Arc<AtomicBool>,
    shared: Arc<Shared>,
    ipv6: bool,
    addr: std::net::Ipv4Addr,
}

/// Адреса петли по порядку: 127.0.0.1:53 часто занят (Hyper-V/ICS, другие DNS-прокси).
pub const LOOPBACKS: [[u8; 4]; 4] = [[127, 0, 0, 1], [127, 0, 0, 53], [127, 53, 53, 53], [127, 0, 53, 1]];

impl Stub {
    /// Занять порт 53 на первом свободном адресе петли (UDP и TCP) и на [::1], если получится.
    pub fn start(client: DohClient) -> Result<Stub, String> {
        let mut bound = None;
        let mut last = String::new();
        for o in LOOPBACKS {
            let a = SocketAddr::from((o, 53));
            match (UdpSocket::bind(a), TcpListener::bind(a)) {
                (Ok(u), Ok(t)) => {
                    bound = Some((std::net::Ipv4Addr::from(o), u, t));
                    break;
                }
                (Err(e), _) | (_, Err(e)) => last = e.to_string(),
            }
        }
        let Some((addr, u4, t4)) = bound else {
            return Err(crate::tr!(
                "порт 53 занят на всех адресах 127.x ({last}) — закройте другой DNS-сервер",
                "port 53 is busy on every 127.x address ({last}) — close the other DNS server"
            ));
        };
        let u6 = UdpSocket::bind("[::1]:53").ok();
        let t6 = TcpListener::bind("[::1]:53").ok();
        let ipv6 = u6.is_some() && t6.is_some();
        let stop = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Shared {
            client,
            cache: Mutex::new(HashMap::new()),
            queries: AtomicU64::new(0),
            cached: AtomicU64::new(0),
            ech_stripped: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            last_error: Mutex::new(None),
        });
        for u in std::iter::once(u4).chain(u6.filter(|_| ipv6)) {
            let (stop, shared) = (stop.clone(), shared.clone());
            std::thread::spawn(move || udp_loop(u, stop, shared));
        }
        for t in std::iter::once(t4).chain(t6.filter(|_| ipv6)) {
            let (stop, shared) = (stop.clone(), shared.clone());
            std::thread::spawn(move || tcp_loop(t, stop, shared));
        }
        Ok(Stub { stop, shared, ipv6, addr })
    }

    pub fn addr(&self) -> std::net::Ipv4Addr {
        self.addr
    }

    pub fn ipv6(&self) -> bool {
        self.ipv6
    }

    pub fn stats(&self) -> StubStats {
        StubStats {
            queries: self.shared.queries.load(Ordering::Relaxed),
            cached: self.shared.cached.load(Ordering::Relaxed),
            ech_stripped: self.shared.ech_stripped.load(Ordering::Relaxed),
            errors: self.shared.errors.load(Ordering::Relaxed),
            last_error: self.shared.last_error.lock().unwrap().clone(),
            ipv6: self.ipv6,
            addr: self.addr.to_string(),
            template: self.shared.client.template.clone(),
        }
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn udp_loop(sock: UdpSocket, stop: Arc<AtomicBool>, shared: Arc<Shared>) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(300)));
    let sock = Arc::new(sock);
    let inflight = Arc::new(AtomicUsize::new(0));
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::SeqCst) {
        let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
        let q = buf[..n].to_vec();
        // Сервер не отвечает, а Windows повторяет запросы — потоки не копим.
        if inflight.load(Ordering::SeqCst) >= STUB_INFLIGHT {
            let _ = sock.send_to(&servfail(&q), from);
            continue;
        }
        inflight.fetch_add(1, Ordering::SeqCst);
        let (sock, shared, inflight) = (sock.clone(), shared.clone(), inflight.clone());
        std::thread::spawn(move || {
            struct Done(Arc<AtomicUsize>);
            impl Drop for Done {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _done = Done(inflight);
            let mut r = shared.answer(&q);
            if r.is_empty() {
                return;
            }
            // Без EDNS клиент ждёт не больше 512 байт: обрезаем и ставим TC — он повторит по TCP.
            if r.len() > 512 && !has_opt(&q) {
                r = servfail(&q);
                r[2] |= 0x02;
                r[3] &= 0xF0;
            }
            let _ = sock.send_to(&r, from);
        });
    }
}

/// Есть ли в запросе OPT-запись (EDNS) — тогда UDP-ответ может быть больше 512 байт.
fn has_opt(q: &[u8]) -> bool {
    u16_at(q, 10).is_some_and(|ar| ar > 0)
}

fn tcp_loop(l: TcpListener, stop: Arc<AtomicBool>, shared: Arc<Shared>) {
    let _ = l.set_nonblocking(true);
    while !stop.load(Ordering::SeqCst) {
        match l.accept() {
            Ok((mut s, _)) => {
                let shared = shared.clone();
                std::thread::spawn(move || {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                    loop {
                        let mut len = [0u8; 2];
                        if s.read_exact(&mut len).is_err() {
                            return;
                        }
                        let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                        if s.read_exact(&mut q).is_err() {
                            return;
                        }
                        let r = shared.answer(&q);
                        let mut out = (r.len() as u16).to_be_bytes().to_vec();
                        out.extend_from_slice(&r);
                        if s.write_all(&out).is_err() {
                            return;
                        }
                    }
                });
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_layout() {
        let q = build_query(0x1234, "dns.google", TYPE_A).unwrap();
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&q[12..], b"\x03dns\x06google\x00\x00\x01\x00\x01");
        assert!(build_query(1, "a..b", TYPE_A).is_err());
    }

    #[test]
    fn parse_compressed_answers() {
        // Ответ на example.com A/AAAA: имя в ответах — указатель на вопрос (0xC00C).
        let mut m = build_query(7, "example.com", TYPE_A).unwrap();
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 2; // ancount
        m.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        m.extend_from_slice(&[0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16]);
        m.extend_from_slice(&[0x26, 0x06, 0x28, 0, 0x02, 0x20, 0, 1, 0x2, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46]);
        let (ips, ttl) = parse_answers(&m).unwrap();
        assert_eq!(ips, vec!["93.184.216.34".parse::<IpAddr>().unwrap(), "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()]);
        assert_eq!(ttl, 30);
        assert!(parse_answers(&m[..20]).is_none());
    }

    #[test]
    fn servfail_keeps_id() {
        let q = build_query(0xBEEF, "a.b", TYPE_A).unwrap();
        let r = servfail(&q);
        assert_eq!(&r[..2], &[0xBE, 0xEF]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(r[3] & 0x0F, 2);
    }

    #[test]
    fn templates() {
        assert_eq!(
            parse_template("https://dns.google/dns-query").unwrap(),
            Template { host: "dns.google".into(), port: 443, path: "/dns-query".into(), dot: false }
        );
        assert_eq!(
            parse_template("tls://dns.quad9.net").unwrap(),
            Template { host: "dns.quad9.net".into(), port: 853, path: String::new(), dot: true }
        );
        assert_eq!(parse_template("tls://common.dot.dns.yandex.net:8853").unwrap().port, 8853);
        assert!(parse_template("tls://").is_err());
        assert!(parse_template("tls://a b").is_err());
        assert_eq!(parse_template("https://h:8443/q{?dns}").unwrap().port, 8443);
        assert_eq!(parse_template("https://h").unwrap().path, "/dns-query");
        assert!(parse_template("http://h/q").is_err());
    }

    #[test]
    fn http_bodies() {
        let mut r: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcEXTRA";
        assert_eq!(read_http_body(&mut r).unwrap(), b"abc");
        let mut r: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(read_http_body(&mut r).unwrap(), b"abcde");
        let mut r: &[u8] = b"HTTP/1.1 400 Bad\r\nContent-Length: 0\r\n\r\n";
        assert!(read_http_body(&mut r).is_err());
    }

    /// Сеть: настоящий DoH-запрос к Cloudflare. Ничего в системе не меняет.
    #[test]
    #[ignore]
    fn live_resolve() {
        let c = DohClient::new("https://cloudflare-dns.com/dns-query", &["1.1.1.1".parse().unwrap()]).unwrap();
        let ips = c.resolve("example.com").unwrap();
        println!("{ips:?}");
        assert!(!ips.is_empty());
    }

    /// Сеть: кэширующий резолвер (DOH_NAME, по умолчанию www.instagram.com).
    #[test]
    #[ignore]
    fn live_cached() {
        let n = std::env::var("DOH_NAME").unwrap_or_else(|_| "www.instagram.com".into());
        let r = CachedResolver::public(false);
        let c = DohClient::new("https://cloudflare-dns.com/dns-query", &["1.1.1.1".parse().unwrap()]).unwrap();
        println!("A: {:?}", c.query(&n, TYPE_A));
        println!("cached: {:?}", r.resolve(&n));
    }

    /// DoT поверх локальной «петли»: сервер с самоподписанным сертификатом не
    /// примется, поэтому проверяем только формат обмена на моке потока.
    #[test]
    fn dot_framing() {
        struct Duplex(std::io::Cursor<Vec<u8>>, Vec<u8>);
        impl Read for Duplex {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(b)
            }
        }
        impl Write for Duplex {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.1.write(b)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let q = build_query(7, "a.b", TYPE_A).unwrap();
        let mut answer = vec![0, 3];
        answer.extend_from_slice(b"xyz");
        let mut d = Duplex(std::io::Cursor::new(answer), Vec::new());
        // Та же логика, что в DohClient::dot, но на обобщённом потоке.
        let mut m = (q.len() as u16).to_be_bytes().to_vec();
        m.extend_from_slice(&q);
        d.write_all(&m).unwrap();
        let mut len = [0u8; 2];
        d.read_exact(&mut len).unwrap();
        let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
        d.read_exact(&mut r).unwrap();
        assert_eq!(&d.1[..2], &(q.len() as u16).to_be_bytes());
        assert_eq!(r, b"xyz");
    }

    /// Сеть: резолвер на 127.0.0.1:53 отвечает по UDP и TCP. Адаптеры не трогает.
    #[test]
    fn https_records_are_emptied() {
        let q = build_query(0x1234, "www.cloudflare.com", QTYPE_HTTPS).unwrap();
        assert_eq!(query_type(&q), Some(QTYPE_HTTPS));
        assert_eq!(query_type(&build_query(1, "a.ru", 1).unwrap()), Some(1));
        let r = empty_answer(&q);
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(r[3] & 0x0f, 0);
        assert_eq!(&r[6..12], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(u16::from_be_bytes([r[4], r[5]]), 1);
        assert_eq!(r.len(), q.len());
        assert!(parse_answers(&r).is_none_or(|(ips, _)| ips.is_empty()));
    }

    #[test]
    #[ignore]
    fn live_stub() {
        let c = DohClient::new("https://dns.google/dns-query", &["8.8.8.8".parse().unwrap()]).unwrap();
        let stub = Stub::start(c).unwrap();
        let q = build_query(0x5151, "youtube.com", TYPE_A).unwrap();
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        u.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        let at = SocketAddr::from((stub.addr(), 53));
        println!("stub at {at}");
        u.send_to(&q, at).unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = u.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..2], &[0x51, 0x51]);
        println!("udp: {:?}", parse_answers(&buf[..n]));
        // Повтор — из кэша.
        u.send_to(&q, at).unwrap();
        u.recv_from(&mut buf).unwrap();
        let mut t = TcpStream::connect(at).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        let mut m = (q.len() as u16).to_be_bytes().to_vec();
        m.extend_from_slice(&q);
        t.write_all(&m).unwrap();
        let mut len = [0u8; 2];
        t.read_exact(&mut len).unwrap();
        let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
        t.read_exact(&mut r).unwrap();
        println!("tcp: {:?}", parse_answers(&r));
        let st = stub.stats();
        println!("{st:?}");
        assert_eq!((st.queries, st.cached, st.errors), (3, 2, 0));
    }
}
