//! Проверка скорости Telegram: задержка до дата-центров, скачивание картинки с
//! telegram.org (~31 МБ) и отправка 10 МБ на сервер загрузки. Замедление
//! провайдером видно как низкая скорость или обрыв (передача встаёт).
//! Цели и методика — из dpi-detector (github.com/Runnin4ik/dpi-detector, MIT).
//!
//! Идёт напрямую, мимо прокси: меряется именно канал провайдера. Если zapret2
//! включён и режет трафик Telegram, он влияет на результат.

use serde::Serialize;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const DOWNLOAD_URL: &str = "https://telegram.org/img/Telegram200million.png";
/// Сервер загрузки файлов (DC2). Сертификат на адрес не выписан — без проверки:
/// отправляются только случайные байты.
const UPLOAD_URL: &str = "https://149.154.167.220/upload";
const UPLOAD_BYTES: usize = 10 * 1024 * 1024;
/// Предел на каждую передачу.
const MAX_SECS: u32 = 25;
/// Передача встала: меньше 1 КБ/с дольше 6 с.
const STALL_SECS: u32 = 6;

#[derive(Debug, Clone, Serialize)]
pub struct Dc {
    pub dc: i32,
    pub ip: String,
    pub ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Передача завершилась.
    Ok,
    /// Не завершилась за отведённое время, но шла.
    Slow,
    /// Встала посреди передачи (замедление до нуля или обрыв).
    Stalled,
    /// Не прошло ни байта.
    Blocked,
}

#[derive(Debug, Clone, Serialize)]
pub struct Transfer {
    pub status: Status,
    pub bytes: u64,
    pub secs: f64,
    /// Средняя скорость, байт/с.
    pub bps: f64,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub dcs: Vec<Dc>,
    pub download: Transfer,
    pub upload: Transfer,
}

fn ping(ip: &str) -> Option<u64> {
    let addr: SocketAddr = format!("{ip}:443").parse().ok()?;
    let t0 = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok().map(|_| t0.elapsed().as_millis() as u64)
}

/// Итог передачи по коду curl, байтам и времени (чистая функция — под тестами).
pub fn judge(code: i32, bytes: u64, secs: f64) -> Status {
    if bytes == 0 {
        return Status::Blocked;
    }
    match code {
        0 => Status::Ok,
        // 28 — таймаут: либо общий предел (шло, но медленно), либо скорость упала до нуля.
        28 if secs >= (MAX_SECS - 1) as f64 => Status::Slow,
        _ => Status::Stalled,
    }
}

/// `-w` для curl: байты, время, код HTTP.
fn parse_w(out: &str) -> (u64, f64) {
    let mut it = out.split_whitespace();
    let bytes = it.next().and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0) as u64;
    let secs = it.next().and_then(|x| x.replace(',', ".").parse().ok()).unwrap_or(0.0);
    (bytes, secs)
}

fn transfer(upload: bool) -> Transfer {
    let mut cmd = crate::util::curl();
    cmd.args(["-s", "-S", "-o", "NUL", "-m", &MAX_SECS.to_string(), "--speed-limit", "1024", "--speed-time", &STALL_SECS.to_string()]);
    let file = upload.then(|| crate::secure::tmp_path("tgup", "bin"));
    if let Some(f) = &file {
        // Случайные байты (xorshift): сжатие и кеши не помогут.
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15 ^ crate::util::now_secs();
        let mut data = vec![0u8; UPLOAD_BYTES];
        for c in data.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            c.copy_from_slice(&x.to_le_bytes()[..c.len()]);
        }
        if let Err(e) = std::fs::write(f, &data) {
            return Transfer { status: Status::Blocked, bytes: 0, secs: 0.0, bps: 0.0, detail: Some(e.to_string()) };
        }
        cmd.args(["-k", "-X", "POST", "-H", "Content-Type: application/octet-stream", "--data-binary"]).arg(format!("@{}", f.display()));
        cmd.args(["-w", "%{size_upload} %{time_total}", "--", UPLOAD_URL]);
    } else {
        cmd.args(["-w", "%{size_download} %{time_total}", "--", DOWNLOAD_URL]);
    }
    let out = cmd.output();
    if let Some(f) = &file {
        let _ = std::fs::remove_file(f);
    }
    let out = match out {
        Ok(o) => o,
        Err(e) => return Transfer { status: Status::Blocked, bytes: 0, secs: 0.0, bps: 0.0, detail: Some(format!("curl.exe: {e}")) },
    };
    let code = out.status.code().unwrap_or(-1);
    let (bytes, secs) = parse_w(&String::from_utf8_lossy(&out.stdout));
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Transfer {
        status: judge(code, bytes, secs),
        bytes,
        secs,
        bps: if secs > 0.0 { bytes as f64 / secs } else { 0.0 },
        detail: (!err.is_empty()).then_some(err),
    }
}

pub fn run() -> Report {
    let pings: Vec<_> = (1..=5)
        .filter_map(|dc| crate::telegram::dc_ip(dc, false).map(|ip| (dc, ip)))
        .map(|(dc, ip)| (dc, ip, std::thread::spawn(move || ping(ip))))
        .collect();
    let dcs = pings.into_iter().map(|(dc, ip, h)| Dc { dc, ip: ip.to_string(), ms: h.join().ok().flatten() }).collect();
    // Друг за другом: параллельно они делили бы канал и мерили друг друга.
    let download = transfer(false);
    let upload = transfer(true);
    Report { dcs, download, upload }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judging() {
        assert_eq!(judge(0, 31_000_000, 4.0), Status::Ok);
        assert_eq!(judge(28, 0, 25.0), Status::Blocked);
        assert_eq!(judge(7, 0, 0.1), Status::Blocked);
        assert_eq!(judge(28, 5_000_000, 25.0), Status::Slow);
        assert_eq!(judge(28, 120_000, 8.0), Status::Stalled);
        assert_eq!(judge(56, 700_000, 3.0), Status::Stalled);
        assert_eq!(parse_w("31457280 4,250000"), (31457280, 4.25));
        assert_eq!(parse_w("0.000 0.5"), (0, 0.5));
        assert_eq!(parse_w(""), (0, 0.0));
    }

    /// Сеть: `cargo test live_tgspeed -- --ignored --nocapture`. Только чтение и
    /// отправка случайных байт на сервер загрузки Telegram.
    #[test]
    #[ignore]
    fn live_tgspeed() {
        println!("{:#?}", run());
    }
}
