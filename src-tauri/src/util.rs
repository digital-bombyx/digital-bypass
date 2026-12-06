use std::path::Path;
use std::process::{Command, Output};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// CREATE_NO_WINDOW: дочерние консольные процессы без мигающих окон.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Поместить само приложение в Job Object, который при закрытии завершает всех
/// участников. Запущенные нами xray, tor, lyrebird, winws2 попадают в него сами
/// (дочерние процессы наследуют задание): если приложение упадёт, Windows их
/// завершит — иначе, например, xray в режиме TUN продолжал бы держать весь
/// интернет ПК. Кому надо пережить приложение (проводник, ссылки), запускаются
/// через `detached`.
#[cfg(windows)]
pub fn kill_children_on_exit() {
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        let ok = SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info as *const _ as *const _, std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32);
        if ok != 0 {
            // Дескриптор не закрываем: его закроет Windows при завершении процесса.
            AssignProcessToJobObject(job, GetCurrentProcess());
        }
    }
}

/// Запустить процесс, который должен пережить приложение (проводник, обработчик
/// ссылок): вне Job Object из `kill_children_on_exit`. Если внешнее задание
/// (например, планировщика при автозапуске) выход не разрешает — запуск как обычно.
pub fn spawn_detached(program: impl AsRef<std::ffi::OsStr>, args: &[&str]) -> std::io::Result<()> {
    let mut cmd = Command::new(program.as_ref());
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(0x0100_0000); // CREATE_BREAKAWAY_FROM_JOB
    match cmd.spawn() {
        Ok(_) => Ok(()),
        Err(_) => Command::new(program).args(args).spawn().map(|_| ()),
    }
}

/// Паника в release (panic = abort) закрывает приложение молча — пишем
/// причину и место в `%LOCALAPPDATA%\dev.digitalbombyx.digitalbypass\crash.log`.
static ON_CRASH: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>> = std::sync::OnceLock::new();

/// Что сделать при панике перед аварийным завершением (`panic = "abort"`):
/// вернуть системный прокси и DNS адаптера, иначе до следующего запуска
/// интернет указывает на мёртвый адрес.
pub fn on_crash(f: impl Fn() + Send + Sync + 'static) {
    let _ = ON_CRASH.set(Box::new(f));
}

pub fn log_panics() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let dir = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir).join("dev.digitalbombyx.digitalbypass");
        let _ = std::fs::create_dir_all(&dir);
        let line = format!("{} v{} {}: {info}\n", now_secs(), env!("CARGO_PKG_VERSION"), std::thread::current().name().unwrap_or("?"));
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("crash.log")) {
            use std::io::Write;
            let _ = f.write_all(line.as_bytes());
        }
        if let Some(f) = ON_CRASH.get() {
            f();
        }
        prev(info);
    }));
}

/// Команда без консольного окна.
pub fn hidden(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// curl.exe без окна и без чужих настроек. `-q` (обязательно первым) не даёт
/// читать `.curlrc`/`_curlrc` пользователя: приложение работает с правами
/// администратора, а такой файл может включить `insecure`, свой `proxy` или
/// `output` в любой файл. Протоколы — только http и https, и для редиректов.
pub fn curl() -> Command {
    let mut cmd = hidden(system32("curl.exe"));
    cmd.args(["-q", "--proto", "=http,https", "--proto-redir", "=http,https"]);
    cmd
}

/// Запустить скрытую команду и вернуть вывод.
pub fn run_hidden(program: &str, args: &[&str]) -> std::io::Result<Output> {
    hidden(program).args(args).output()
}

/// Путь к системному exe (System32), чтобы не зависеть от PATH.
pub fn system32(exe: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let p = Path::new(&root).join("System32").join(exe);
    if p.is_file() {
        p.to_string_lossy().into_owned()
    } else {
        exe.to_string()
    }
}

/// Прочитать текстовый файл, терпимо к BOM и не-UTF8.
pub fn read_text(path: &Path) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

/// Запись с CRLF, как пишут bat-скрипты.
pub fn write_crlf(path: &Path, lines: &[String]) -> std::io::Result<()> {
    let mut s = String::new();
    for l in lines {
        s.push_str(l);
        s.push_str("\r\n");
    }
    std::fs::write(path, s)
}

/// Почему не скачался внешний источник — по коду выхода curl и HTTP-статусу.
pub fn fetch_reason(curl_code: i32, http: u16, timeout: u32) -> String {
    match (curl_code, http) {
        (_, 404 | 410) => crate::tr!(
            "файла больше нет (HTTP {http}) — источник переехал или удалён, нужна новая версия приложения",
            "the file is gone (HTTP {http}) — the source moved or was deleted, a newer app version is needed"
        ),
        (_, 429) => crate::tr!("слишком много запросов (HTTP 429) — попробуйте позже", "too many requests (HTTP 429) — try later"),
        (_, h) if h >= 400 => crate::tr!("сервер ответил HTTP {h}", "the server answered HTTP {h}"),
        (6, _) => crate::tr!("имя сервера не найдено (DNS) — нет интернета или DNS подменён", "server name not found (DNS) — no internet or DNS is spoofed"),
        (7, _) => crate::tr!("сервер не принимает соединение — адрес заблокирован или недоступен", "the server refuses the connection — the address is blocked or down"),
        (28, _) => crate::tr!("нет ответа за {timeout} с — источник, похоже, заблокирован", "no answer in {timeout} s — the source seems blocked"),
        (35 | 52 | 56, _) => crate::tr!("соединение оборвано — похоже на блокировку по DPI", "the connection was cut — looks like DPI blocking"),
        (60, _) => crate::tr!("чужой сертификат — ответ подменён (провайдер или антивирус)", "a foreign certificate — the answer is spoofed (ISP or antivirus)"),
        (c, _) => format!("curl {c}"),
    }
}

/// Скачать внешний источник (curl.exe). Не вышло напрямую — повтор через
/// прокси-обходчик (`proxy`), системный прокси Windows (VPN в режиме прокси:
/// curl его сам не видит), запущенные Xray и Tor. Ошибка называет источник,
/// адрес и причину по каждому пути.
pub fn fetch(name: &str, url: &str, timeout: u32, proxy: Option<u16>) -> Result<String, String> {
    fetch_full(name, url, timeout, proxy, None).map(|(b, _)| b)
}

/// Как `fetch`, но ещё и заголовки ответа (последнего после редиректов) и свой User-Agent.
pub fn fetch_full(name: &str, url: &str, timeout: u32, proxy: Option<u16>, ua: Option<&str>) -> Result<(String, String), String> {
    fetch_req(name, url, timeout, proxy, ua, None)
}

/// POST с JSON-телом (`content_type`, тело) — как `fetch`, с тем же запасным путём.
pub fn fetch_post(name: &str, url: &str, content_type: &str, body: &str, timeout: u32, proxy: Option<u16>) -> Result<String, String> {
    fetch_req(name, url, timeout, proxy, None, Some((content_type, body))).map(|(b, _)| b)
}

fn fetch_req(name: &str, url: &str, timeout: u32, proxy: Option<u16>, ua: Option<&str>, post: Option<(&str, &str)>) -> Result<(String, String), String> {
    let host = url.split("://").nth(1).and_then(|r| r.split(['/', '?']).next()).unwrap_or(url).to_string();
    let mut reasons = Vec::new();
    let routes = fetch_routes(proxy);
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(crate::tr!("{name}: адрес должен начинаться с http:// или https://", "{name}: the address must start with http:// or https://"));
    }
    // Заголовки — в файл со случайным именем в защищённой папке (curl пишет его с правами администратора).
    let hdr = crate::secure::tmp_path("hdr", "txt");
    for via in routes {
        let mut cmd = curl();
        cmd.args(["-sSL", "-m", &timeout.to_string(), "-w", "\n%{http_code}", "-D"]).arg(&hdr);
        if let Some(u) = ua {
            cmd.args(["-A", u]);
        }
        if let Some((_, x)) = &via {
            cmd.args(["-x", x]);
        }
        if let Some((ct, body)) = post {
            cmd.args(["-H", &format!("Content-Type: {ct}"), "--data-binary", body]);
        }
        let out = cmd.arg("--").arg(url).output().map_err(|e| format!("curl.exe: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let (body, code) = text.rsplit_once('\n').unwrap_or(("", text.as_str()));
        let http: u16 = code.trim().parse().unwrap_or(0);
        let headers = std::fs::read_to_string(&hdr).unwrap_or_default();
        let _ = std::fs::remove_file(&hdr);
        if out.status.success() && (200..300).contains(&http) {
            // После редиректов в файле несколько блоков — нужен последний.
            let last = headers.rsplit("\r\n\r\n").find(|b| b.trim_start().starts_with("HTTP/")).unwrap_or(&headers).to_string();
            return Ok((body.to_string(), last));
        }
        let reason = fetch_reason(out.status.code().unwrap_or(-1), http, timeout);
        reasons.push(match &via {
            Some((label, _)) => format!("{label}: {reason}"),
            None => reason,
        });
    }
    let why = reasons.join("; ");
    Err(crate::tr!("источник недоступен: {name} ({host}) — {why}", "source unavailable: {name} ({host}) — {why}"))
}

/// Пути скачивания по порядку: напрямую, затем запасные (подпись, адрес для `curl -x`).
fn fetch_routes(proxy: Option<u16>) -> Vec<Option<(String, String)>> {
    let mut v: Vec<Option<(String, String)>> = vec![None];
    let mut add = |label: String, x: String| {
        if !v.iter().flatten().any(|(_, y)| *y == x) {
            v.push(Some((label, x)));
        }
    };
    if let Some(p) = proxy {
        add(crate::tr!("через прокси-обходчик", "through the bypass proxy"), format!("http://127.0.0.1:{p}"));
    }
    let sys = crate::proxy::system_current();
    if sys.enable != 0 {
        if let Some(x) = sys.server.as_deref().and_then(system_proxy_url) {
            add(crate::tr!("через системный прокси", "through the system proxy"), x);
        }
    }
    if let Some(p) = crate::xray::ready_port() {
        add(crate::tr!("через Xray", "through Xray"), format!("http://127.0.0.1:{p}"));
    }
    if let Some(p) = crate::tor::ready_port() {
        add(crate::tr!("через Tor", "through Tor"), format!("socks5h://127.0.0.1:{p}"));
    }
    v
}

/// `ProxyServer` из настроек Windows → адрес для `curl -x`: `host:port` или
/// `http=…;https=…;socks=…` (берём https, затем http, затем socks).
fn system_proxy_url(server: &str) -> Option<String> {
    let server = server.trim();
    if server.is_empty() {
        return None;
    }
    if !server.contains('=') {
        return Some(if server.contains("://") { server.to_string() } else { format!("http://{server}") });
    }
    let part = |k: &str| server.split(';').find_map(|p| p.trim().strip_prefix(k).map(|v| v.trim().to_string())).filter(|v| !v.is_empty());
    part("https=").or_else(|| part("http=")).map(|v| format!("http://{v}")).or_else(|| part("socks=").map(|v| format!("socks5h://{v}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_proxy_urls() {
        assert_eq!(system_proxy_url("127.0.0.1:10809").as_deref(), Some("http://127.0.0.1:10809"));
        assert_eq!(system_proxy_url("http=1.2.3.4:80;https=1.2.3.4:443").as_deref(), Some("http://1.2.3.4:443"));
        assert_eq!(system_proxy_url("socks=127.0.0.1:1080").as_deref(), Some("socks5h://127.0.0.1:1080"));
        assert_eq!(system_proxy_url(" "), None);
    }

    #[test]
    fn fetch_reasons() {
        assert!(fetch_reason(22, 404, 15).contains("404"));
        assert!(fetch_reason(28, 0, 15).contains("15"));
        assert!(fetch_reason(6, 0, 15).contains("DNS"));
        assert!(fetch_reason(35, 0, 15).contains("DPI"));
        assert_eq!(fetch_reason(99, 0, 15), "curl 99");
    }

    /// `cargo test live_fetch -- --ignored --nocapture` — сеть.
    #[test]
    #[ignore]
    fn live_fetch() {
        let e = fetch("test", "https://raw.githubusercontent.com/Delta-Kronecker/Tor-Bridges-Collector/refs/heads/main/bridge/obfs4_tested.txt", 15, None).unwrap_err();
        println!("{e}");
        assert!(e.contains("404") && e.contains("raw.githubusercontent.com"));
        // Причина зависит от сети: часть роутеров отвечает адресом даже на несуществующие имена.
        let e = fetch("test", "https://nonexistent.invalid/x", 5, None).unwrap_err();
        println!("{e}");
        assert!(e.contains("nonexistent.invalid") && !e.ends_with("— "));
        assert!(fetch("test", "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/README.md", 15, None).unwrap().contains("Tor"));
    }
}

/// Секунды Unix-времени.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
