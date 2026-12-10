use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub zapret_dir: Option<String>,
    /// Выбранная стратегия (имя bat-файла).
    pub strategy: Option<String>,
    /// Обход был включён при выходе — включить снова при старте.
    pub last_enabled: bool,
    /// process | service
    pub mode: String,
    pub close_to_tray: bool,
    pub test_timeout: u32,
    pub test_parallel: usize,
    pub hosts_custom: Vec<crate::hosts::Entry>,
    /// ru | en
    pub language: String,
    /// dark | light | system
    pub theme: String,
    /// Локальный прокси-обходчик.
    pub proxy: crate::proxy::Config,
    /// Прокси был включён при выходе — включить при старте.
    pub proxy_enabled: bool,
    /// Системный прокси до нашего — пока наш прописан в Windows.
    pub proxy_prev: Option<crate::proxy::SystemProxy>,
    /// Активный локальный DoH-резолвер (пока он прописан на адаптере).
    pub dns_stub: Option<crate::dns::StubConfig>,
    /// Размер и положение окна (физические пиксели) — восстанавливаются при запуске.
    pub window: Option<WindowGeom>,
    /// Telegram-прокси (MTProto → WebSocket).
    pub tg: crate::telegram::Config,
    /// Включение по сети.
    pub net: crate::netrules::NetRules,
    /// MCP-сервер для ИИ-ассистентов.
    pub mcp: crate::mcp::Settings,
    /// Дополнения к стратегиям zapret2.
    pub addons: crate::addons::Addons,
    /// Tor (мосты, транспорт).
    pub tor: crate::tor::Config,
    /// Xray (серверы, подписки, маршрутизация).
    pub xray: crate::xray::Config,
    /// Сайт не открылся через прокси-обходчик — уведомление Windows с выбором
    /// «через Xray / через Tor / ничего».
    pub fallback_notify: bool,
    /// Обход zapret2 (winws2) для серверов Xray и мостов Tor.
    pub srvdpi: crate::srvdpi::Config,
    /// Проверять обновления на GitHub (раз в сутки) и сообщать уведомлением.
    pub update_check: bool,
    /// Когда была последняя автопроверка (секунды Unix).
    pub update_last: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct WindowGeom {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub maximized: bool,
}

impl WindowGeom {
    /// Окно видно хотя бы на одном мониторе (заголовок в пределах экрана).
    /// Мониторы — (x, y, ширина, высота) в физических пикселях.
    pub fn visible_on(&self, monitors: &[(i32, i32, u32, u32)]) -> bool {
        let (px, py) = (self.x + 60, self.y + 12);
        self.width >= 200
            && self.height >= 150
            && monitors.iter().any(|&(mx, my, mw, mh)| px >= mx && py >= my && px < mx + mw as i32 && py < my + mh as i32)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            zapret_dir: None,
            strategy: None,
            last_enabled: false,
            mode: "process".into(),
            close_to_tray: true,
            test_timeout: 4,
            // Часть провайдеров ограничивает число TLS-соединений (~12) — не больше 8 потоков.
            test_parallel: 8,
            hosts_custom: vec![],
            language: "ru".into(),
            theme: "dark".into(),
            proxy: Default::default(),
            proxy_enabled: false,
            proxy_prev: None,
            dns_stub: None,
            window: None,
            tg: Default::default(),
            net: Default::default(),
            mcp: Default::default(),
            addons: Default::default(),
            tor: Default::default(),
            xray: Default::default(),
            fallback_notify: true,
            srvdpi: Default::default(),
            update_check: true,
            update_last: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_on_screen() {
        let mons = [(0, 0, 1920, 1080), (1920, 0, 2560, 1440)];
        let g = |x, y| WindowGeom { x, y, width: 1040, height: 680, maximized: false };
        assert!(g(100, 100).visible_on(&mons));
        assert!(g(3000, 200).visible_on(&mons));
        // Монитор отключили — окно осталось за пределами.
        assert!(!g(5000, 100).visible_on(&mons));
        assert!(!g(-1500, 100).visible_on(&mons));
        assert!(!WindowGeom { width: 10, ..g(100, 100) }.visible_on(&mons));
    }

    fn sample() -> Settings {
        let mut s = Settings::default();
        s.mcp.token = "tok-A".into();
        s.proxy.pass = "pw".into();
        s.proxy.worker.key = "wk".into();
        s.xray.subs.push(crate::xray::Sub { id: "s".into(), name: "n".into(), url: "https://sub.example/secret".into(), info: Default::default(), updated: 0, error: None });
        s.xray.routing.direct = vec!["example.ru".into()];
        s.proxy_enabled = true;
        s.xray.enabled = true;
        s.language = "en".into();
        s
    }

    #[test]
    fn export_without_secrets() {
        let v = export(&sample(), false);
        let t = v.to_string();
        assert!(!t.contains("tok-A") && !t.contains("sub.example") && !t.contains("\"pw\"") && !t.contains("\"wk\""), "{t}");
        assert_eq!(v["settings"]["xray"]["routing"]["direct"][0], "example.ru");
        assert!(v["settings"].get("proxy_enabled").is_none());
        assert_eq!(v["settings"]["xray"]["enabled"], false);
        assert_eq!(v["secrets"], false);
        assert!(export(&sample(), true).to_string().contains("sub.example"));
    }

    #[test]
    fn import_keeps_local_state_and_secrets() {
        let file = export(&sample(), false).to_string();
        // Другой ПК: свои секреты и своё «что включено».
        let mut cur = Settings::default();
        cur.mcp.token = "tok-B".into();
        cur.proxy.pass = "mine".into();
        cur.proxy_enabled = false;
        let s = import(&file, &cur).unwrap();
        assert_eq!(s.language, "en");
        assert_eq!(s.xray.routing.direct, vec!["example.ru".to_string()]);
        assert_eq!((s.mcp.token.as_str(), s.proxy.pass.as_str()), ("tok-B", "mine"));
        assert!(!s.proxy_enabled && !s.xray.enabled);
        // С секретами — подписки из файла, а MCP и раздача в сеть всё равно свои.
        let mut other = sample();
        other.mcp.allow_changes = true;
        other.proxy.lan = true;
        let s = import(&export(&other, true).to_string(), &cur).unwrap();
        assert_eq!((s.mcp.token.as_str(), s.xray.subs.len()), ("tok-B", 1));
        assert!(!s.mcp.allow_changes && !s.proxy.lan);
        assert!(import("{\"foo\":1}", &cur).is_err());
        assert!(import("not json", &cur).is_err());
    }
}

// ---------- экспорт и импорт ----------

/// Поля с ключами и личными адресами (JSON Pointer). Без секретов они пустые.
const SECRETS: &[&str] = &[
    "/mcp/token",
    "/proxy/user",
    "/proxy/pass",
    "/proxy/worker/host",
    "/proxy/worker/key",
    "/tg/secret",
    "/tg/cf_workers",
    "/xray/subs",
    "/xray/servers",
];

/// Файл экспорта: пометка приложения, версия, были ли секреты, сами настройки.
/// Состояние этого ПК (прежний системный прокси и DNS, окно, папка, что сейчас
/// включено) в файл не попадает.
pub fn export(s: &Settings, secrets: bool) -> serde_json::Value {
    let mut v = serde_json::to_value(s).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        for k in ["proxy_prev", "dns_stub", "window", "zapret_dir", "last_enabled", "proxy_enabled"] {
            o.remove(k);
        }
    }
    for p in ["/tor/enabled", "/xray/enabled", "/tg/enabled", "/mcp/enabled"] {
        if let Some(x) = v.pointer_mut(p) {
            *x = false.into();
        }
    }
    if !secrets {
        for p in SECRETS {
            if let Some(x) = v.pointer_mut(p) {
                *x = if x.is_array() { serde_json::json!([]) } else { "".into() };
            }
        }
    }
    serde_json::json!({ "app": "digital-bypass", "version": env!("CARGO_PKG_VERSION"), "secrets": secrets, "settings": v })
}

/// Настройки из файла экспорта поверх текущих. Состояние этого ПК и то, что
/// сейчас включено, остаётся своим; в файле без секретов — свои секреты.
pub fn import(text: &str, cur: &Settings) -> Result<Settings, String> {
    let bad = || crate::tr!("это не файл настроек digital-bypass", "this is not a digital-bypass settings file");
    let root: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| bad())?;
    if root.get("app").and_then(|a| a.as_str()) != Some("digital-bypass") {
        return Err(bad());
    }
    let secrets = root.get("secrets").and_then(|x| x.as_bool()).unwrap_or(false);
    let mut v = root.get("settings").cloned().filter(|s| s.is_object()).ok_or_else(bad)?;
    if !secrets {
        let mine = serde_json::to_value(cur).unwrap_or_default();
        for p in SECRETS {
            if let (Some(x), Some(m)) = (v.pointer_mut(p), mine.pointer(p)) {
                *x = m.clone();
            }
        }
    }
    let mut s: Settings = serde_json::from_value(v).map_err(|e| crate::tr!("файл повреждён: {e}", "the file is damaged: {e}"))?;
    s.proxy.normalize();
    s.tor.normalize();
    s.proxy_prev = cur.proxy_prev.clone();
    s.dns_stub = cur.dns_stub.clone();
    s.window = cur.window;
    s.zapret_dir = cur.zapret_dir.clone();
    s.last_enabled = cur.last_enabled;
    s.proxy_enabled = cur.proxy_enabled;
    s.tor.enabled = cur.tor.enabled;
    s.xray.enabled = cur.xray.enabled;
    s.tg.enabled = cur.tg.enabled;
    // Доступ ИИ (MCP целиком: разрешение на изменения, откат, порт, токен), раздача
    // прокси в сеть и системный прокси — только свои: «готовые настройки» из чата не
    // должны открыть прокси соседям или дать чужому ИИ-клиенту менять сеть.
    s.mcp = cur.mcp.clone();
    s.proxy.lan = cur.proxy.lan;
    s.proxy.system = cur.proxy.system;
    if crate::telegram::parse_secret(&s.tg.secret).is_err() {
        s.tg.secret = cur.tg.secret.clone();
    }
    Ok(s)
}

pub fn path(config_dir: &Path) -> PathBuf {
    config_dir.join("settings.json")
}

pub fn load(config_dir: &Path) -> Settings {
    let mut s: Settings = std::fs::read(path(config_dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    s.proxy.normalize();
    s.tor.normalize();
    if s.mcp.token.is_empty() {
        s.mcp.token = crate::mcp::new_token();
        save(config_dir, &s);
    }
    // Секрет Telegram-прокси создаётся один раз и дальше не меняется сам.
    if crate::telegram::parse_secret(&s.tg.secret).is_err() {
        s.tg.secret = crate::telegram::new_secret();
        save(config_dir, &s);
    }
    s
}

pub fn save(config_dir: &Path, s: &Settings) {
    let _ = std::fs::create_dir_all(config_dir);
    if let Ok(json) = serde_json::to_vec_pretty(s) {
        let tmp = path(config_dir).with_extension("json.tmp");
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, path(config_dir));
        }
    }
}
