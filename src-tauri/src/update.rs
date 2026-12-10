//! Проверка обновлений: последний релиз на GitHub против текущей версии.
//! Ничего не скачивает и не ставит — только сообщает и открывает страницу релиза.

use serde::Serialize;

const API: &str = "https://api.github.com/repos/digital-bombyx/digital-bypass/releases/latest";
const RELEASES: &str = "https://github.com/digital-bombyx/digital-bypass/releases";
/// Автопроверка — не чаще раза в сутки.
pub const AUTO_EVERY_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, Serialize)]
pub struct Info {
    pub current: String,
    pub latest: String,
    /// Новая версия есть.
    pub newer: bool,
    /// Страница релиза (всегда внутри репозитория).
    pub url: String,
    pub published: Option<String>,
}

pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// `v0.2.6`, `0.2.6`, `0.3.0-beta.1` → числа (предрелиз отбрасывается).
fn parse(v: &str) -> Option<Vec<u64>> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let core = v.split(['-', '+']).next()?;
    let parts: Option<Vec<u64>> = core.split('.').map(|p| p.parse().ok()).collect();
    parts.filter(|p| !p.is_empty())
}

/// `latest` новее `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse(latest), parse(current)) {
        (Some(mut a), Some(mut b)) => {
            let n = a.len().max(b.len());
            a.resize(n, 0);
            b.resize(n, 0);
            a > b
        }
        _ => false,
    }
}

/// Разобрать ответ GitHub API.
pub fn from_json(body: &str) -> Result<Info, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    let tag = v["tag_name"].as_str().ok_or_else(|| crate::tr!("в ответе GitHub нет версии", "no version in the GitHub answer"))?;
    // Ссылка — только на страницу этого репозитория, что бы ни пришло в ответе.
    let url = v["html_url"].as_str().filter(|u| u.starts_with(&format!("{RELEASES}/")) && !u.contains(['"', ' '])).map(str::to_string).unwrap_or_else(|| format!("{RELEASES}/latest"));
    let latest = tag.trim_start_matches(['v', 'V']).to_string();
    Ok(Info {
        current: current().to_string(),
        newer: is_newer(&latest, current()),
        latest,
        url,
        published: v["published_at"].as_str().map(|s| s.chars().take(10).collect()),
    })
}

/// Спросить GitHub. `proxy` — порт прокси-обходчика для запасного пути.
pub fn check(proxy: Option<u16>) -> Result<Info, String> {
    let body = crate::util::fetch("GitHub", API, 15, proxy)?;
    from_json(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(is_newer("v0.2.7", "0.2.6"));
        assert!(is_newer("0.3.0", "0.2.10"));
        assert!(is_newer("1.0", "0.9.9"));
        assert!(!is_newer("v0.2.6", "0.2.6"));
        assert!(!is_newer("0.2.5", "0.2.6"));
        assert!(!is_newer("0.2.6-beta.1", "0.2.6"));
        assert!(!is_newer("garbage", "0.2.6"));
    }

    #[test]
    fn github_answer() {
        let i = from_json(r#"{"tag_name":"v99.0.0","html_url":"https://github.com/digital-bombyx/digital-bypass/releases/tag/v99.0.0","published_at":"2026-12-01T10:00:00Z"}"#).unwrap();
        assert!(i.newer);
        assert_eq!(i.latest, "99.0.0");
        assert_eq!(i.published.as_deref(), Some("2026-12-01"));
        assert!(i.url.ends_with("/tag/v99.0.0"));
        // Чужая ссылка в ответе заменяется страницей релизов.
        let i = from_json(r#"{"tag_name":"v0.0.1","html_url":"https://evil.example/x"}"#).unwrap();
        assert!(!i.newer);
        assert_eq!(i.url, format!("{RELEASES}/latest"));
        assert!(from_json("{}").is_err());
    }

    /// Сеть: `cargo test live_update -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_update() {
        println!("{:#?}", check(None));
    }
}
