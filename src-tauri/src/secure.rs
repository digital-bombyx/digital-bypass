//! Каталог, куда может писать только администратор: `%ProgramData%\digital-bypass`.
//!
//! Приложение работает с правами администратора и запускает winws2 (в том числе
//! службой под SYSTEM), tor, xray и curl. Всё, что они исполняют или читают как
//! конфиг, не должно лежать там, куда может писать обычный процесс пользователя:
//! иначе любая программа без прав подменит файл и получит права администратора.
//!
//! Каталог создаётся сразу с нужным ACL (SDDL), без промежутка, когда он открыт.
//! Если он уже есть, но принадлежит не администраторам (его создал кто-то другой,
//! в `%ProgramData%` это может любой пользователь) или это ссылка — он отодвигается
//! в сторону и создаётся заново.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Владелец — Администраторы; полный доступ SYSTEM и Администраторам, чтение — Пользователям.
/// `P` — без наследования прав от `%ProgramData%`.
const SDDL: &str = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Где лежит каталог (без проверки и создания).
pub fn root() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("digital-bypass")
}

/// Защищённый каталог — только при правах администратора (без них писать туда нельзя).
/// Создаётся при первом вызове; временные файлы прошлого запуска удаляются.
pub fn admin_dir() -> Option<&'static Path> {
    DIR.get_or_init(|| {
        if !crate::winapi::is_admin() {
            return None;
        }
        let r = root();
        match ensure_dir(&r) {
            Ok(()) => {
                let _ = std::fs::remove_dir_all(r.join("tmp"));
                Some(r)
            }
            Err(e) => {
                eprintln!("secure dir {}: {e}", r.display());
                None
            }
        }
    })
    .as_deref()
}

/// Случайная строка из `bytes` байт в hex.
pub fn rand_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    getrandom::getrandom(&mut b).expect("getrandom");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Путь для временного файла или папки: в защищённом каталоге (с правами администратора)
/// или во `%TEMP%` (без них — тогда и запускаемое работает без прав). Имя случайное,
/// поэтому заранее подложить по нему ссылку нельзя.
pub fn tmp_path(prefix: &str, ext: &str) -> PathBuf {
    let dir = match admin_dir() {
        Some(d) => {
            let t = d.join("tmp");
            let _ = std::fs::create_dir_all(&t);
            t
        }
        None => std::env::temp_dir(),
    };
    let ext = if ext.is_empty() { String::new() } else { format!(".{ext}") };
    dir.join(format!("{prefix}-{}{ext}", rand_hex(12)))
}

/// Создать каталог с ACL администратора; чужой или ссылку на этом месте — отодвинуть.
pub fn ensure_dir(p: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        if meta.is_dir() && !is_reparse(p) && is_admin_owned(p) {
            return Ok(());
        }
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let aside = p.with_file_name(format!("{name}.untrusted-{}", rand_hex(4)));
        std::fs::rename(p, &aside).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    create_dir_sddl(p)
}

/// Владелец файла или папки — Администраторы или SYSTEM (обычный пользователь так не может).
pub fn is_admin_owned(p: &Path) -> bool {
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    let w = wide(p.as_os_str());
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    unsafe {
        let r = GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if r != ERROR_SUCCESS || owner.is_null() {
            return false;
        }
        let ok = IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0 || IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        LocalFree(sd as _);
        ok
    }
}

fn is_reparse(p: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    std::fs::symlink_metadata(p).map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0).unwrap_or(false)
}

fn create_dir_sddl(p: &Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let sddl = wide(std::ffi::OsStr::new(SDDL));
    let w = wide(p.as_os_str());
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err(format!("SDDL: {}", std::io::Error::last_os_error()));
        }
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let ok = CreateDirectoryW(w.as_ptr(), &sa);
        let err = std::io::Error::last_os_error();
        LocalFree(sd as _);
        if ok == 0 {
            return Err(format!("{}: {err}", p.display()));
        }
    }
    Ok(())
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmp_names_are_random() {
        let a = tmp_path("x", "txt");
        let b = tmp_path("x", "txt");
        assert_ne!(a, b);
        assert!(a.to_string_lossy().ends_with(".txt"));
    }

    #[test]
    fn user_temp_is_not_admin_owned() {
        // Папка %TEMP% принадлежит пользователю — если тест идёт без прав администратора.
        if !crate::winapi::is_admin() {
            assert!(!is_admin_owned(&std::env::temp_dir()));
        }
    }
}
