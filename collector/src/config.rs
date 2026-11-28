//! Paths and identity for the local agent.

use std::path::PathBuf;

pub const DEFAULT_PORT: u16 = 8790;

/// Data directory: `$ATTESTYX_HOME` or `~/.attestyx`.
pub fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("ATTESTYX_HOME") {
        return PathBuf::from(p);
    }
    home_dir().join(".attestyx")
}

pub fn db_path() -> PathBuf {
    data_dir().join("attestyx.db")
}

/// The user's home folder: `HOME` (Linux, macOS, Git Bash), else `USERPROFILE` (Windows), else `HOMEDRIVE` +
/// `HOMEPATH` (older Windows setups). Falls back to the current folder only if none is set.
pub fn home_dir() -> PathBuf {
    home_from(|k| std::env::var_os(k))
}

fn home_from(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> PathBuf {
    let set = |k: &str| get(k).filter(|v| !v.is_empty());
    if let Some(h) = set("HOME").or_else(|| set("USERPROFILE")) {
        return PathBuf::from(h);
    }
    if let (Some(d), Some(p)) = (set("HOMEDRIVE"), set("HOMEPATH")) {
        let mut h = std::ffi::OsString::from(d);
        h.push(p);
        return PathBuf::from(h);
    }
    PathBuf::from(".")
}

#[cfg(test)]
mod home_tests {
    use super::home_from;
    use std::{ffi::OsString, path::PathBuf};

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| OsString::from(*v))
    }

    #[test]
    fn home_wins() {
        assert_eq!(home_from(env(&[("HOME", "/home/dev"), ("USERPROFILE", r"C:\Users\dev")])), PathBuf::from("/home/dev"));
    }

    #[test]
    fn windows_userprofile() {
        assert_eq!(home_from(env(&[("USERPROFILE", r"C:\Users\dev")])), PathBuf::from(r"C:\Users\dev"));
    }

    #[test]
    fn windows_drive_and_path() {
        assert_eq!(home_from(env(&[("HOMEDRIVE", "C:"), ("HOMEPATH", r"\Users\dev")])), PathBuf::from(r"C:\Users\dev"));
    }

    #[test]
    fn empty_home_is_ignored() {
        assert_eq!(home_from(env(&[("HOME", ""), ("USERPROFILE", r"C:\Users\dev")])), PathBuf::from(r"C:\Users\dev"));
    }
}

/// Who and where. Real identity (SSO) comes in a later phase; for now we
/// record the OS user and machine name so events can be attributed.
#[derive(Debug, Clone)]
pub struct Identity {
    pub os_user: String,
    pub host: String,
}

impl Identity {
    pub fn detect() -> Self {
        let os_user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "unknown".into());
        // /etc/hostname is missing on some images (e.g. cloud VMs); the
        // kernel's value is always there on Linux.
        let host = ["/etc/hostname", "/proc/sys/kernel/hostname"]
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
            .or_else(|| std::env::var("HOSTNAME").ok())
            .or_else(|| std::env::var("COMPUTERNAME").ok())
            .unwrap_or_else(|| "unknown".into());
        Self { os_user, host }
    }
}
