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

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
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
