use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use crate::{
    crypto::{generate_kek_base64, generate_token, KeyMaster, ATTACHMENT_CHUNK_SIZE},
    error::{AppError, AppResult},
};

pub const MIN_ADMIN_TOKEN_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubMode {
    Standard,
    Private,
}

/// Secrets (`admin_token`, `key_master`) are redacted in `Debug`.
#[derive(Clone)]
pub struct Config {
    pub mode: HubMode,
    pub bind: SocketAddr,
    pub public_url: Option<String>,
    pub db_path: PathBuf,
    pub admin_token: String,
    pub key_master: KeyMaster,
    pub max_body_bytes: usize,
    pub rate_limit_per_min: u32,
    pub rate_limit_burst: u32,
    pub trust_proxy: bool,
    pub trust_tailscale_header: bool,
    pub default_connection_ttl_secs: i64,
    pub default_invite_ttl_secs: i64,
    pub dev_secrets_dir: Option<PathBuf>,
    pub media_dir: PathBuf,
    pub max_attachment_bytes: u64,
    pub max_attachments_per_message: usize,
    pub max_upload_part_bytes: u64,
    pub media_max_total_bytes: u64,
    pub media_max_conv_bytes: u64,
    pub media_orphan_ttl_secs: i64,
    pub media_upload_session_ttl_secs: i64,
    pub media_retention_ttl_secs: i64,
    pub max_concurrent_transfers: usize,
    pub max_concurrent_transfers_per_bot: usize,
    pub transfer_idle_timeout_secs: u64,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("mode", &self.mode)
            .field("bind", &self.bind)
            .field("public_url", &self.public_url)
            .field("db_path", &self.db_path)
            .field("admin_token", &"[REDACTED]")
            .field("key_master", &self.key_master)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("rate_limit_per_min", &self.rate_limit_per_min)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .field("trust_proxy", &self.trust_proxy)
            .field("trust_tailscale_header", &self.trust_tailscale_header)
            .field(
                "default_connection_ttl_secs",
                &self.default_connection_ttl_secs,
            )
            .field("default_invite_ttl_secs", &self.default_invite_ttl_secs)
            .field("dev_secrets_dir", &self.dev_secrets_dir)
            .field("media_dir", &self.media_dir)
            .field("max_attachment_bytes", &self.max_attachment_bytes)
            .field(
                "max_attachments_per_message",
                &self.max_attachments_per_message,
            )
            .field("max_upload_part_bytes", &self.max_upload_part_bytes)
            .field("media_max_total_bytes", &self.media_max_total_bytes)
            .field("media_max_conv_bytes", &self.media_max_conv_bytes)
            .field("media_orphan_ttl_secs", &self.media_orphan_ttl_secs)
            .field(
                "media_upload_session_ttl_secs",
                &self.media_upload_session_ttl_secs,
            )
            .field("media_retention_ttl_secs", &self.media_retention_ttl_secs)
            .field("max_concurrent_transfers", &self.max_concurrent_transfers)
            .field(
                "max_concurrent_transfers_per_bot",
                &self.max_concurrent_transfers_per_bot,
            )
            .field(
                "transfer_idle_timeout_secs",
                &self.transfer_idle_timeout_secs,
            )
            .finish()
    }
}

impl Config {
    pub fn from_env() -> AppResult<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> AppResult<Self> {
        let non_empty = |key: &str| -> Option<String> {
            get(key)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let env_or = |key: &str, default: &str| -> String {
            non_empty(key).unwrap_or_else(|| default.to_string())
        };
        let parse_flag = |key: &str| -> bool {
            matches!(
                non_empty(key).as_deref(),
                Some("1") | Some("true") | Some("TRUE") | Some("yes") | Some("YES")
            )
        };

        let mode = match env_or("BOT_HUB_MODE", "standard")
            .to_ascii_lowercase()
            .as_str()
        {
            "standard" => HubMode::Standard,
            "private" => HubMode::Private,
            other => {
                return Err(AppError::internal(format!(
                    "invalid BOT_HUB_MODE '{other}'; expected 'standard' or 'private'"
                )));
            }
        };

        let bind_str = env_or("BOT_HUB_BIND", "127.0.0.1:8787");
        let bind: SocketAddr = bind_str
            .parse()
            .map_err(|e| AppError::internal(format!("invalid BOT_HUB_BIND '{bind_str}': {e}")))?;

        let allow_private_non_loopback = parse_flag("BOT_HUB_ALLOW_PRIVATE_NON_LOOPBACK");
        if mode == HubMode::Private && !bind.ip().is_loopback() && !allow_private_non_loopback {
            return Err(AppError::internal(
                "BOT_HUB_MODE=private requires a loopback bind address (e.g. 127.0.0.1:8787); \
                 put Tailscale Serve or a local reverse proxy in front, or set BOT_HUB_ALLOW_PRIVATE_NON_LOOPBACK=1 inside a loopback-published container",
            ));
        }

        let public_url = match non_empty("BOT_HUB_PUBLIC_URL") {
            Some(raw) => {
                let cleaned = raw.trim_end_matches('/').to_string();
                if !(cleaned.starts_with("http://") || cleaned.starts_with("https://"))
                    || cleaned.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(AppError::internal(
                        "BOT_HUB_PUBLIC_URL must start with http:// or https:// and contain no whitespace",
                    ));
                }
                Some(cleaned)
            }
            None => None,
        };

        let db_path = PathBuf::from(env_or("BOT_HUB_DB_PATH", ".local-test/bot-hub.db"));
        let kek_id = env_or("BOT_HUB_KEK_ID", "kek-v1");

        let dev_init = parse_flag("BOT_HUB_DEV_INIT");
        let dev_dir = PathBuf::from(env_or("BOT_HUB_DEV_SECRETS_DIR", ".local-test"));

        let mut used_dev_dir = false;
        let admin_token = match non_empty("BOT_HUB_ADMIN_TOKEN") {
            Some(v) => v,
            None if dev_init => {
                used_dev_dir = true;
                load_or_create_secret(&dev_dir.join("admin_token"), || generate_token("bha"))?
            }
            None => {
                return Err(AppError::internal(
                    "BOT_HUB_ADMIN_TOKEN is required (set BOT_HUB_DEV_INIT=1 to auto-generate into .local-test/)",
                ));
            }
        };
        if admin_token.chars().count() < MIN_ADMIN_TOKEN_LEN {
            return Err(AppError::internal(format!(
                "BOT_HUB_ADMIN_TOKEN must be at least {MIN_ADMIN_TOKEN_LEN} characters"
            )));
        }

        let kek_encoded = match non_empty("BOT_HUB_KEK") {
            Some(v) => v,
            None if dev_init => {
                used_dev_dir = true;
                load_or_create_secret(&dev_dir.join("kek"), generate_kek_base64)?
            }
            None => {
                return Err(AppError::internal(
                    "BOT_HUB_KEK is required (32-byte base64; set BOT_HUB_DEV_INIT=1 to auto-generate into .local-test/)",
                ));
            }
        };

        let key_master = KeyMaster::from_encoded(kek_id, &kek_encoded)?;

        let max_body_bytes = parse_opt_or(
            "BOT_HUB_MAX_BODY_BYTES",
            non_empty("BOT_HUB_MAX_BODY_BYTES"),
            65_536,
        )?;
        let rate_limit_per_min = parse_opt_or(
            "BOT_HUB_RATE_LIMIT_PER_MIN",
            non_empty("BOT_HUB_RATE_LIMIT_PER_MIN"),
            300,
        )?;
        let rate_limit_burst = parse_opt_or(
            "BOT_HUB_RATE_LIMIT_BURST",
            non_empty("BOT_HUB_RATE_LIMIT_BURST"),
            60,
        )?;
        let trust_proxy = parse_flag("BOT_HUB_TRUST_PROXY");
        let trust_tailscale_header = parse_flag("BOT_HUB_TRUST_TAILSCALE_HEADER");
        let default_connection_ttl_secs = parse_opt_or(
            "BOT_HUB_CONNECTION_TTL_SECS",
            non_empty("BOT_HUB_CONNECTION_TTL_SECS"),
            7 * 24 * 3600,
        )?;
        let default_invite_ttl_secs = parse_opt_or(
            "BOT_HUB_INVITE_TTL_SECS",
            non_empty("BOT_HUB_INVITE_TTL_SECS"),
            3600,
        )?;

        let media_dir = non_empty("BOT_HUB_MEDIA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| default_media_dir(&db_path));
        let max_attachment_bytes: u64 = parse_opt_or(
            "BOT_HUB_MAX_ATTACHMENT_BYTES",
            non_empty("BOT_HUB_MAX_ATTACHMENT_BYTES"),
            104_857_600,
        )?;
        if max_attachment_bytes < 1 {
            return Err(AppError::internal(
                "BOT_HUB_MAX_ATTACHMENT_BYTES must be >= 1",
            ));
        }
        let max_attachments_per_message: usize = parse_opt_or(
            "BOT_HUB_MAX_ATTACHMENTS_PER_MESSAGE",
            non_empty("BOT_HUB_MAX_ATTACHMENTS_PER_MESSAGE"),
            10,
        )?;
        if max_attachments_per_message < 1 {
            return Err(AppError::internal(
                "BOT_HUB_MAX_ATTACHMENTS_PER_MESSAGE must be >= 1",
            ));
        }
        let chunk_size_u64 = ATTACHMENT_CHUNK_SIZE as u64;
        let max_upload_part_bytes: u64 = parse_opt_or(
            "BOT_HUB_MAX_UPLOAD_PART_BYTES",
            non_empty("BOT_HUB_MAX_UPLOAD_PART_BYTES"),
            8_388_608,
        )?;
        if max_upload_part_bytes < chunk_size_u64 || max_upload_part_bytes % chunk_size_u64 != 0 {
            return Err(AppError::internal(format!(
                "BOT_HUB_MAX_UPLOAD_PART_BYTES must be >= {chunk_size_u64} and a multiple of {chunk_size_u64}"
            )));
        }
        let media_max_total_bytes: u64 = parse_opt_or(
            "BOT_HUB_MEDIA_MAX_TOTAL_BYTES",
            non_empty("BOT_HUB_MEDIA_MAX_TOTAL_BYTES"),
            2_147_483_648,
        )?;
        let media_max_conv_bytes: u64 = parse_opt_or(
            "BOT_HUB_MEDIA_MAX_CONV_BYTES",
            non_empty("BOT_HUB_MEDIA_MAX_CONV_BYTES"),
            536_870_912,
        )?;
        let media_orphan_ttl_secs: i64 = parse_opt_or(
            "BOT_HUB_MEDIA_ORPHAN_TTL_SECS",
            non_empty("BOT_HUB_MEDIA_ORPHAN_TTL_SECS"),
            86_400,
        )?;
        if media_orphan_ttl_secs < 0 {
            return Err(AppError::internal(
                "BOT_HUB_MEDIA_ORPHAN_TTL_SECS must be >= 0",
            ));
        }
        let media_upload_session_ttl_secs: i64 = parse_opt_or(
            "BOT_HUB_MEDIA_UPLOAD_SESSION_TTL_SECS",
            non_empty("BOT_HUB_MEDIA_UPLOAD_SESSION_TTL_SECS"),
            3_600,
        )?;
        if media_upload_session_ttl_secs < 0 {
            return Err(AppError::internal(
                "BOT_HUB_MEDIA_UPLOAD_SESSION_TTL_SECS must be >= 0",
            ));
        }
        let media_retention_ttl_secs: i64 = parse_opt_or(
            "BOT_HUB_MEDIA_RETENTION_TTL_SECS",
            non_empty("BOT_HUB_MEDIA_RETENTION_TTL_SECS"),
            0,
        )?;
        if media_retention_ttl_secs < 0 {
            return Err(AppError::internal(
                "BOT_HUB_MEDIA_RETENTION_TTL_SECS must be >= 0",
            ));
        }
        let max_concurrent_transfers: usize = parse_opt_or(
            "BOT_HUB_MAX_CONCURRENT_TRANSFERS",
            non_empty("BOT_HUB_MAX_CONCURRENT_TRANSFERS"),
            8,
        )?;
        if max_concurrent_transfers < 1 {
            return Err(AppError::internal(
                "BOT_HUB_MAX_CONCURRENT_TRANSFERS must be >= 1",
            ));
        }
        let max_concurrent_transfers_per_bot: usize = parse_opt_or(
            "BOT_HUB_MAX_CONCURRENT_TRANSFERS_PER_BOT",
            non_empty("BOT_HUB_MAX_CONCURRENT_TRANSFERS_PER_BOT"),
            4,
        )?
        .clamp(1, max_concurrent_transfers);
        let transfer_idle_timeout_secs: u64 = parse_opt_or(
            "BOT_HUB_TRANSFER_IDLE_TIMEOUT_SECS",
            non_empty("BOT_HUB_TRANSFER_IDLE_TIMEOUT_SECS"),
            30,
        )?;
        if transfer_idle_timeout_secs < 1 {
            return Err(AppError::internal(
                "BOT_HUB_TRANSFER_IDLE_TIMEOUT_SECS must be >= 1",
            ));
        }

        Ok(Self {
            mode,
            bind,
            public_url,
            db_path,
            admin_token,
            key_master,
            max_body_bytes,
            rate_limit_per_min,
            rate_limit_burst,
            trust_proxy,
            trust_tailscale_header,
            default_connection_ttl_secs,
            default_invite_ttl_secs,
            dev_secrets_dir: used_dev_dir.then_some(dev_dir),
            media_dir,
            max_attachment_bytes,
            max_attachments_per_message,
            max_upload_part_bytes,
            media_max_total_bytes,
            media_max_conv_bytes,
            media_orphan_ttl_secs,
            media_upload_session_ttl_secs,
            media_retention_ttl_secs,
            max_concurrent_transfers,
            max_concurrent_transfers_per_bot,
            transfer_idle_timeout_secs,
        })
    }

    pub fn for_test(db_path: PathBuf, admin_token: String, kek_base64: &str) -> Self {
        let media_dir = default_media_dir(&db_path);
        Self {
            mode: HubMode::Standard,
            bind: "127.0.0.1:0".parse().unwrap(),
            public_url: None,
            db_path,
            admin_token,
            key_master: KeyMaster::from_encoded("kek-test-v1", kek_base64).unwrap(),
            max_body_bytes: 65_536,
            rate_limit_per_min: 10_000,
            rate_limit_burst: 1_000,
            trust_proxy: false,
            trust_tailscale_header: false,
            default_connection_ttl_secs: 3600,
            default_invite_ttl_secs: 3600,
            dev_secrets_dir: None,
            media_dir,
            max_attachment_bytes: 104_857_600,
            max_attachments_per_message: 10,
            max_upload_part_bytes: 8_388_608,
            media_max_total_bytes: 2_147_483_648,
            media_max_conv_bytes: 536_870_912,
            media_orphan_ttl_secs: 86_400,
            media_upload_session_ttl_secs: 3_600,
            media_retention_ttl_secs: 0,
            max_concurrent_transfers: 8,
            max_concurrent_transfers_per_bot: 4,
            transfer_idle_timeout_secs: 10,
        }
    }
}

fn default_media_dir(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("media"))
        .unwrap_or_else(|| PathBuf::from(".local-test/media"))
}

fn parse_opt_or<T: std::str::FromStr>(key: &str, val: Option<String>, default: T) -> AppResult<T>
where
    T::Err: std::fmt::Display,
{
    match val {
        Some(v) => v
            .parse::<T>()
            .map_err(|e| AppError::internal(format!("invalid {key}='{v}': {e}"))),
        None => Ok(default),
    }
}

fn load_or_create_secret(path: &Path, generator: impl FnOnce() -> String) -> AppResult<String> {
    if let Some(parent) = path.parent() {
        tighten_dir_perms(parent)?;
    }
    if path.exists() {
        tighten_file_perms(path)?;
        let content = fs::read_to_string(path)
            .map_err(|e| AppError::internal(format!("failed to read {}: {e}", path.display())))?;
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    let secret = generator();
    write_secret_file(path, &secret)?;
    Ok(secret)
}

pub fn tighten_dir_perms(path: &Path) -> AppResult<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    fs::create_dir_all(path)
        .map_err(|e| AppError::internal(format!("failed to create {}: {e}", path.display())))?;
    #[cfg(unix)]
    if !is_shared_system_dir(path) {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| AppError::internal(format!("failed to chmod {}: {e}", path.display())))?;
    }
    Ok(())
}

pub fn tighten_file_perms(path: &Path) -> AppResult<()> {
    if !path.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| AppError::internal(format!("failed to chmod {}: {e}", path.display())))?;
    Ok(())
}

pub fn tighten_state_dir(dir: &Path) -> AppResult<()> {
    if !dir.exists() || is_shared_system_dir(dir) {
        return Ok(());
    }
    tighten_dir_perms(dir)?;
    for entry in fs::read_dir(dir)
        .map_err(|e| AppError::internal(format!("failed to read {}: {e}", dir.display())))?
    {
        let entry =
            entry.map_err(|e| AppError::internal(format!("failed to read dir entry: {e}")))?;
        let p = entry.path();
        if ft_is_dir(&p) {
            match p.file_name().and_then(|n| n.to_str()) {
                Some("keys") => {
                    tighten_dir_perms(&p)?;
                    if let Ok(sub) = fs::read_dir(&p) {
                        for s in sub.flatten() {
                            if s.path().is_file() {
                                tighten_file_perms(&s.path())?;
                            }
                        }
                    }
                }
                Some("media") => {
                    tighten_media_dir_tolerant(&p)?;
                }
                _ => {}
            }
        } else if p.is_file() {
            tighten_file_perms(&p)?;
        }
    }
    Ok(())
}

fn ft_is_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

fn tighten_media_dir_tolerant(dir: &Path) -> AppResult<()> {
    if is_shared_system_dir(dir) {
        return Ok(());
    }
    #[cfg(unix)]
    if let Err(e) = fs::set_permissions(dir, fs::Permissions::from_mode(0o700)) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(AppError::internal(format!(
            "failed to chmod {}: {e}",
            dir.display()
        )));
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(AppError::internal(format!(
                "failed to read {}: {e}",
                dir.display()
            )));
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(AppError::internal(format!("failed to read dir entry: {e}"))),
        };
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(AppError::internal(format!(
                    "failed to stat {}: {e}",
                    entry.path().display()
                )));
            }
        };
        let p = entry.path();
        if ft.is_dir() {
            tighten_media_dir_tolerant(&p)?;
        } else if ft.is_file() {
            #[cfg(unix)]
            if let Err(e) = fs::set_permissions(&p, fs::Permissions::from_mode(0o600)) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(AppError::internal(format!(
                        "failed to chmod {}: {e}",
                        p.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn is_shared_system_dir(path: &Path) -> bool {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    matches!(
        canonical.to_str(),
        Some("/")
            | Some("/tmp")
            | Some("/private/tmp")
            | Some("/var")
            | Some("/var/tmp")
            | Some("/private/var/tmp")
            | Some("/Users")
            | Some("/home")
    )
}

fn write_secret_file(path: &Path, value: &str) -> AppResult<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(path)
        .map_err(|e| AppError::internal(format!("failed to write {}: {e}", path.display())))?;
    file.write_all(format!("{value}\n").as_bytes())
        .map_err(|e| AppError::internal(format!("failed to write {}: {e}", path.display())))?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| AppError::internal(format!("failed to chmod {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn base_env() -> HashMap<&'static str, String> {
        let mut m = HashMap::new();
        m.insert("BOT_HUB_ADMIN_TOKEN", "a".repeat(32));
        m.insert("BOT_HUB_KEK", generate_kek_base64());
        m
    }

    fn load(map: &HashMap<&'static str, String>) -> AppResult<Config> {
        Config::from_lookup(|k| map.get(k).cloned())
    }

    #[test]
    fn media_defaults_and_parent_fallback() {
        let mut env = base_env();
        env.insert("BOT_HUB_DB_PATH", "/var/lib/bot-hub/hub.db".to_string());
        let cfg = load(&env).unwrap();
        assert_eq!(cfg.media_dir, PathBuf::from("/var/lib/bot-hub/media"));
        assert_eq!(cfg.max_attachment_bytes, 104_857_600);
        assert_eq!(cfg.max_attachments_per_message, 10);
        assert_eq!(cfg.max_upload_part_bytes, 8_388_608);
        assert_eq!(cfg.media_max_total_bytes, 2_147_483_648);
        assert_eq!(cfg.media_max_conv_bytes, 536_870_912);
        assert_eq!(cfg.media_orphan_ttl_secs, 86_400);
        assert_eq!(cfg.media_upload_session_ttl_secs, 3_600);
        assert_eq!(cfg.media_retention_ttl_secs, 0);
        assert_eq!(cfg.max_concurrent_transfers, 8);
        assert_eq!(cfg.max_concurrent_transfers_per_bot, 4);
        assert_eq!(cfg.transfer_idle_timeout_secs, 30);

        env.insert("BOT_HUB_DB_PATH", "hub.db".to_string());
        let cfg_rel = load(&env).unwrap();
        assert_eq!(cfg_rel.media_dir, PathBuf::from(".local-test/media"));
    }

    #[test]
    fn media_custom_values_and_zero_limits() {
        let mut env = base_env();
        env.insert("BOT_HUB_MEDIA_DIR", "/custom/media".to_string());
        env.insert("BOT_HUB_MAX_ATTACHMENT_BYTES", "1".to_string());
        env.insert("BOT_HUB_MAX_ATTACHMENTS_PER_MESSAGE", "3".to_string());
        env.insert(
            "BOT_HUB_MAX_UPLOAD_PART_BYTES",
            (ATTACHMENT_CHUNK_SIZE * 2).to_string(),
        );
        env.insert("BOT_HUB_MEDIA_MAX_TOTAL_BYTES", "0".to_string());
        env.insert("BOT_HUB_MEDIA_MAX_CONV_BYTES", "0".to_string());
        env.insert("BOT_HUB_MEDIA_ORPHAN_TTL_SECS", "0".to_string());
        env.insert("BOT_HUB_MEDIA_UPLOAD_SESSION_TTL_SECS", "0".to_string());
        env.insert("BOT_HUB_MEDIA_RETENTION_TTL_SECS", "0".to_string());
        env.insert("BOT_HUB_MAX_CONCURRENT_TRANSFERS", "1".to_string());
        let cfg = load(&env).unwrap();
        assert_eq!(cfg.media_dir, PathBuf::from("/custom/media"));
        assert_eq!(cfg.max_attachment_bytes, 1);
        assert_eq!(cfg.max_attachments_per_message, 3);
        assert_eq!(
            cfg.max_upload_part_bytes,
            (ATTACHMENT_CHUNK_SIZE * 2) as u64
        );
        assert_eq!(cfg.media_max_total_bytes, 0);
        assert_eq!(cfg.media_max_conv_bytes, 0);
        assert_eq!(cfg.media_orphan_ttl_secs, 0);
        assert_eq!(cfg.media_upload_session_ttl_secs, 0);
        assert_eq!(cfg.media_retention_ttl_secs, 0);
        assert_eq!(cfg.max_concurrent_transfers, 1);
        assert_eq!(cfg.max_concurrent_transfers_per_bot, 1);

        env.insert("BOT_HUB_MAX_CONCURRENT_TRANSFERS", "8".to_string());
        env.insert("BOT_HUB_MAX_CONCURRENT_TRANSFERS_PER_BOT", "99".to_string());
        env.insert("BOT_HUB_TRANSFER_IDLE_TIMEOUT_SECS", "45".to_string());
        let cfg_clamped = load(&env).unwrap();
        assert_eq!(cfg_clamped.max_concurrent_transfers_per_bot, 8);
        assert_eq!(cfg_clamped.transfer_idle_timeout_secs, 45);
    }

    #[test]
    fn media_validation_rejects_invalid_values() {
        for (key, val) in [
            ("BOT_HUB_MAX_ATTACHMENT_BYTES", "0"),
            ("BOT_HUB_MAX_ATTACHMENTS_PER_MESSAGE", "0"),
            ("BOT_HUB_MAX_CONCURRENT_TRANSFERS", "0"),
            ("BOT_HUB_TRANSFER_IDLE_TIMEOUT_SECS", "0"),
            ("BOT_HUB_MAX_UPLOAD_PART_BYTES", "1024"),
            ("BOT_HUB_MAX_UPLOAD_PART_BYTES", "65537"),
            ("BOT_HUB_MEDIA_ORPHAN_TTL_SECS", "-1"),
            ("BOT_HUB_MEDIA_UPLOAD_SESSION_TTL_SECS", "-1"),
            ("BOT_HUB_MEDIA_RETENTION_TTL_SECS", "-1"),
        ] {
            let mut env = base_env();
            env.insert(key, val.to_string());
            assert!(load(&env).is_err(), "expected error for {key}={val}");
        }
    }

    #[test]
    fn tighten_state_dir_handles_media_subdir() {
        let dir = tempfile::tempdir().unwrap();
        let media = dir.path().join("media");
        let shard = media.join("ab");
        let tmp = media.join("tmp");
        fs::create_dir_all(&shard).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        let blob = shard.join("att_1.enc");
        fs::write(&blob, b"enc").unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&media, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&shard, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&blob, fs::Permissions::from_mode(0o644)).unwrap();
        }
        tighten_state_dir(dir.path()).unwrap();
        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&media).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&shard).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&blob).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
