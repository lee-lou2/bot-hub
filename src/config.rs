//! Environment-driven configuration, secret validation, and local dev-init file helpers.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use crate::{
    crypto::{generate_kek_base64, generate_token, KeyMaster},
    error::{AppError, AppResult},
};

/// Minimum accepted character length for `BOT_HUB_ADMIN_TOKEN`.
pub const MIN_ADMIN_TOKEN_LEN: usize = 32;

/// Operating mode of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubMode {
    /// Default mode: invite-only registration and explicit connection approvals.
    Standard,
    /// Local/tailnet-only mode: enables `/pair` UI, 6-digit pairing codes, and one-click connect.
    Private,
}

/// Runtime configuration for a `bot-hub` server instance.
///
/// Secrets (`admin_token`, `key_master`) are redacted in [`std::fmt::Debug`].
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
        })
    }

    pub fn for_test(db_path: PathBuf, admin_token: String, kek_base64: &str) -> Self {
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
        }
    }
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
        if p.is_dir() {
            if p.file_name().and_then(|n| n.to_str()) == Some("keys") {
                tighten_dir_perms(&p)?;
                if let Ok(sub) = fs::read_dir(&p) {
                    for s in sub.flatten() {
                        if s.path().is_file() {
                            tighten_file_perms(&s.path())?;
                        }
                    }
                }
            }
        } else if p.is_file() {
            tighten_file_perms(&p)?;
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
