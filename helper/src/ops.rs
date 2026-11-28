//! Allowlisted root operations. No shell strings: every external command is started
//! with a fixed program path and an argument array.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::{authorize, Caller};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const MINISIGN: &str = "/usr/bin/minisign";
const PUBKEY: &str = "/usr/share/sysspectogram/minisign.pub";
const GUARD_UNIT: &str = "sysspectogram-guard.service";
const RELEASES_ROOT: &str = "/opt/sysspectogram/releases";
const CURRENT_LINK: &str = "/opt/sysspectogram/current";
const AGENT_BIN: &str = "/usr/local/sbin/sysspectogram-agent";
const SETTINGS_FILE: &str = "/etc/sysspectogram/settings.json";
const STAGING_ROOT: &str = "/var/lib/sysspectogram/staging";
const MANIFEST: &str = "MANIFEST.sha256";
const MANIFEST_SIG: &str = "MANIFEST.sha256.minisig";
const AGENT_NAME: &str = "sysspectogram-agent";
const MAX_FILES: usize = 64;
const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CHANGES: usize = 64;

const ACTION_SERVICE: &str = "org.sysspectogram.helper.service";
const ACTION_BUNDLE: &str = "org.sysspectogram.helper.bundle-install";
const ACTION_SETTINGS: &str = "org.sysspectogram.helper.settings";
static BAN_OP_LOCK: Mutex<()> = Mutex::new(());
const BAN_STATE_LOCK_PATH: &str = "/run/lock/sysspectogram-ban-state.lock";

struct SharedBanStateLock(File);

impl SharedBanStateLock {
    fn acquire() -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(BAN_STATE_LOCK_PATH)
            .map_err(|error| format!("open shared ban-state lock: {error}"))?;
        let metadata = file
            .metadata()
            .map_err(|error| format!("inspect shared ban-state lock: {error}"))?;
        let mode = metadata.mode() & 0o777;
        if !metadata.is_file() || metadata.uid() != 0 || mode & 0o007 != 0 || mode & 0o060 != 0o060
        {
            return Err("shared ban-state lock has unsafe owner, type, or permissions".to_string());
        }
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if result != 0 {
            return Err(format!(
                "acquire shared ban-state lock: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self(file))
    }
}

impl Drop for SharedBanStateLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn dispatch(op: &str, args: &Value, caller: Caller) -> Value {
    let result = match op {
        "status" => status(),
        "service" => service(args, caller),
        "bundle.install" => bundle_install(args, caller),
        "settings.apply" => settings_apply(args, caller),
        "settings.rollback" => settings_rollback(caller),
        // Ban path (F-02): group sysspectogram, no polkit — headless guard cannot answer pkcheck.
        "ban.add" => ban_add(args, caller),
        "ban.del" => ban_del(args, caller),
        "ban.list" => ban_list(caller),
        "ban.selftest" => ban_selftest(caller),
        "auth.tail" => auth_tail(args, caller),
        other => Err(format!("unknown operation {other:?}")),
    };
    match result {
        Ok(data) => json!({"ok": true, "data": data}),
        Err(message) => json!({"ok": false, "message": message}),
    }
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn run_stdin(program: &str, script: &str) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| format!("{program}: failed to open stdin"))?;
    if let Err(error) = stdin.write_all(script.as_bytes()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("{program} input: {error}"));
    }
    drop(stdin);
    let output = child
        .wait_with_output()
        .map_err(|error| format!("{program}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

// ---------------------------------------------------------------- status / service

fn status() -> Result<Value, String> {
    let out = Command::new(SYSTEMCTL)
        .args(["is-active", GUARD_UNIT])
        .output()
        .map_err(|e| format!("systemctl: {e}"))?;
    let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(json!({"guard": state}))
}

fn service(args: &Value, caller: Caller) -> Result<Value, String> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or("missing action")?;
    let verb = match action {
        "start" => "start",
        "stop" => "stop",
        "restart" => "restart",
        other => return Err(format!("bad service action {other:?}")),
    };
    authorize(ACTION_SERVICE, caller)?;
    run(SYSTEMCTL, &[verb, GUARD_UNIT])?;
    Ok(json!({"unit": GUARD_UNIT, "action": verb}))
}

// ---------------------------------------------------------------- bundle install

pub fn valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// Parse a `sha256sum`-style manifest: `<64 hex>  <file name>` per line.
pub fn parse_manifest(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (hash, name) = line
            .split_once("  ")
            .ok_or_else(|| format!("bad manifest line {line:?}"))?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("bad hash in manifest for {name:?}"));
        }
        if !valid_file_name(name) || name == MANIFEST || name == MANIFEST_SIG {
            return Err(format!("bad file name in manifest: {name:?}"));
        }
        if !seen.insert(name.to_string()) {
            return Err(format!("duplicate entry in manifest: {name:?}"));
        }
        out.push((hash.to_ascii_lowercase(), name.to_string()));
        if out.len() > MAX_FILES {
            return Err("manifest lists too many files".into());
        }
    }
    if out.is_empty() {
        return Err("manifest is empty".into());
    }
    if !out.iter().any(|(_, n)| n == AGENT_NAME) {
        return Err(format!("manifest does not list {AGENT_NAME}"));
    }
    Ok(out)
}

fn check_source(source: &str, uid: u32) -> Result<PathBuf, String> {
    let path = PathBuf::from(source);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("source must be an absolute path without '..'".into());
    }
    let meta = fs::symlink_metadata(&path).map_err(|e| format!("source: {e}"))?;
    if !meta.is_dir() {
        return Err("source must be a real directory".into());
    }
    if meta.uid() != uid {
        return Err("source directory is not owned by the caller".into());
    }
    Ok(path)
}

/// Root-owned, unpredictable staging directory. Removed on drop.
struct Staging {
    path: PathBuf,
}

impl Staging {
    fn create(version: &str) -> Result<Self, String> {
        fs::create_dir_all(STAGING_ROOT).map_err(|e| format!("staging root: {e}"))?;
        fs::set_permissions(STAGING_ROOT, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("staging root perms: {e}"))?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            PathBuf::from(STAGING_ROOT).join(format!("{version}-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).map_err(|e| format!("staging dir: {e}"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("staging perms: {e}"))?;
        Ok(Self { path })
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn copy_regular(src: &Path, dst: &Path) -> Result<(), String> {
    // Re-check type via open(O_NOFOLLOW|O_NONBLOCK) so a TOCTOU symlink→FIFO swap
    // cannot hang root (FIFO open without O_NONBLOCK blocks until a writer).
    use std::os::unix::fs::OpenOptionsExt;
    let meta = fs::symlink_metadata(src).map_err(|e| format!("{}: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{} is a symlink", src.display()));
    }
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", src.display()));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!("{} is too large", src.display()));
    }
    let mut infile = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src)
        .map_err(|e| format!("open {}: {e}", src.display()))?;
    let meta2 = infile
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", src.display()))?;
    if !meta2.is_file() || meta2.file_type().is_symlink() {
        return Err(format!("{} changed type during copy", src.display()));
    }
    if meta2.len() > MAX_FILE_BYTES {
        return Err(format!("{} is too large", src.display()));
    }
    let mut outfile =
        fs::File::create(dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    std::io::copy(&mut infile, &mut outfile).map_err(|e| format!("copy {}: {e}", src.display()))?;
    Ok(())
}

fn path_str(p: &Path) -> Result<&str, String> {
    p.to_str().ok_or_else(|| "non-UTF-8 path".to_string())
}

fn verify_signature(staging: &Path) -> Result<(), String> {
    let manifest = staging.join(MANIFEST);
    let sig = staging.join(MANIFEST_SIG);
    run(
        MINISIGN,
        &[
            "-Vm",
            path_str(&manifest)?,
            "-p",
            PUBKEY,
            "-x",
            path_str(&sig)?,
        ],
    )
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn verify_hashes(staging: &Path, entries: &[(String, String)]) -> Result<(), String> {
    for (expected, name) in entries {
        let actual = sha256_file(&staging.join(name))?;
        if &actual != expected {
            return Err(format!("hash mismatch for {name}"));
        }
    }
    Ok(())
}

fn install_agent(src: &Path) -> Result<(), String> {
    let dir = Path::new(AGENT_BIN)
        .parent()
        .ok_or("agent path has no parent")?;
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = PathBuf::from(format!("{AGENT_BIN}.new"));
    fs::copy(src, &tmp).map_err(|e| format!("agent copy: {e}"))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("agent perms: {e}"))?;
    fs::rename(&tmp, AGENT_BIN).map_err(|e| format!("agent install: {e}"))?;
    Ok(())
}

fn install_release(staging: &Path, version: &str, names: &[String]) -> Result<(), String> {
    fs::create_dir_all(RELEASES_ROOT).map_err(|e| format!("releases root: {e}"))?;
    let final_dir = PathBuf::from(RELEASES_ROOT).join(version);
    let tmp_dir = PathBuf::from(RELEASES_ROOT).join(format!(".{version}.tmp"));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir(&tmp_dir).map_err(|e| format!("release tmp: {e}"))?;

    let mut all: Vec<&str> = names.iter().map(String::as_str).collect();
    all.push(MANIFEST);
    all.push(MANIFEST_SIG);
    for name in all {
        let mode = if name == AGENT_NAME { 0o755 } else { 0o644 };
        fs::copy(staging.join(name), tmp_dir.join(name))
            .map_err(|e| format!("release copy: {e}"))?;
        fs::set_permissions(tmp_dir.join(name), fs::Permissions::from_mode(mode))
            .map_err(|e| format!("release perms: {e}"))?;
    }
    if final_dir.exists() {
        fs::remove_dir_all(&final_dir).map_err(|e| format!("replace release: {e}"))?;
    }
    fs::rename(&tmp_dir, &final_dir).map_err(|e| format!("release rename: {e}"))?;

    install_agent(&final_dir.join(AGENT_NAME))?;

    // Atomic switch of `current`: create the new link beside it, then rename over it.
    let link_tmp = PathBuf::from(format!("{CURRENT_LINK}.tmp"));
    let _ = fs::remove_file(&link_tmp);
    std::os::unix::fs::symlink(&final_dir, &link_tmp).map_err(|e| format!("symlink: {e}"))?;
    fs::rename(&link_tmp, CURRENT_LINK).map_err(|e| format!("switch current: {e}"))?;
    Ok(())
}

fn bundle_install(args: &Value, caller: Caller) -> Result<Value, String> {
    let version = args
        .get("version")
        .and_then(Value::as_str)
        .ok_or("missing version")?;
    let source = args
        .get("source")
        .and_then(Value::as_str)
        .ok_or("missing source")?;
    if !valid_version(version) {
        return Err(format!("bad version {version:?}"));
    }
    authorize(ACTION_BUNDLE, caller)?;
    let source = check_source(source, caller.uid)?;

    let staging = Staging::create(version)?;
    let dir = staging.path.as_path();

    // 1. Copy the manifest and signature into root-owned staging, then verify the signature.
    copy_regular(&source.join(MANIFEST), &dir.join(MANIFEST))?;
    copy_regular(&source.join(MANIFEST_SIG), &dir.join(MANIFEST_SIG))?;
    verify_signature(dir)?;

    // 2. Only now trust the manifest. Copy each listed file and check its hash.
    let text = fs::read_to_string(dir.join(MANIFEST)).map_err(|e| format!("manifest: {e}"))?;
    let entries = parse_manifest(&text)?;
    for (_, name) in &entries {
        copy_regular(&source.join(name), &dir.join(name))?;
    }
    verify_hashes(dir, &entries)?;

    // 3. Install from the verified copies.
    let names: Vec<String> = entries.iter().map(|(_, n)| n.clone()).collect();
    install_release(dir, version, &names)?;
    Ok(json!({"version": version, "files": names.len()}))
}

// ---------------------------------------------------------------- settings overlay

#[derive(Clone, Copy)]
enum Kind {
    Bool,
    Int(i64, i64),
    Float(f64, f64),
    Enum(&'static [&'static str]),
    /// Free-form string (CIDR lists, paths). Max length enforced in validate_change.
    String,
}

/// Keys the Control Center may change. Must match configs/schema.yaml.
const SETTINGS_RULES: &[(&str, Kind)] = &[
    ("agent.enabled", Kind::Bool),
    ("agent.metrics_history", Kind::Int(1, 300)),
    ("agent.metrics_shadow", Kind::Bool),
    ("agent.network_sensor.enabled", Kind::Bool),
    ("agent.network_sensor.interval_sec", Kind::Int(10, 300)),
    ("agent.mode", Kind::Enum(&["userspace", "ebpf"])),
    ("agent.score_half_life_sec", Kind::Float(1.0, 3600.0)),
    ("agent.spectrogram", Kind::Bool),
    ("alerts.strict_secrets", Kind::Bool),
    ("ensemble.host_weight", Kind::Float(0.0, 1.0)),
    ("ensemble.agent_weight", Kind::Float(0.0, 1.0)),
    ("ensemble.risk_threshold", Kind::Float(0.0, 1.0)),
    ("forensic.enabled", Kind::Bool),
    ("forensic.max_disk_mb", Kind::Int(1, 10_240)),
    ("forensic.retention_days", Kind::Int(1, 3650)),
    ("incident_store.retention_days", Kind::Int(1, 3650)),
    ("incident_store.max_records", Kind::Int(1, 100_000)),
    ("incident_store.max_disk_mb", Kind::Int(1, 10_240)),
    ("kirk.allow_ssh_cidrs", Kind::String),
    ("kirk.vmi", Kind::Bool),
    ("kirk.vmi_backend", Kind::Enum(&["mock", "libvmi"])),
    ("kirk.vmi_trust", Kind::Enum(&["lab", "out-of-band"])),
    ("kirk.vmi_confirm", Kind::Int(1, 10)),
    ("monitor.interval_sec", Kind::Int(1, 3600)),
    (
        "response.mode",
        Kind::Enum(&["observe", "shield", "aggressive", "isolate"]),
    ),
    ("response.never_ban_cidrs", Kind::String),
    ("telegram.enabled", Kind::Bool),
    ("telegram.require_console_unlock", Kind::Bool),
    ("telegram.api_proxy", Kind::String),
    ("timeseries.enabled", Kind::Bool),
    ("ui.lang", Kind::Enum(&["en", "ru"])),
    ("web.enabled", Kind::Bool),
];

pub fn validate_change(key: &str, value: &Value) -> Result<(), String> {
    let kind = SETTINGS_RULES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, kind)| *kind)
        .ok_or_else(|| format!("{key} is not a setting the helper may change"))?;
    match (kind, value) {
        (Kind::Bool, Value::Bool(_)) => Ok(()),
        (Kind::Int(lo, hi), Value::Number(n)) => {
            let v = n
                .as_i64()
                .ok_or_else(|| format!("{key}: expected an integer"))?;
            if v >= lo && v <= hi {
                Ok(())
            } else {
                Err(format!("{key}: must be between {lo} and {hi}"))
            }
        }
        (Kind::Float(lo, hi), Value::Number(n)) => {
            let v = n
                .as_f64()
                .ok_or_else(|| format!("{key}: expected a number"))?;
            if v >= lo && v <= hi {
                Ok(())
            } else {
                Err(format!("{key}: must be between {lo} and {hi}"))
            }
        }
        (Kind::Enum(choices), Value::String(s)) => {
            if choices.contains(&s.as_str()) {
                Ok(())
            } else {
                Err(format!("{key}: must be one of {choices:?}"))
            }
        }
        (Kind::String, Value::String(s)) if key == "response.never_ban_cidrs" => {
            if s.len() > 2048 {
                return Err(format!("{key}: string too long (max 2048)"));
            }
            validate_never_ban_list(s)
        }
        (Kind::String, Value::String(s)) if key == "kirk.allow_ssh_cidrs" => {
            if s.len() > 2048 {
                return Err(format!("{key}: string too long (max 2048)"));
            }
            validate_allow_ssh_list(s)
        }
        (Kind::String, Value::String(s)) => {
            if s.len() > 2048 {
                Err(format!("{key}: string too long (max 2048)"))
            } else {
                Ok(())
            }
        }
        // never_ban / allow_ssh: JSON array of IP/CIDR strings or one comma-separated string
        (Kind::String, Value::Array(items))
            if key == "response.never_ban_cidrs" || key == "kirk.allow_ssh_cidrs" =>
        {
            let mut total = 0usize;
            let mut parts: Vec<&str> = Vec::new();
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(format!("{key}: list entries must be strings"));
                };
                total = total.saturating_add(s.len());
                if total > 2048 {
                    return Err(format!("{key}: string too long (max 2048)"));
                }
                parts.push(s);
            }
            let joined = parts.join(",");
            if key == "kirk.allow_ssh_cidrs" {
                validate_allow_ssh_list(&joined)
            } else {
                validate_never_ban_list(&joined)
            }
        }
        _ => Err(format!("{key}: wrong value type")),
    }
}

/// Mirror Python `validate_never_ban_cidr`: host or /24+ (v4) / /64+ (v6);
/// reject unspecified/loopback/0.0.0.0/8 (parsed, not string-compared).
fn validate_never_ban_cidr(raw: &str) -> Result<(), String> {
    use std::net::IpAddr;

    let token = raw.trim();
    if token.is_empty() {
        return Err("empty".into());
    }
    let (addr_s, prefix_opt) = match token.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (token, None),
    };
    let addr: IpAddr = addr_s
        .parse()
        .map_err(|_| format!("invalid_ip in {token}"))?;
    let (max_wide, host_pref) = match addr {
        IpAddr::V4(v4) => {
            // 0.0.0.0/8 + 127.0.0.0/8 + Class E/reserved 240/4 + broadcast (Python is_reserved).
            let o = v4.octets();
            let o0 = o[0];
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o0 == 0
                || o0 == 127
                || o0 >= 240
            {
                return Err("special_address".into());
            }
            (24u8, 32u8)
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return Err("special_address".into());
            }
            // Match Python: reject IPv4-mapped (::ffff:a.b.c.d).
            if v6.to_ipv4_mapped().is_some() {
                return Err("special_address".into());
            }
            (64u8, 128u8)
        }
    };
    let prefix: u8 = match prefix_opt {
        None => host_pref,
        Some(p) => p.parse().map_err(|_| format!("bad prefix in {token}"))?,
    };
    if prefix > host_pref {
        return Err("invalid_ip".into());
    }
    if prefix < max_wide {
        return Err("too_wide".into());
    }
    Ok(())
}

fn validate_never_ban_list(raw: &str) -> Result<(), String> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(());
    }
    for part in text.split([',', ';', ' ']) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        validate_never_ban_cidr(p).map_err(|e| format!("response.never_ban_cidrs: {e}"))?;
    }
    Ok(())
}

/// Looser than never_ban (admin SSH allow may be /8+), but still reject junk /0 / mapped.
fn validate_allow_ssh_cidr(raw: &str) -> Result<(), String> {
    use std::net::IpAddr;

    let token = raw.trim();
    if token.is_empty() {
        return Err("empty".into());
    }
    let (addr_s, prefix_opt) = match token.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (token, None),
    };
    let addr: IpAddr = addr_s
        .parse()
        .map_err(|_| format!("invalid_ip in {token}"))?;
    let (min_pref, host_pref) = match addr {
        IpAddr::V4(_) => (8u8, 32u8),
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some() {
                return Err("special_address".into());
            }
            (32u8, 128u8)
        }
    };
    let prefix: u8 = match prefix_opt {
        None => host_pref,
        Some(p) => p.parse().map_err(|_| format!("bad prefix in {token}"))?,
    };
    if prefix > host_pref {
        return Err("invalid_ip".into());
    }
    if prefix < min_pref {
        return Err("too_wide".into());
    }
    Ok(())
}

fn validate_allow_ssh_list(raw: &str) -> Result<(), String> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(());
    }
    for part in text.split([',', ';', ' ']) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        validate_allow_ssh_cidr(p).map_err(|e| format!("kirk.allow_ssh_cidrs: {e}"))?;
    }
    Ok(())
}

fn backup_path() -> PathBuf {
    PathBuf::from(format!("{SETTINGS_FILE}.bak"))
}

fn read_overlay(path: &Path) -> Result<Map<String, Value>, String> {
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(map)) => Ok(map),
            Ok(_) => Err(format!("{} is not a JSON object", path.display())),
            Err(e) => Err(format!("{}: {e}", path.display())),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn write_overlay(path: &Path, map: &Map<String, Value>) -> Result<(), String> {
    let dir = path.parent().ok_or("settings path has no parent")?;
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let body = serde_json::to_string_pretty(&Value::Object(map.clone()))
        .map_err(|e| format!("encode settings: {e}"))?;
    {
        let mut file = fs::File::create(&tmp).map_err(|e| format!("create settings tmp: {e}"))?;
        file.write_all(body.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("write settings tmp: {e}"))?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("settings perms: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("replace settings: {e}"))?;
    Ok(())
}

fn settings_apply(args: &Value, caller: Caller) -> Result<Value, String> {
    let changes = args
        .get("changes")
        .and_then(Value::as_object)
        .ok_or("missing changes object")?;
    if changes.is_empty() || changes.len() > MAX_CHANGES {
        return Err(format!("changes must hold 1..={MAX_CHANGES} keys"));
    }
    for (key, value) in changes {
        validate_change(key, value)?;
    }
    authorize(ACTION_SETTINGS, caller)?;

    let settings = Path::new(SETTINGS_FILE);
    let current = read_overlay(settings)?;
    let mut next = current.clone();
    for (key, value) in changes {
        next.insert(key.clone(), value.clone());
    }
    // Keep the previous state for one-step rollback, then write the new overlay.
    write_overlay(&backup_path(), &current)?;
    write_overlay(settings, &next)?;
    Ok(json!({"applied": changes.keys().collect::<Vec<_>>()}))
}

fn settings_rollback(caller: Caller) -> Result<Value, String> {
    authorize(ACTION_SETTINGS, caller)?;
    let settings = Path::new(SETTINGS_FILE);
    let bak = backup_path();
    if !bak.exists() {
        return Err("no previous settings to roll back to".into());
    }
    let previous = read_overlay(&bak)?;
    let current = read_overlay(settings)?;
    // Swap: the restored state becomes live, the replaced state becomes the new backup.
    write_overlay(settings, &previous)?;
    write_overlay(&bak, &current)?;
    Ok(json!({"keys": previous.len()}))
}

// ---------------------------------------------------------------- ban (nft sets via helper, F-02)

const NFT: &str = "/usr/sbin/nft";
const NFT_ALT: &str = "/usr/bin/nft";
const NEVER_BAN_FILE: &str = "/etc/sysspectogram/never_ban";
const GUARD_UIDS_FILE: &str = "/etc/sysspectogram/guard-uids";
const BAN_GROUP: &str = "sysspectogram";
const MAX_BAN_TTL_SEC: u64 = 7 * 24 * 3600;
const MIN_BAN_TTL_SEC: u64 = 60;
const MAX_BAN_ELEMENTS: usize = 50_000;
const SELFTEST_IP: &str = "192.0.2.1";

fn nft_bin() -> &'static str {
    if Path::new(NFT).is_file() {
        NFT
    } else {
        NFT_ALT
    }
}

/// Authorize ban.* by membership in group `sysspectogram` (or root / guard-uids), not polkit.
fn authorize_ban_group(caller: Caller) -> Result<(), String> {
    if caller.uid == 0 {
        return Ok(());
    }
    if guard_uids_allows(caller.uid) {
        return Ok(());
    }
    if uid_in_group(caller.uid, BAN_GROUP)? {
        return Ok(());
    }
    Err(format!(
        "not authorized: not in group {BAN_GROUP} (and not listed in {GUARD_UIDS_FILE})"
    ))
}

fn guard_uids_allows(uid: u32) -> bool {
    let Ok(text) = fs::read_to_string(GUARD_UIDS_FILE) else {
        return false;
    };
    text.lines().any(|l| {
        let t = l.split('#').next().unwrap_or("").trim();
        t.parse::<u32>().ok() == Some(uid)
    })
}

fn uid_in_group(uid: u32, group_name: &str) -> Result<bool, String> {
    // SAFETY: getgrnam / getpwuid return static libc buffers; we only read them.
    unsafe {
        let grp = libc::getgrnam(std::ffi::CString::new(group_name).unwrap().as_ptr());
        if grp.is_null() {
            return Err(format!("group {group_name} not found"));
        }
        let gid = (*grp).gr_gid;
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return Err(format!("uid {uid} has no passwd entry"));
        }
        let mut groups: Vec<libc::gid_t> = vec![0; 64];
        let mut ngroups: libc::c_int = groups.len() as libc::c_int;
        let rc = libc::getgrouplist(
            (*pw).pw_name,
            (*pw).pw_gid,
            groups.as_mut_ptr(),
            &mut ngroups,
        );
        if rc < 0 {
            groups.resize(ngroups as usize, 0);
            let rc2 = libc::getgrouplist(
                (*pw).pw_name,
                (*pw).pw_gid,
                groups.as_mut_ptr(),
                &mut ngroups,
            );
            if rc2 < 0 {
                return Err("getgrouplist failed".into());
            }
        }
        Ok(groups[..ngroups as usize].contains(&gid))
    }
}

fn is_cgnat(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

fn is_ula(v6: std::net::Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

/// Single-host IP only; reject CIDR, specials, junk (mirrors Python parse_ban_ip).
#[cfg(test)]
pub fn parse_helper_ban_ip(raw: &str) -> Result<std::net::IpAddr, String> {
    parse_helper_ban_ip_opt(raw, false)
}

/// Like ``parse_helper_ban_ip`` but private/ULA/CGNAT allowed when ``allow_private``.
pub fn parse_helper_ban_ip_opt(raw: &str, allow_private: bool) -> Result<std::net::IpAddr, String> {
    let token = raw.trim();
    if token.is_empty() || token.contains('/') || token.contains('%') {
        return Err(format!("invalid ban ip: {token:?}"));
    }
    if token.bytes().any(|b| {
        matches!(
            b,
            b';' | b'|'
                | b'&'
                | b'`'
                | b'$'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'\\'
                | b'"'
                | b'\''
                | b' '
                | b'\t'
                | b'\n'
                | b'\r'
        )
    }) {
        return Err(format!("invalid ban ip: {token:?}"));
    }
    let addr: std::net::IpAddr = token
        .parse()
        .map_err(|_| format!("invalid ban ip: {token:?}"))?;
    match addr {
        std::net::IpAddr::V4(v4)
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.octets()[0] >= 240 =>
        {
            Err(format!("refusing ban of special address: {addr}"))
        }
        std::net::IpAddr::V4(v4) if !allow_private && (v4.is_private() || is_cgnat(v4)) => {
            Err(format!("refusing ban of private/ULA/CGNAT address: {addr}"))
        }
        std::net::IpAddr::V6(v6)
            if v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some() =>
        {
            Err(format!("refusing ban of special address: {addr}"))
        }
        std::net::IpAddr::V6(v6) if !allow_private && is_ula(v6) => {
            Err(format!("refusing ban of private/ULA/CGNAT address: {addr}"))
        }
        _ => Ok(addr),
    }
}

#[derive(Debug, Clone)]
pub enum HelperBanTarget {
    Host(std::net::IpAddr),
    V6Prefix(String),
}

pub fn parse_helper_ban_target_opt(
    raw: &str,
    allow_private: bool,
) -> Result<HelperBanTarget, String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err(format!("invalid ban target: {token:?}"));
    }
    if !token.contains('/') {
        return Ok(HelperBanTarget::Host(parse_helper_ban_ip_opt(
            token,
            allow_private,
        )?));
    }
    parse_helper_v6_prefix(token, allow_private).map(HelperBanTarget::V6Prefix)
}

fn parse_helper_v6_prefix(token: &str, allow_private: bool) -> Result<String, String> {
    if token.bytes().any(|b| {
        matches!(
            b,
            b';' | b'|'
                | b'&'
                | b'`'
                | b'$'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'\\'
                | b'"'
                | b'\''
                | b' '
                | b'\t'
                | b'\n'
                | b'\r'
        )
    }) {
        return Err(format!("invalid ban target: {token:?}"));
    }
    let (addr_s, bits_s) = token
        .split_once('/')
        .ok_or_else(|| format!("invalid ban target: {token:?}"))?;
    let addr: std::net::Ipv6Addr = addr_s
        .parse()
        .map_err(|_| format!("invalid ban target: {token:?}"))?;
    if addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.is_unicast_link_local()
        || addr.to_ipv4_mapped().is_some()
    {
        return Err(format!("refusing ban of special address: {addr}"));
    }
    let prefix: u8 = bits_s
        .parse()
        .map_err(|_| format!("invalid ban target: {token:?}"))?;
    if !(48..=128).contains(&prefix) {
        return Err(format!("IPv6 ban prefix must be /48../128: {token:?}"));
    }
    if !allow_private && is_ula(addr) {
        return Err(format!("refusing ban of private/ULA/CGNAT address: {addr}"));
    }
    Ok(canonical_ipv6_prefix(addr, prefix))
}

fn canonical_ipv6_prefix(addr: std::net::Ipv6Addr, prefix: u8) -> String {
    let raw = u128::from_be_bytes(addr.octets());
    let mask = if prefix == 0 {
        0u128
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    let net = raw & mask;
    let masked = std::net::Ipv6Addr::from(net.to_be_bytes());
    format!("{masked}/{prefix}")
}

fn ipv6_prefix_bits(addr: std::net::Ipv6Addr, prefix: u8) -> u128 {
    let raw = u128::from_be_bytes(addr.octets());
    if prefix == 0 {
        return 0;
    }
    let mask = u128::MAX << (128 - u32::from(prefix));
    raw & mask
}

fn ipv6_prefixes_overlap(a: &str, b: &str) -> bool {
    let (a_addr, a_len) = match parse_v6_prefix_pair(a) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let (b_addr, b_len) = match parse_v6_prefix_pair(b) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let min = a_len.min(b_len);
    ipv6_prefix_bits(a_addr, min) == ipv6_prefix_bits(b_addr, min)
}

fn parse_v6_prefix_pair(token: &str) -> Result<(std::net::Ipv6Addr, u8), String> {
    let (addr_s, bits_s) = token
        .split_once('/')
        .ok_or_else(|| format!("bad prefix {token}"))?;
    let addr: std::net::Ipv6Addr = addr_s.parse().map_err(|_| format!("bad prefix {token}"))?;
    let bits: u8 = bits_s.parse().map_err(|_| format!("bad prefix {token}"))?;
    Ok((addr, bits))
}

fn target_nft_key(target: &HelperBanTarget) -> String {
    match target {
        HelperBanTarget::Host(addr) => addr.to_string(),
        HelperBanTarget::V6Prefix(cidr) => cidr.clone(),
    }
}

fn set_for_target(target: &HelperBanTarget) -> &'static str {
    match target {
        HelperBanTarget::Host(addr) => set_for(*addr),
        HelperBanTarget::V6Prefix(_) => "ban6",
    }
}

fn ip_in_never_ban_target(target: &HelperBanTarget, cidrs: &[String]) -> bool {
    match target {
        HelperBanTarget::Host(addr) => ip_in_never_ban(*addr, cidrs),
        HelperBanTarget::V6Prefix(cidr) => {
            cidrs.iter().any(|item| ipv6_prefixes_overlap(cidr, item))
        }
    }
}

fn helper_host_addrs() -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    let Ok(proc) = Command::new("ip")
        .args(["-j", "addr", "show", "up"])
        .output()
    else {
        return out;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&proc.stdout) else {
        return out;
    };
    let Some(arr) = v.as_array() else {
        return out;
    };
    for iface in arr {
        let Some(addrs) = iface.get("addr_info").and_then(|a| a.as_array()) else {
            continue;
        };
        for ai in addrs {
            if let Some(local) = ai.get("local").and_then(|x| x.as_str()) {
                if let Ok(addr) = local.parse::<std::net::IpAddr>() {
                    out.push(addr);
                }
            }
        }
    }
    out
}

fn host_overlaps_target(target: &HelperBanTarget) -> bool {
    match target {
        HelperBanTarget::Host(addr) => host_owns_address(*addr),
        HelperBanTarget::V6Prefix(cidr) => {
            let Ok((net_addr, bits)) = parse_v6_prefix_pair(cidr) else {
                return false;
            };
            helper_host_addrs().iter().any(|host| {
                let std::net::IpAddr::V6(v6) = host else {
                    return false;
                };
                ip_prefix_contains(
                    std::net::IpAddr::V6(net_addr),
                    bits,
                    std::net::IpAddr::V6(*v6),
                )
            })
        }
    }
}

fn helper_protected_reason_target(target: &HelperBanTarget) -> Option<&'static str> {
    match target {
        HelperBanTarget::Host(addr) => helper_protected_reason(*addr),
        HelperBanTarget::V6Prefix(cidr) => {
            for item in telegram_protect_cidrs() {
                if ipv6_prefixes_overlap(cidr, item) {
                    return Some("telegram/egress");
                }
            }
            for addr in helper_resolver_addrs() {
                if let std::net::IpAddr::V6(v6) = addr {
                    if cidr_covers_host(cidr, v6) {
                        return Some("resolver");
                    }
                }
            }
            for addr in helper_gateway_addrs() {
                if let std::net::IpAddr::V6(v6) = addr {
                    if cidr_covers_host(cidr, v6) {
                        return Some("default gateway");
                    }
                }
            }
            None
        }
    }
}

fn cidr_covers_host(cidr: &str, host: std::net::Ipv6Addr) -> bool {
    let Ok((net_addr, bits)) = parse_v6_prefix_pair(cidr) else {
        return false;
    };
    ip_prefix_contains(
        std::net::IpAddr::V6(net_addr),
        bits,
        std::net::IpAddr::V6(host),
    )
}

fn load_allow_private_bans() -> bool {
    if let Ok(overlay) = read_overlay(Path::new(SETTINGS_FILE)) {
        if let Some(v) = overlay.get("response.allow_private_bans") {
            return v.as_bool() == Some(true);
        }
    }
    false
}

/// Telegram publish ranges (same as Python DEFAULT_TELEGRAM_EGRESS_CIDRS).
fn telegram_protect_cidrs() -> Vec<&'static str> {
    vec![
        "149.154.160.0/20",
        "91.108.4.0/22",
        "91.108.8.0/22",
        "91.108.12.0/22",
        "91.108.16.0/22",
        "91.108.20.0/22",
        "91.108.56.0/22",
        "91.105.192.0/23",
        "185.76.151.0/24",
        "2001:b28:f23d::/48",
        "2001:b28:f23f::/48",
        "2001:67c:4e8::/48",
        "2001:b28:f23c::/48",
        "2a0a:f280::/32",
    ]
}

fn nameservers_from_resolv(text: &str) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(raw) = parts.next() else { continue };
        let host = raw.split('%').next().unwrap_or(raw);
        if let Ok(addr) = host.parse::<std::net::IpAddr>() {
            if matches!(
                addr,
                std::net::IpAddr::V4(v4) if v4.is_loopback() || v4.octets() == [127, 0, 0, 53]
            ) {
                continue;
            }
            if matches!(addr, std::net::IpAddr::V6(v6) if v6.is_loopback()) {
                continue;
            }
            out.push(addr);
        }
    }
    out
}

fn helper_resolver_addrs() -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        if let Ok(text) = fs::read_to_string(path) {
            out.extend(nameservers_from_resolv(&text));
        }
    }
    out
}

fn helper_gateway_addrs() -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    for args in [
        ["ip", "-o", "route", "show", "default"].as_slice(),
        ["ip", "-6", "-o", "route", "show", "default"].as_slice(),
    ] {
        let Ok(proc) = Command::new(args[0]).args(&args[1..]).output() else {
            continue;
        };
        let text = String::from_utf8_lossy(&proc.stdout);
        let parts: Vec<&str> = text.split_whitespace().collect();
        for (i, tok) in parts.iter().enumerate() {
            if *tok != "via" || i + 1 >= parts.len() {
                continue;
            }
            let host = parts[i + 1].split('%').next().unwrap_or(parts[i + 1]);
            if let Ok(addr) = host.parse::<std::net::IpAddr>() {
                out.push(addr);
            }
        }
    }
    out
}

fn helper_protected_reason(addr: std::net::IpAddr) -> Option<&'static str> {
    for cidr in telegram_protect_cidrs() {
        if let Some((base, bits)) = cidr.split_once('/') {
            if let (Ok(base_ip), Ok(prefix)) =
                (base.parse::<std::net::IpAddr>(), bits.parse::<u8>())
            {
                if ip_prefix_contains(base_ip, prefix, addr) {
                    return Some("telegram/egress");
                }
            }
        }
    }
    if helper_resolver_addrs().contains(&addr) {
        return Some("resolver");
    }
    if helper_gateway_addrs().contains(&addr) {
        return Some("default gateway");
    }
    None
}

fn clamp_ttl(raw: Option<u64>) -> Result<u64, String> {
    let ttl = raw.unwrap_or(3600);
    if ttl < MIN_BAN_TTL_SEC {
        return Err(format!("ttl_sec must be >= {MIN_BAN_TTL_SEC}"));
    }
    if ttl > MAX_BAN_TTL_SEC {
        return Err(format!("ttl_sec must be <= {MAX_BAN_TTL_SEC}"));
    }
    Ok(ttl)
}

/// Parse ``ttl_sec`` from JSON: missing → default; reject floats / negatives / non-numbers.
pub fn parse_ban_ttl(args: &Value) -> Result<Option<u64>, String> {
    if args.get("permanent") == Some(&Value::Bool(true)) {
        return Ok(None);
    }
    match args.get("ttl_sec") {
        None => clamp_ttl(Some(3600)).map(Some),
        Some(Value::Null) => clamp_ttl(Some(3600)).map(Some),
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                return clamp_ttl(Some(u)).map(Some);
            }
            if let Some(i) = n.as_i64() {
                if i < 0 {
                    return Err("ttl_sec must be a positive integer".into());
                }
                return clamp_ttl(Some(i as u64)).map(Some);
            }
            if let Some(f) = n.as_f64() {
                if !f.is_finite() || f.fract() != 0.0 || f <= 0.0 {
                    return Err(format!("ttl_sec must be a positive integer, got {f}"));
                }
                return clamp_ttl(Some(f as u64)).map(Some);
            }
            Err("ttl_sec must be a positive integer".into())
        }
        Some(_) => Err("ttl_sec must be a positive integer".into()),
    }
}

fn set_for(addr: std::net::IpAddr) -> &'static str {
    match addr {
        std::net::IpAddr::V4(_) => "ban4",
        std::net::IpAddr::V6(_) => "ban6",
    }
}

fn ensure_nft_table() -> Result<(), String> {
    let nft = nft_bin();
    let _ = run(nft, &["create", "table", "inet", "sysspectogram"]);
    let _ = run(
        nft,
        &[
            "create",
            "set",
            "inet",
            "sysspectogram",
            "ban4",
            "{",
            "type",
            "ipv4_addr",
            ";",
            "flags",
            "timeout",
            ";",
            "}",
        ],
    );
    let _ = run(
        nft,
        &[
            "create",
            "set",
            "inet",
            "sysspectogram",
            "ban6",
            "{",
            "type",
            "ipv6_addr",
            ";",
            "flags",
            "interval,timeout",
            ";",
            "}",
        ],
    );
    let _ = run(
        nft,
        &[
            "create",
            "chain",
            "inet",
            "sysspectogram",
            "input",
            "{",
            "type",
            "filter",
            "hook",
            "input",
            "priority",
            "-10",
            ";",
            "policy",
            "accept",
            ";",
            "}",
        ],
    );
    let list = Command::new(nft)
        .args(["list", "chain", "inet", "sysspectogram", "input"])
        .output()
        .map_err(|e| format!("nft list: {e}"))?;
    let out = String::from_utf8_lossy(&list.stdout);
    if !out.contains("@ban4") {
        let _ = run(
            nft,
            &[
                "add",
                "rule",
                "inet",
                "sysspectogram",
                "input",
                "ip",
                "saddr",
                "@ban4",
                "drop",
            ],
        );
    }
    if !out.contains("@ban6") {
        let _ = run(
            nft,
            &[
                "add",
                "rule",
                "inet",
                "sysspectogram",
                "input",
                "ip6",
                "saddr",
                "@ban6",
                "drop",
            ],
        );
    }
    Ok(())
}

fn load_never_ban_cidrs() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(text) = fs::read_to_string(NEVER_BAN_FILE) {
        for part in text.split([',', '\n', ' ']) {
            let t = part.trim();
            if !t.is_empty() && !t.starts_with('#') {
                out.push(t.to_string());
            }
        }
    }
    if let Ok(overlay) = read_overlay(Path::new(SETTINGS_FILE)) {
        if let Some(v) = overlay.get("response.never_ban_cidrs") {
            match v {
                Value::String(s) => {
                    for part in s.split([',', ' ']) {
                        let t = part.trim();
                        if !t.is_empty() {
                            out.push(t.to_string());
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            let t = s.trim();
                            if !t.is_empty() {
                                out.push(t.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn ip_in_never_ban(addr: std::net::IpAddr, cidrs: &[String]) -> bool {
    for raw in cidrs {
        if let Ok(one) = raw.parse::<std::net::IpAddr>() {
            if one == addr {
                return true;
            }
            continue;
        }
        if let Some((base, bits)) = raw.split_once('/') {
            let Ok(base_ip) = base.parse::<std::net::IpAddr>() else {
                continue;
            };
            let Ok(prefix) = bits.parse::<u8>() else {
                continue;
            };
            if ip_prefix_contains(base_ip, prefix, addr) {
                return true;
            }
        }
    }
    false
}

fn ip_prefix_contains(base: std::net::IpAddr, prefix: u8, addr: std::net::IpAddr) -> bool {
    match (base, addr) {
        (std::net::IpAddr::V4(b), std::net::IpAddr::V4(a)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(b) & mask) == (u32::from(a) & mask)
        }
        (std::net::IpAddr::V6(b), std::net::IpAddr::V6(a)) => {
            if prefix > 128 {
                return false;
            }
            let b = u128::from(b);
            let a = u128::from(a);
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (b & mask) == (a & mask)
        }
        _ => false,
    }
}

fn host_owns_address(addr: std::net::IpAddr) -> bool {
    // Best-effort: parse `ip -j addr` if present.
    let out = Command::new("/sbin/ip")
        .args(["-j", "addr"])
        .output()
        .or_else(|_| Command::new("/usr/bin/ip").args(["-j", "addr"]).output());
    let Ok(out) = out else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) else {
        return false;
    };
    let Some(arr) = v.as_array() else {
        return false;
    };
    for iface in arr {
        let Some(addrs) = iface.get("addr_info").and_then(|a| a.as_array()) else {
            continue;
        };
        for ai in addrs {
            if let Some(local) = ai.get("local").and_then(|x| x.as_str()) {
                if local.parse::<std::net::IpAddr>().ok() == Some(addr) {
                    return true;
                }
            }
        }
    }
    false
}

fn count_set_elements(set_name: &str) -> Result<usize, String> {
    let out = Command::new(nft_bin())
        .args(["-j", "list", "set", "inet", "sysspectogram", set_name])
        .output()
        .map_err(|e| format!("nft list set: {e}"))?;
    if !out.status.success() {
        return Ok(0);
    }
    let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) else {
        return Ok(0);
    };
    let mut n = 0usize;
    if let Some(arr) = v.as_array() {
        for item in arr {
            if let Some(elems) = item.pointer("/set/elem").and_then(|e| e.as_array()) {
                n += elems.len();
            }
        }
    }
    Ok(n)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NftBanElementState {
    ExactTimed,
    ExactPermanent,
    OverlapTimed,
    OverlapPermanent,
}

fn parse_nft_element_timeout(value: &Value, ip: &str) -> Option<NftBanElementState> {
    fn prefix_relation(address: &str, length: u8, target: &str) -> Option<bool> {
        let Ok(network) = address.parse::<std::net::IpAddr>() else {
            return None;
        };
        let (target_address, target_length) = if let Some((address, bits)) = target.split_once('/')
        {
            let (Ok(address), Ok(bits)) = (address.parse::<std::net::IpAddr>(), bits.parse::<u8>())
            else {
                return None;
            };
            (address, bits)
        } else if let Ok(address) = target.parse::<std::net::IpAddr>() {
            let bits = if address.is_ipv4() { 32 } else { 128 };
            (address, bits)
        } else {
            return None;
        };
        if network.is_ipv4() != target_address.is_ipv4()
            || length > if network.is_ipv4() { 32 } else { 128 }
            || target_length > if target_address.is_ipv4() { 32 } else { 128 }
        {
            return None;
        }
        let target_inside_element =
            length <= target_length && ip_prefix_contains(network, length, target_address);
        let element_inside_target =
            target_length <= length && ip_prefix_contains(target_address, target_length, network);
        if !target_inside_element && !element_inside_target {
            return None;
        }
        Some(length == target_length && target_inside_element)
    }

    fn value_relation(value: &Value, target: &str) -> Option<bool> {
        match value {
            Value::String(raw) => {
                if let Some((address, bits)) = raw.split_once('/') {
                    return bits
                        .parse::<u8>()
                        .ok()
                        .and_then(|length| prefix_relation(address, length, target));
                }
                let raw_address = raw.parse::<std::net::IpAddr>().ok()?;
                let (target_address, target_length) =
                    if let Some((address, bits)) = target.split_once('/') {
                        (
                            address.parse::<std::net::IpAddr>().ok()?,
                            bits.parse::<u8>().ok()?,
                        )
                    } else {
                        let address = target.parse::<std::net::IpAddr>().ok()?;
                        (address, if address.is_ipv4() { 32 } else { 128 })
                    };
                if raw_address.is_ipv4() != target_address.is_ipv4() {
                    return None;
                }
                let raw_length = if raw_address.is_ipv4() { 32 } else { 128 };
                if raw_address == target_address && raw_length == target_length {
                    Some(true)
                } else if target_length < raw_length
                    && ip_prefix_contains(target_address, target_length, raw_address)
                {
                    Some(false)
                } else {
                    None
                }
            }
            Value::Object(map) => {
                if let Some(value) = map.get("val") {
                    return value_relation(value, target);
                }
                if let Some(prefix) = map.get("prefix").and_then(Value::as_object) {
                    if let (Some(address), Some(length)) = (
                        prefix.get("addr").and_then(Value::as_str),
                        prefix.get("len").and_then(Value::as_u64),
                    ) {
                        return u8::try_from(length)
                            .ok()
                            .and_then(|length| prefix_relation(address, length, target));
                    }
                }
                if let (Some(address), Some(length)) = (
                    map.get("addr").and_then(Value::as_str),
                    map.get("len").and_then(Value::as_u64),
                ) {
                    return u8::try_from(length)
                        .ok()
                        .and_then(|length| prefix_relation(address, length, target));
                }
                None
            }
            Value::Array(rows) => {
                let relations = rows.iter().filter_map(|row| value_relation(row, target));
                let mut overlap = false;
                for exact in relations {
                    if exact {
                        return Some(true);
                    }
                    overlap = true;
                }
                overlap.then_some(false)
            }
            _ => None,
        }
    }

    fn element_state(value: &Value, target: &str) -> Option<NftBanElementState> {
        match value {
            Value::Object(map) => {
                if let Some(elem) = map.get("elem") {
                    return element_state(elem, target);
                }
                let candidate = map.get("val").unwrap_or(value);
                if let Some(exact) = value_relation(candidate, target) {
                    let timed = map.contains_key("timeout") || map.contains_key("expires");
                    return Some(match (exact, timed) {
                        (true, true) => NftBanElementState::ExactTimed,
                        (true, false) => NftBanElementState::ExactPermanent,
                        (false, true) => NftBanElementState::OverlapTimed,
                        (false, false) => NftBanElementState::OverlapPermanent,
                    });
                }
                map.values().find_map(|child| element_state(child, target))
            }
            Value::Array(rows) => {
                let mut overlap = None;
                for row in rows {
                    if let Some(state) = element_state(row, target) {
                        if matches!(
                            state,
                            NftBanElementState::ExactTimed | NftBanElementState::ExactPermanent
                        ) {
                            return Some(state);
                        }
                        overlap = Some(state);
                    }
                }
                overlap
            }
            Value::String(_) if value_relation(value, target) == Some(true) => {
                Some(NftBanElementState::ExactPermanent)
            }
            Value::String(_) if value_relation(value, target) == Some(false) => {
                Some(NftBanElementState::OverlapPermanent)
            }
            _ => None,
        }
    }

    fn visit(node: &Value, ip: &str) -> Option<NftBanElementState> {
        match node {
            Value::Object(map) => {
                if let Some(elem) = map.get("elem") {
                    if let Some(state) = element_state(elem, ip) {
                        return Some(state);
                    }
                }
                map.values().find_map(|child| visit(child, ip))
            }
            Value::Array(rows) => rows.iter().find_map(|child| visit(child, ip)),
            _ => None,
        }
    }
    visit(value, ip)
}

fn nft_element_timeout_state(
    set_name: &str,
    ip: &str,
) -> Result<Option<NftBanElementState>, String> {
    let output = Command::new(nft_bin())
        .args(["-j", "list", "set", "inet", "sysspectogram", set_name])
        .output()
        .map_err(|error| format!("nft list set: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "nft list set {} failed: {}",
            set_name,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let value: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("nft list set {} returned invalid JSON: {error}", set_name))?;
    Ok(parse_nft_element_timeout(&value, ip))
}

fn nft_ban_script(set_name: &str, ip: &str, ttl_sec: Option<u64>, refresh: bool) -> String {
    let add = if let Some(ttl) = ttl_sec {
        format!("add element inet sysspectogram {set_name} {{ {ip} timeout {ttl}s }}")
    } else {
        format!("add element inet sysspectogram {set_name} {{ {ip} }}")
    };
    if refresh {
        format!("delete element inet sysspectogram {set_name} {{ {ip} }}\n{add}\n")
    } else {
        format!("{add}\n")
    }
}

fn ban_add(args: &Value, caller: Caller) -> Result<Value, String> {
    let _ban_lock = BAN_OP_LOCK
        .lock()
        .map_err(|_| "ban operation lock poisoned".to_string())?;
    let _shared_ban_lock = SharedBanStateLock::acquire()?;
    authorize_ban_group(caller)?;
    let ip_raw = args.get("ip").and_then(Value::as_str).ok_or("missing ip")?;
    let allow_private = load_allow_private_bans();
    let target = parse_helper_ban_target_opt(ip_raw, allow_private)?;
    let ttl = parse_ban_ttl(args)?;
    let reason = args
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("guard")
        .chars()
        .take(64)
        .collect::<String>();
    if host_overlaps_target(&target) {
        return Err("refusing ban of host own address".into());
    }
    let never = load_never_ban_cidrs();
    if ip_in_never_ban_target(&target, &never) {
        return Err("never_ban skip".into());
    }
    if let Some(why) = helper_protected_reason_target(&target) {
        return Err(format!("protected skip ({why})"));
    }
    ensure_nft_table()?;
    let set_name = set_for_target(&target);
    let ip_s = target_nft_key(&target);
    let nft = nft_bin();
    let live_state = nft_element_timeout_state(set_name, &ip_s)?;
    if matches!(
        live_state,
        Some(NftBanElementState::OverlapTimed | NftBanElementState::OverlapPermanent)
    ) {
        return Err(
            "ban target overlaps an existing nft prefix; remove or target the prefix explicitly"
                .into(),
        );
    }
    if live_state == Some(NftBanElementState::ExactPermanent) {
        // Keep a permanent member unchanged for both automatic and manual repeats.
        return Ok(json!({
            "ip": ip_s,
            "ttl_sec": null,
            "permanent": true,
            "set": set_name,
            "backend": "nft"
        }));
    }
    let n = count_set_elements(set_name)?;
    if live_state.is_none() && n >= MAX_BAN_ELEMENTS {
        return Err(format!("ban set full ({MAX_BAN_ELEMENTS})"));
    }
    let script = nft_ban_script(
        set_name,
        &ip_s,
        ttl,
        live_state == Some(NftBanElementState::ExactTimed),
    );
    run_stdin(nft, &script)?;
    eprintln!(
        "sysspectogram-helper ban.add uid={} ip={} ttl={} reason={}",
        caller.uid,
        ip_s,
        ttl.map_or_else(|| "permanent".to_string(), |v| v.to_string()),
        reason
    );
    Ok(json!({
        "ip": ip_s,
        "ttl_sec": ttl,
        "permanent": ttl.is_none(),
        "set": set_name,
        "backend": "nft"
    }))
}

fn ban_del(args: &Value, caller: Caller) -> Result<Value, String> {
    let _ban_lock = BAN_OP_LOCK
        .lock()
        .map_err(|_| "ban operation lock poisoned".to_string())?;
    let _shared_ban_lock = SharedBanStateLock::acquire()?;
    authorize_ban_group(caller)?;
    let ip_raw = args.get("ip").and_then(Value::as_str).ok_or("missing ip")?;
    let target = parse_helper_ban_target_opt(ip_raw, true)?;
    let ip_s = target_nft_key(&target);
    let set_name = set_for_target(&target);
    let nft = nft_bin();
    match run(
        nft,
        &[
            "delete",
            "element",
            "inet",
            "sysspectogram",
            set_name,
            "{",
            &ip_s,
            "}",
        ],
    ) {
        Ok(()) => {}
        Err(e) if e.contains("No such file") || e.to_lowercase().contains("not found") => {}
        Err(e) => return Err(e),
    }
    eprintln!(
        "sysspectogram-helper ban.del uid={} ip={}",
        caller.uid, ip_s
    );
    Ok(json!({"ip": ip_s, "set": set_name}))
}

/// Parse nft `list set` texts. `ok=false` means that set was unreadable.
/// If every set failed, return Err (do not pretend the ban list is empty).
pub fn collect_ban_ips(listings: &[(bool, &str)]) -> Result<Vec<String>, String> {
    let mut ips = Vec::new();
    let mut listed = 0u32;
    for (ok, text) in listings {
        if !ok {
            continue;
        }
        listed += 1;
        for token in text.split_whitespace() {
            if let Ok(addr) = token
                .trim_matches(|c| c == ',' || c == '{' || c == '}')
                .parse::<std::net::IpAddr>()
            {
                ips.push(addr.to_string());
            }
        }
    }
    if listed == 0 {
        return Err("nft list set failed for ban4 and ban6".to_string());
    }
    Ok(ips)
}

fn ban_list(caller: Caller) -> Result<Value, String> {
    authorize_ban_group(caller)?;
    ensure_nft_table()?;
    let mut listings: Vec<(bool, String)> = Vec::new();
    for set_name in ["ban4", "ban6"] {
        let out = Command::new(nft_bin())
            .args(["list", "set", "inet", "sysspectogram", set_name])
            .output()
            .map_err(|e| format!("nft list: {e}"))?;
        listings.push((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ));
    }
    let borrowed: Vec<(bool, &str)> = listings
        .iter()
        .map(|(ok, text)| (*ok, text.as_str()))
        .collect();
    let ips = collect_ban_ips(&borrowed)?;
    Ok(json!({"ips": ips}))
}

const JOURNALCTL: &str = "/usr/bin/journalctl";
const JOURNALCTL_ALT: &str = "/bin/journalctl";
const MAX_AUTH_TAIL: u64 = 2000;

fn journalctl_bin() -> &'static str {
    if Path::new(JOURNALCTL).is_file() {
        JOURNALCTL
    } else {
        JOURNALCTL_ALT
    }
}

fn auth_tail(args: &Value, caller: Caller) -> Result<Value, String> {
    authorize_ban_group(caller)?;
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(200);
    if limit == 0 || limit > MAX_AUTH_TAIL {
        return Err(format!("limit must be 1..={MAX_AUTH_TAIL}"));
    }
    let cursor = args
        .get("cursor")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit_s = limit.to_string();
    let specs: &[&[&str]] = &[
        &["-u", "sshd"],
        &["-u", "sshd-session"],
        &["-u", "ssh"],
        &["_COMM=sshd-session"],
        &["_COMM=sshd"],
    ];
    let j = journalctl_bin();
    for spec in specs {
        let mut argv: Vec<&str> = Vec::with_capacity(spec.len() + 8);
        argv.extend_from_slice(spec);
        if let Some(c) = cursor {
            argv.push("--cursor");
            argv.push(c);
        }
        argv.push("-n");
        argv.push(&limit_s);
        argv.push("-o");
        argv.push("cat");
        argv.push("--no-pager");
        argv.push("--show-cursor");
        let out = Command::new(j)
            .args(&argv)
            .output()
            .map_err(|e| format!("journalctl: {e}"))?;
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines: Vec<String> = Vec::new();
        let mut next_cursor: Option<String> = None;
        for line in text.lines() {
            if line.starts_with("-- cursor:") {
                next_cursor = Some(line.trim_start_matches("-- cursor:").trim().to_string());
                continue;
            }
            if !line.trim().is_empty() {
                lines.push(line.to_string());
            }
        }
        if !lines.is_empty() {
            let mut data = Map::new();
            data.insert("lines".into(), json!(lines));
            if let Some(c) = next_cursor {
                data.insert("cursor".into(), json!(c));
            }
            return Ok(Value::Object(data));
        }
    }
    Ok(json!({"lines": [], "cursor": null}))
}

fn ban_selftest(caller: Caller) -> Result<Value, String> {
    authorize_ban_group(caller)?;
    ensure_nft_table()?;
    let nft = nft_bin();
    let _ = run(
        nft,
        &[
            "delete",
            "element",
            "inet",
            "sysspectogram",
            "ban4",
            "{",
            SELFTEST_IP,
            "}",
        ],
    );
    run(
        nft,
        &[
            "add",
            "element",
            "inet",
            "sysspectogram",
            "ban4",
            "{",
            SELFTEST_IP,
            "timeout",
            "1s",
            "}",
        ],
    )?;
    let _ = run(
        nft,
        &[
            "delete",
            "element",
            "inet",
            "sysspectogram",
            "ban4",
            "{",
            SELFTEST_IP,
            "}",
        ],
    );
    Ok(json!({"ok": true, "detail": "nft via helper ok"}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_rules() {
        assert!(valid_version("1.0.0"));
        assert!(!valid_version("1.0"));
        assert!(!valid_version("../1.0.0"));
        assert!(!valid_version("1.0.0-rc1"));
    }

    #[test]
    fn file_name_rules() {
        assert!(valid_file_name("sysspectogram-agent"));
        assert!(!valid_file_name("../x"));
        assert!(!valid_file_name("a/b"));
        assert!(!valid_file_name(".."));
    }

    #[test]
    fn manifest_parses_and_rejects_bad_lines() {
        let h = "a".repeat(64);
        let good = format!("{h}  sysspectogram-agent\n");
        assert_eq!(parse_manifest(&good).unwrap().len(), 1);
        assert!(parse_manifest(&format!("{h}  other\n")).is_err());
        assert!(parse_manifest(&format!(
            "{h}  sysspectogram-agent\n{h}  sysspectogram-agent\n"
        ))
        .is_err());
        assert!(parse_manifest(&format!("{h}  ../sysspectogram-agent\n")).is_err());
        assert!(parse_manifest("zz  sysspectogram-agent\n").is_err());
    }

    #[test]
    fn helper_ban_ip_rules() {
        assert!(parse_helper_ban_ip("198.51.100.7").is_ok());
        assert!(parse_helper_ban_ip("2001:db8::1").is_ok());
        assert!(parse_helper_ban_ip("0.0.0.0/0").is_err());
        assert!(parse_helper_ban_ip("127.0.0.1").is_err());
        assert!(parse_helper_ban_ip("1.2.3.4; flush").is_err());
        assert!(parse_helper_ban_ip("::1").is_err());
        assert!(parse_helper_ban_ip("::ffff:5.6.7.9").is_err());
        assert!(parse_helper_ban_ip("255.255.255.255").is_err());
        assert!(parse_helper_ban_ip("240.0.0.1").is_err());
        assert!(parse_helper_ban_ip("10.0.0.2").is_err());
        assert!(parse_helper_ban_ip("192.168.1.1").is_err());
        assert!(parse_helper_ban_ip("172.16.0.1").is_err());
        assert!(parse_helper_ban_ip("100.64.0.1").is_err());
        assert!(parse_helper_ban_ip("fc00::1").is_err());
        assert!(parse_helper_ban_ip_opt("10.0.0.2", true).is_ok());
        assert!(parse_helper_ban_ip_opt("fc00::1", true).is_ok());
        assert!(parse_helper_ban_ip_opt("10.0.0.2", false).is_err());
        assert!(parse_helper_ban_target_opt("10.0.0.2", true).is_ok());
        assert!(parse_helper_ban_target_opt("fc00::1", true).is_ok());
        let tg: std::net::IpAddr = "149.154.167.220".parse().unwrap();
        assert_eq!(helper_protected_reason(tg), Some("telegram/egress"));
        let ns = nameservers_from_resolv("nameserver 192.0.2.53\nnameserver 127.0.0.53\n");
        assert!(ns.contains(&"192.0.2.53".parse().unwrap()));
        assert!(!ns.iter().any(|a| a.to_string() == "127.0.0.53"));
    }

    #[test]
    fn ban_list_fails_when_both_sets_unread() {
        assert!(collect_ban_ips(&[(false, ""), (false, "error")]).is_err());
        let ips = collect_ban_ips(&[(true, "elements = { 203.0.113.9 }"), (false, "")]).unwrap();
        assert_eq!(ips, vec!["203.0.113.9".to_string()]);
    }

    #[test]
    fn helper_ban_target_prefix_rules() {
        assert!(parse_helper_ban_target_opt("2001:db8:1::/64", false).is_ok());
        assert!(parse_helper_ban_target_opt("2001:db8::1", false).is_ok());
        assert!(parse_helper_ban_target_opt("203.0.113.0/24", false).is_err());
        assert!(parse_helper_ban_target_opt("2001:db8::/32", false).is_err());
        assert!(parse_helper_ban_target_opt("2001:db8::1/47", false).is_err());
        let tg = HelperBanTarget::V6Prefix("2001:b28:f23d::/48".into());
        assert_eq!(helper_protected_reason_target(&tg), Some("telegram/egress"));
        let nb = HelperBanTarget::V6Prefix("2001:db8:1::/64".into());
        assert!(ip_in_never_ban_target(&nb, &["2001:db8::/32".into()]));
    }

    #[test]
    fn helper_ban_ttl_null_defaults_finite_and_permanent_is_explicit() {
        assert!(parse_ban_ttl(&json!({})).is_ok());
        assert!(parse_ban_ttl(&json!({"ttl_sec": 120})).is_ok());
        assert_eq!(
            parse_ban_ttl(&json!({"ttl_sec": null})).unwrap(),
            Some(3600)
        );
        assert_eq!(parse_ban_ttl(&json!({"permanent": true})).unwrap(), None);
        assert!(parse_ban_ttl(&json!({"ttl_sec": -1})).is_err());
        assert!(parse_ban_ttl(&json!({"ttl_sec": 120.5})).is_err());
        assert!(parse_ban_ttl(&json!({"ttl_sec": "3600"})).is_err());
    }

    #[test]
    fn nft_ban_state_parser_distinguishes_timed_permanent_and_absent() {
        let timed = json!([{"set":{"elem":[{"elem":{"val":"203.0.113.7","timeout":60000}}]}}]);
        let permanent = json!([{"set":{"elem":[{"elem":{"val":"203.0.113.7"}}]}}]);
        assert_eq!(
            parse_nft_element_timeout(&timed, "203.0.113.7"),
            Some(NftBanElementState::ExactTimed)
        );
        assert_eq!(
            parse_nft_element_timeout(&permanent, "203.0.113.7"),
            Some(NftBanElementState::ExactPermanent)
        );
        assert_eq!(parse_nft_element_timeout(&timed, "203.0.113.8"), None);
    }

    #[test]
    fn nft_ban_state_parser_reads_bare_members_and_prefix_elements() {
        let bare = json!([{"set":{"elem":["203.0.113.7"]}}]);
        let timed_prefix = json!([{"set":{"elem":[{
            "prefix":{"addr":"2001:db8:1::","len":64},
            "timeout":60000
        }]}}]);
        let permanent_prefix = json!([{"set":{"elem":[{
            "prefix":{"addr":"2001:db8:1::","len":64}
        }]}}]);

        assert_eq!(
            parse_nft_element_timeout(&bare, "203.0.113.7"),
            Some(NftBanElementState::ExactPermanent)
        );
        assert_eq!(
            parse_nft_element_timeout(&timed_prefix, "2001:db8:1::/64"),
            Some(NftBanElementState::ExactTimed)
        );
        assert_eq!(
            parse_nft_element_timeout(&permanent_prefix, "2001:db8:1::/64"),
            Some(NftBanElementState::ExactPermanent)
        );
        assert_eq!(
            parse_nft_element_timeout(&timed_prefix, "2001:db8:1::1"),
            Some(NftBanElementState::OverlapTimed)
        );
        let overlap_then_exact = json!([{"set":{"elem":[
            {"prefix":{"addr":"2001:db8:1::","len":64},"timeout":60000},
            "2001:db8:1::1"
        ]}}]);
        assert_eq!(
            parse_nft_element_timeout(&overlap_then_exact, "2001:db8:1::1"),
            Some(NftBanElementState::ExactPermanent)
        );
    }

    #[test]
    fn helper_refresh_and_promotion_use_one_nft_batch() {
        assert_eq!(
            nft_ban_script("ban6", "2001:db8:1::/64", None, true),
            "delete element inet sysspectogram ban6 { 2001:db8:1::/64 }\nadd element inet sysspectogram ban6 { 2001:db8:1::/64 }\n"
        );
        assert_eq!(
            nft_ban_script("ban6", "2001:db8:1::/64", Some(60), true),
            "delete element inet sysspectogram ban6 { 2001:db8:1::/64 }\nadd element inet sysspectogram ban6 { 2001:db8:1::/64 timeout 60s }\n"
        );
        assert_eq!(
            nft_ban_script("ban4", "203.0.113.7", Some(3600), false),
            "add element inet sysspectogram ban4 { 203.0.113.7 timeout 3600s }\n"
        );
    }

    #[test]
    fn never_ban_prefix_match() {
        let addr: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        assert!(ip_in_never_ban(addr, &["198.51.100.0/24".into()]));
        assert!(!ip_in_never_ban(addr, &["203.0.113.0/24".into()]));
        assert!(ip_in_never_ban(addr, &["198.51.100.7".into()]));
    }

    #[test]
    fn settings_values_are_checked() {
        assert!(validate_change("kirk.vmi", &json!(true)).is_ok());
        assert!(validate_change("kirk.vmi", &json!("yes")).is_err());
        assert!(validate_change("response.mode", &json!("shield")).is_ok());
        assert!(validate_change("response.mode", &json!("nuke")).is_err());
        assert!(validate_change(
            "response.never_ban_cidrs",
            &json!("203.0.113.10, 198.51.100.20/32")
        )
        .is_ok());
        assert!(validate_change(
            "response.never_ban_cidrs",
            &json!(["203.0.113.10/32", "198.51.100.20/32"])
        )
        .is_ok());
        assert!(validate_change("response.never_ban_cidrs", &json!("0.0.0.0/0")).is_err());
        assert!(validate_change("response.never_ban_cidrs", &json!("127.0.0.1/32")).is_err());
        assert!(validate_change("response.never_ban_cidrs", &json!("127.0.0.0/24")).is_err());
        assert!(validate_change("response.never_ban_cidrs", &json!("0.0.0.1/32")).is_err());
        assert!(validate_change("response.never_ban_cidrs", &json!("000.0.0.0/32")).is_err());
        assert!(validate_change("response.never_ban_cidrs", &json!("240.0.0.1/32")).is_err());
        assert!(validate_change("response.never_ban_cidrs", &json!("255.255.255.255/32")).is_err());
        assert!(validate_change("response.never_ban_cidrs", &json!([1, 2])).is_err());
        assert!(validate_never_ban_cidr("203.0.113.10/32").is_ok());
        assert!(validate_never_ban_cidr("240.0.0.0/24").is_err());
        assert!(validate_change("ui.lang", &json!("ru")).is_ok());
        assert!(validate_change("web.enabled", &json!(true)).is_ok());
        assert!(validate_change("telegram.enabled", &json!(true)).is_ok());
        assert!(validate_change("monitor.interval_sec", &json!(0)).is_err());
        assert!(validate_change("ensemble.risk_threshold", &json!(0.7)).is_ok());
        assert!(validate_change("ensemble.risk_threshold", &json!(1.5)).is_err());
        assert!(validate_change("forensic.enabled", &json!(false)).is_ok());
        assert!(validate_change("forensic.enabled", &json!("true")).is_err());
        assert!(validate_change("forensic.retention_days", &json!(7)).is_ok());
        assert!(validate_change("forensic.retention_days", &json!(0)).is_err());
        assert!(validate_change("forensic.max_disk_mb", &json!(256)).is_ok());
        assert!(validate_change("forensic.max_disk_mb", &json!(10_241)).is_err());
        assert!(validate_change("incident_store.retention_days", &json!(365)).is_ok());
        assert!(validate_change("incident_store.retention_days", &json!(3651)).is_err());
        assert!(validate_change("incident_store.max_records", &json!(10_000)).is_ok());
        assert!(validate_change("incident_store.max_records", &json!(100_001)).is_err());
        assert!(validate_change("incident_store.max_disk_mb", &json!(256)).is_ok());
        assert!(validate_change("incident_store.max_disk_mb", &json!(10_241)).is_err());
        assert!(validate_change("ssh.PermitRootLogin", &json!("yes")).is_err());
    }
}
