use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::Deserialize;
use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Deserialize)]
struct Config {
    #[serde(rename = "logPath")]
    log_path: Option<String>,

    #[serde(rename = "dryRun", default)]
    dry_run: bool,

    interface: Option<String>,

    #[serde(rename = "denyPatterns", default)]
    deny_patterns: Vec<String>,

    #[serde(rename = "allowProcesses", default)]
    allow_processes: Option<AllowProcesses>,

    #[serde(rename = "allowRemoteHosts", default)]
    allow_remote_hosts: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AllowProcesses {
    Names(Vec<String>),
    Paths(HashMap<String, PathRule>),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PathRule {
    One(String),
    Many(Vec<String>),
}

fn sh(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("failed to run {cmd}"))?;
    if !out.status.success() {
        bail!("{cmd} failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn sh_silent(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .stderr(Stdio::null())
        .output()
        .with_context(|| format!("failed to run {cmd}"))?;

    if !out.status.success() {
        bail!("{cmd} failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn has_any(s: &str, list: &[String]) -> bool {
    let s = s.to_lowercase();
    list.iter().any(|x| s.contains(&x.to_lowercase()))
}

fn proc_of(line: &str) -> &str {
    line.split_whitespace().next().unwrap_or("")
}

fn pid_of(line: &str) -> Option<i32> {
    line.split_whitespace().nth(1)?.parse().ok()
}

fn remote_of(line: &str) -> String {
    line.split("->")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or("")
        .split('(')
        .next()
        .unwrap_or("")
        .to_string()
}

fn get_connections() -> Result<Vec<String>> {
    Ok(sh("lsof", &["-i", "-n", "-P"])?
        .lines()
        .filter(|line| line.contains("ESTABLISHED") || line.contains("LISTEN"))
        .map(String::from)
        .collect())
}

fn executable_path(pid: i32, proc_name: &str, cache: &mut HashMap<i32, String>) -> String {
    if let Some(path) = cache.get(&pid) {
        return path.clone();
    }

    let result = proc_pid_path(pid)
        .or_else(|| lsof_executable_path(pid, proc_name))
        .unwrap_or_else(|| "unknown".to_string());

    cache.insert(pid, result.clone());
    result
}

#[cfg(target_os = "macos")]
fn proc_pid_path(pid: i32) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let len =
        unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };

    if len <= 0 {
        return None;
    }
    buf.truncate(len as usize);
    String::from_utf8(buf).ok()
}

#[cfg(not(target_os = "macos"))]
fn proc_pid_path(_pid: i32) -> Option<String> {
    None
}

fn lsof_executable_path(pid: i32, proc_name: &str) -> Option<String> {
    let pid_s = pid.to_string();
    let out = sh_silent("lsof", &["-a", "-p", &pid_s, "-d", "txt", "-Fn"]).unwrap_or_default();

    let paths: Vec<String> = out
        .lines()
        .filter_map(|line| line.strip_prefix('n'))
        .filter(|p| is_good_path_candidate(p))
        .map(String::from)
        .collect();

    let proc_path = paths.iter().find(|p| {
        Path::new(p)
            .file_name()
            .and_then(|x| x.to_str())
            .unwrap_or("")
            .starts_with(proc_name)
    });
    let app_path = paths.iter().find(|p| p.contains(".app/Contents/"));
    let system_path = paths.iter().find(|p| {
        p.starts_with("/System/")
            || p.starts_with("/usr/")
            || p.starts_with("/bin/")
            || p.starts_with("/sbin/")
    });

    proc_path
        .or(app_path)
        .or(system_path)
        .or(paths.first())
        .cloned()
}

fn is_bad_path_candidate(p: &str) -> bool {
    let lower = p.to_lowercase();
    [
        ".strings",
        ".stringsdict",
        ".loctable",
        ".car",
        ".dat",
        ".db",
        ".sqlite",
        ".sqlite-shm",
        ".plist",
        ".png",
        ".jpg",
        ".jpeg",
        ".icns",
        ".nib",
        ".ttf",
        ".otf",
        ".dylib",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
}

fn is_good_path_candidate(p: &str) -> bool {
    if is_bad_path_candidate(p) {
        return false;
    }

    p.starts_with("/Applications/")
        || p.starts_with("/System/Applications/")
        || p.starts_with("/System/Library/")
        || p.starts_with("/System/Volumes/Preboot/Cryptexes/App/")
        || p.starts_with("/usr/bin/")
        || p.starts_with("/usr/sbin/")
        || p.starts_with("/usr/libexec/")
        || p.starts_with("/bin/")
        || p.starts_with("/sbin/")
        || p.starts_with("/opt/homebrew/")
}

fn path_allowed(actual: &str, expected: &PathRule) -> bool {
    match expected {
        PathRule::One(rule) => path_matches(actual, rule),
        PathRule::Many(rules) => rules.iter().any(|rule| path_matches(actual, rule)),
    }
}

fn path_matches(actual: &str, rule: &str) -> bool {
    if let Some(prefix) = rule.strip_suffix('*') {
        return actual.starts_with(prefix);
    }
    actual == rule
}

fn process_allowed(line: &str, cfg: &Config, cache: &mut HashMap<i32, String>) -> bool {
    let Some(allowed) = &cfg.allow_processes else {
        return false;
    };
    let proc = proc_of(line);

    match allowed {
        AllowProcesses::Names(names) => names.iter().any(|name| name == proc),
        AllowProcesses::Paths(paths) => {
            let Some(rule) = paths.get(proc) else {
                return false;
            };
            let Some(pid) = pid_of(line) else {
                return false;
            };
            path_allowed(&executable_path(pid, proc, cache), rule)
        }
    }
}

fn describe(line: &str, cache: &mut HashMap<i32, String>) -> String {
    let proc = proc_of(line);
    let path = pid_of(line)
        .map(|pid| executable_path(pid, proc, cache))
        .unwrap_or_else(|| "unknown".to_string());
    format!("{line}\n  PATH: {path}")
}

fn is_allowed(line: &str, cfg: &Config, cache: &mut HashMap<i32, String>) -> bool {
    if has_any(line, &cfg.deny_patterns) {
        return false;
    }
    if line.contains("LISTEN") && (line.contains("127.0.0.1") || line.contains("localhost")) {
        return true;
    }
    if process_allowed(line, cfg, cache) {
        return true;
    }

    let remote = remote_of(line);
    cfg.allow_remote_hosts
        .iter()
        .any(|host| remote.starts_with(host))
}

fn log_line(log_path: &str, msg: &str) -> Result<()> {
    if let Some(parent) = Path::new(log_path).parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    writeln!(file, "[{}] {}", Utc::now().to_rfc3339(), msg)?;
    Ok(())
}

fn disable_wifi(cfg: &Config, log_path: &str, reason: &str, is_terminal: bool) -> Result<()> {
    let interface = cfg.interface.as_deref().unwrap_or("Wi-Fi");
    let prefix = if cfg.dry_run {
        "DRY RUN: would disable"
    } else {
        "Wi-Fi disabled"
    };
    let msg = format!("{prefix} {interface}\n{reason}");

    log_line(log_path, &msg)?;
    if is_terminal {
        println!("{msg}");
    }
    if !cfg.dry_run {
        sh("networksetup", &["-setairportpower", interface, "off"])?;
    }
    Ok(())
}

fn default_log_path() -> String {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    format!("{home}/.watch/netwatch.log")
}

fn run() -> Result<()> {
    let cfg_path = env::args()
        .nth(1)
        .unwrap_or_else(|| "./netwatch.config.json".to_string());
    let cfg: Config = serde_json::from_str(&fs::read_to_string(&cfg_path)?)?;
    let log_path = cfg.log_path.clone().unwrap_or_else(default_log_path);
    let is_terminal = env::var("TERM").is_ok();
    let mut cache = HashMap::new();

    let mut suspicious = Vec::new();

    for line in get_connections()? {
        if !is_allowed(&line, &cfg, &mut cache) {
            suspicious.push(describe(&line, &mut cache));
        }
    }

    if !suspicious.is_empty() {
        disable_wifi(&cfg, &log_path, &suspicious.join("\n"), is_terminal)?;
    } else if is_terminal {
        println!("[{}] OK", Utc::now().to_rfc3339());
    }

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        let log_path = default_log_path();
        let msg = format!("ERROR: {e:?}");
        let _ = log_line(&log_path, &msg);
        eprintln!("{msg}");
        std::process::exit(1);
    }
}
