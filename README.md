# netwatch-rs

## Maintenance notice

`netwatch-rs` is no longer actively maintained.

Please use the newer C implementation instead:

https://github.com/sergey-chekriy/netwatch-c

It provides better functionality and avoids external package-manager dependencies on macOS.

## Description
Tool periodically checks active TCP connections, compares the process name and executable path against an allowlist, writes suspicious connections to a log, and can optionally turn Wi-Fi off when something unexpected is detected.

The tool is intentionally simple:

- `lsof` is used to read active network connections.
- macOS `proc_pidpath` is used to resolve the real executable path for a process.
- `networksetup` is used to disable Wi-Fi.
- `launchd` can run the tool automatically on a schedule.

The default configuration runs in `dryRun` mode, so it only logs what it would do.

## Why

The goal is not to replace a firewall, EDR, antivirus, or Little Snitch-style tool.

The goal is to have a small, auditable, local watcher for a personal allowlist-based workflow. It is useful when you want to know when an unexpected process opens a network connection, especially after cleaning up a potentially compromised machine or when working in a more defensive environment.

## Features

- Checks active `ESTABLISHED` and `LISTEN` connections.
- Supports process allowlisting by both process name and executable path.
- Supports prefix path matching with `*`.
- Supports deny patterns that always take priority.
- Automatically allows localhost `LISTEN` connections.
- Logs suspicious connections with executable path.
- Can disable Wi-Fi when suspicious activity is detected.
- Can be run manually or through `launchd`.
- Works with the old process-name-only allowlist format, but the path-based format is recommended.

## Requirements

- macOS
- Rust toolchain
- `lsof` and `networksetup`, both available on macOS by default

Install Rust if needed:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Then restart the shell or run:

```bash
source "$HOME/.cargo/env"
```

## Build

```bash
git clone https://github.com/YOUR-USER/netwatch-rs.git
cd netwatch-rs
cargo build --release
```

The binary will be created here:

```bash
./target/release/netwatch
```

## Manual install

Create the working directory:

```bash
mkdir -p ~/.watch
```

Copy the binary:

```bash
cp ./target/release/netwatch ~/.watch/netwatch
chmod +x ~/.watch/netwatch
```

Copy the example config:

```bash
cp examples/netwatch.config.example.json ~/.watch/netwatch.config.json
```

Edit the config before enabling automatic Wi-Fi shutdown:

```bash
nano ~/.watch/netwatch.config.json
```

Keep this while tuning the allowlist:

```json
"dryRun": true
```

Run manually:

```bash
~/.watch/netwatch ~/.watch/netwatch.config.json
```

Expected output when everything is allowed:

```text
[2026-06-16T13:31:35.469366+00:00] OK
```

## Configuration

Example:

```json
{
  "dryRun": true,
  "interface": "Wi-Fi",
  "logPath": "/Users/serg/.watch/netwatch.log",

  "denyPatterns": [
    "144.172.104.196",
    "165.140.86.183",
    ":1247",
    ":2246",
    ".task",
    "parser",
    "font3",
    "plog3",
    "npm-compiler"
  ],

  "allowProcesses": {
    "WhatsApp": "/Applications/WhatsApp.app/Contents/MacOS/WhatsApp",
    "ChatGPT": "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
    "ChatGPTHe": "/Applications/ChatGPT.app/Contents/Resources/ChatGPTHelper",
    "Google": "/Applications/Google Chrome.app/Contents/*",
    "firefox": "/Applications/Firefox.app/Contents/MacOS/firefox",
    "ssh": "/usr/bin/ssh"
  },

  "allowRemoteHosts": []
}
```

### `dryRun`

When `dryRun` is `true`, the tool only logs what it would do:

```json
"dryRun": true
```

When `dryRun` is `false`, the tool disables Wi-Fi if suspicious connections are found:

```json
"dryRun": false
```

Use `dryRun: true` until the allowlist is stable.

### `interface`

The Wi-Fi interface name used by `networksetup`:

```json
"interface": "Wi-Fi"
```

On most Macs this is `Wi-Fi`.

### `logPath`

Path to the log file:

```json
"logPath": "/Users/serg/.watch/netwatch.log"
```

The tool logs suspicious connections and errors. It does not write `OK` runs to the log.

### `denyPatterns`

Deny patterns are matched against the raw `lsof` connection line. They always have priority over allowlists.

Example:

```json
"denyPatterns": [
  "144.172.104.196",
  ":2246",
  ".task",
  "parser"
]
```

If a connection line contains one of these patterns, it is treated as suspicious even if the process is otherwise allowed.

### `allowProcesses`

Recommended format:

```json
"allowProcesses": {
  "WhatsApp": "/Applications/WhatsApp.app/Contents/MacOS/WhatsApp",
  "Google": "/Applications/Google Chrome.app/Contents/*"
}
```

The key is the process name as shown by `lsof`. Note that macOS often truncates process names in `lsof`, for example:

```text
ChatGPTHe
WeatherWi
ONLYOFFIC
editors_h
```

The value is the expected executable path.

A trailing `*` means prefix match:

```json
"Google": "/Applications/Google Chrome.app/Contents/*"
```

Multiple paths can be allowed for the same process:

```json
"ollama": [
  "/Applications/Ollama.app/Contents/*",
  "/usr/local/bin/ollama",
  "/opt/homebrew/bin/ollama"
]
```

The old format is still supported, but it only checks the process name and is less secure:

```json
"allowProcesses": ["WhatsApp", "Google", "ssh"]
```

### `allowRemoteHosts`

Remote host prefixes can also be allowed:

```json
"allowRemoteHosts": [
  "149.154.",
  "151.101."
]
```

This is useful for known CDNs or services, but process path allowlisting is usually safer than remote IP allowlisting because IP ranges can change.

## How the decision logic works

For each active connection:

```text
1. If the line matches denyPatterns → suspicious
2. Else if it is localhost LISTEN → allowed
3. Else if process name and executable path match allowProcesses → allowed
4. Else if remote host starts with one of allowRemoteHosts → allowed
5. Else → suspicious
```

When suspicious connections are found, the log entry looks like this:

```text
DRY RUN: would disable Wi-Fi
WhatsApp  12562 serg  120u  IPv4 ... TCP 10.33.0.2:60589->31.13.72.48:5222 (ESTABLISHED)
  PATH: /Applications/WhatsApp.app/Contents/MacOS/WhatsApp
```

## Install as a launchd job

The repository includes a helper script:

```bash
./scripts/install-macos.sh
```

It expects:

```text
~/.watch/netwatch
~/.watch/netwatch.config.json
```

It creates:

```text
~/Library/LaunchAgents/com.serg.netwatch.plist
```

The default interval is 1800 seconds, or 30 minutes.

Check status:

```bash
launchctl list | grep -i netwatch
```

A normal result may look like this:

```text
-       0       com.serg.netwatch
```

The `-` means the job is not currently running. This is normal because the tool runs, checks connections, and exits. `0` means the last run completed successfully.

Inspect the plist:

```bash
plutil -p ~/Library/LaunchAgents/com.serg.netwatch.plist
```

## Remove launchd job

```bash
./scripts/remove-macos.sh
```

Or manually:

```bash
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.serg.netwatch.plist" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/com.serg.netwatch.plist"
```

## Logs

Main log:

```bash
tail -50 ~/.watch/netwatch.log
```

Launchd stdout/stderr logs:

```bash
tail -50 ~/.watch/netwatch.launchd.out.log
tail -50 ~/.watch/netwatch.launchd.err.log
```

The main log is written only for suspicious connections and errors. Successful `OK` checks are printed during manual runs but not appended to the main log.

## Tuning the allowlist

Start with:

```json
"dryRun": true
```

Run manually:

```bash
~/.watch/netwatch ~/.watch/netwatch.config.json
```

For every suspicious but legitimate process, inspect it:

```bash
ps -p <PID> -o pid,ppid,user,lstart,etime,comm,command
lsof -p <PID> | head -80
```

Then add the exact executable path to `allowProcesses`.

Prefer exact paths when possible:

```json
"WhatsApp": "/Applications/WhatsApp.app/Contents/MacOS/WhatsApp"
```

Use prefix paths for apps with many helpers:

```json
"Google": "/Applications/Google Chrome.app/Contents/*"
```

Avoid allowlisting very broad process names unless the path is also narrow. For example, avoid this:

```json
"com.apple": "/System/*"
```

A safer Safari/WebKit example:

```json
"com.apple": "/System/Volumes/Preboot/Cryptexes/App/System/Library/StagedFrameworks/Safari/*"
```
logPath

Path to the log file:

```json
"logPath": "/Users/your_user_name/.watch/netwatch.log"
```

Use an absolute path. Do not use ~/.watch/netwatch.log in the JSON config, because ~ is expanded by the shell, not by the tool.

If logPath is omitted in netwatch.config.json, the tool uses:

```text
$HOME/.watch/netwatch.log
```

The tool logs suspicious connections and errors. It does not write OK runs to the log.
## Safety notes

This tool is intentionally defensive and simple, but it is not a full security product.

Important limitations:

- It checks periodically, not continuously.
- It sees active connections at the time it runs.
- It relies on `lsof` output for connection listing.
- It can produce false positives until the allowlist is tuned.
- Disabling Wi-Fi can interrupt active work.

Recommended workflow:

1. Start with `dryRun: true`.
2. Tune the allowlist.
3. Review logs for several days.
4. Only then consider `dryRun: false`.

## License

MIT
