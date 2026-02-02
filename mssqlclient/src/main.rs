//! mssqlclient: TDS/MSSQL client with interactive SQL shell (impacket mssqlclient equivalent).

mod shell;

use anyhow::{Context, Result};
use clap::Parser;
use impacker_tds::MssqlClient;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const BANNER: &str = "Impacker mssqlclient (Rust) - TDS/MSSQL client";

/// Parse target: [[domain/]username[:password]@]hostname
fn parse_target(target: &str) -> (String, String, String, String) {
    let target = target.trim();
    let (rest, host) = if let Some(at) = target.rfind('@') {
        (
            target[..at].trim().to_string(),
            target[at + 1..].trim().to_string(),
        )
    } else {
        (String::new(), target.to_string())
    };
    let host = if host.is_empty() { rest.clone() } else { host };
    let (domain, user, pass) = if rest.is_empty() {
        (String::new(), String::new(), String::new())
    } else {
        let (domain, user, pass) = if let Some(slash) = rest.find('/') {
            let domain = rest[..slash].to_string();
            let u = rest[slash + 1..].trim();
            let (user, pass) = if let Some(colon) = u.find(':') {
                (u[..colon].to_string(), u[colon + 1..].to_string())
            } else {
                (u.to_string(), String::new())
            };
            (domain, user, pass)
        } else if let Some(colon) = rest.find(':') {
            (
                String::new(),
                rest[..colon].to_string(),
                rest[colon + 1..].to_string(),
            )
        } else {
            (String::new(), rest.to_string(), String::new())
        };
        (domain, user, pass)
    };
    (domain, user, pass, host)
}

/// Load non-empty, non-comment lines from a file (trimmed; skip empty and #).
fn load_lines(path: &Path) -> Result<Vec<String>> {
    let s = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    let lines: Vec<String> = s
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();
    if lines.is_empty() {
        anyhow::bail!("no valid lines in {}", path.display());
    }
    Ok(lines)
}

/// Parse login into (domain, username). domain\user or domain/user => (domain, user); else ("", login).
fn parse_login(login: &str) -> (String, String) {
    let login = login.trim();
    if let Some(slash) = login.find(['\\', '/']) {
        (
            login[..slash].to_string(),
            login[slash + 1..].trim().to_string(),
        )
    } else {
        (String::new(), login.to_string())
    }
}

#[derive(Parser)]
#[command(name = "mssqlclient")]
#[command(about = "TDS/MSSQL client (impacket mssqlclient equivalent)")]
struct Args {
    /// Target: [[domain/]username[:password]@]hostname
    target: String,

    /// Database name
    #[arg(short = 'd', long = "db")]
    db: Option<String>,

    /// Use Windows (NTLM) authentication
    #[arg(long = "windows-auth")]
    windows_auth: bool,

    /// NTLM hashes LMHASH:NTHASH (no password)
    #[arg(long = "hashes")]
    hashes: Option<String>,

    /// Kerberos (not implemented in Phase 1)
    #[arg(short = 'k')]
    kerberos: bool,

    /// AES key for Kerberos (hex)
    #[arg(long = "aesKey")]
    aes_key: Option<String>,

    /// DC IP
    #[arg(long = "dc-ip")]
    dc_ip: Option<String>,

    /// Target IP (if different from hostname)
    #[arg(long = "target-ip")]
    target_ip: Option<String>,

    /// Port (default 1433)
    #[arg(short = 'p', long = "port", default_value = "1433")]
    port: u16,

    /// Logins file (one per line); use with -P for list mode
    #[arg(short = 'l', long = "logins")]
    logins: Option<PathBuf>,

    /// Passwords file (one per line); use with -l for list mode
    #[arg(short = 'P', long = "passwords")]
    passwords: Option<PathBuf>,

    /// Max concurrent login attempts in list mode (default 10)
    #[arg(long = "parallel", default_value = "10")]
    parallel: usize,

    /// Commands to run (non-interactive)
    #[arg(long = "command", num_args = 0..)]
    command: Option<Vec<String>>,

    /// Input file with commands
    #[arg(long = "file")]
    file: Option<PathBuf>,

    /// Host name property for connection
    #[arg(long = "host-name", default_value = "")]
    host_name: String,

    /// App name property
    #[arg(long = "app-name", default_value = "")]
    app_name: String,

    /// Debug logging
    #[arg(long = "debug")]
    debug: bool,

    /// Timestamp on log lines
    #[arg(long = "ts")]
    ts: bool,

    /// Show queries
    #[arg(long = "show")]
    show: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let _ = (args.ts, args.debug);
    tracing_subscriber::fmt()
        .with_env_filter(if args.debug { "debug" } else { "info" })
        .with_target(false)
        .init();

    println!("{}", BANNER);

    let (domain, username, password, remote_name) = parse_target(&args.target);
    let host = args.target_ip.as_deref().unwrap_or(remote_name.as_str());
    let port = args.port;
    let db = args.db.as_deref().unwrap_or("");

    if args.kerberos {
        eprintln!("Kerberos (-k) is not implemented in Phase 1. Use NTLM (default).");
        std::process::exit(1);
    }

    let list_mode = args.logins.is_some() && args.passwords.is_some();
    if args.logins.is_some() != args.passwords.is_some() {
        eprintln!("Both -l and -P required for list mode.");
        std::process::exit(1);
    }

    let client = if list_mode {
        let logins_path = args.logins.as_ref().unwrap();
        let passwords_path = args.passwords.as_ref().unwrap();
        let logins = load_lines(logins_path)?;
        let passwords = load_lines(passwords_path)?;
        let pairs: Vec<(String, String, String)> = logins
            .into_iter()
            .flat_map(|login| {
                let (d, u) = parse_login(&login);
                passwords
                    .iter()
                    .cloned()
                    .map(move |p| (d.clone(), u.clone(), p))
            })
            .collect();
        if pairs.is_empty() {
            anyhow::bail!("No (login, password) pairs from -l and -P files");
        }
        let num_pairs = pairs.len();
        let parallel = args.parallel.clamp(1, 64);
        let num_workers = parallel.min(num_pairs);
        tracing::info!(
            "Trying {} credential pairs ({} workers)...",
            num_pairs,
            num_workers
        );
        let pairs = Arc::new(pairs);
        let index = Arc::new(AtomicUsize::new(0));
        let (winner_tx, mut winner_rx) = mpsc::channel::<MssqlClient>(1);
        let (done_tx, mut done_rx) = mpsc::channel::<()>(1);
        let host = host.to_string();
        let db = db.to_string();
        let host_name = args.host_name.clone();
        let app_name = args.app_name.clone();
        let windows_auth = args.windows_auth;

        let worker_handles: Vec<JoinHandle<()>> = (0..num_workers)
            .map(|_| {
                let pairs = Arc::clone(&pairs);
                let index = Arc::clone(&index);
                let winner_tx = winner_tx.clone();
                let host = host.clone();
                let db = db.clone();
                let host_name = host_name.clone();
                let app_name = app_name.clone();
                tokio::spawn(async move {
                    loop {
                        let i = index.fetch_add(1, Ordering::SeqCst);
                        if i >= pairs.len() {
                            break;
                        }
                        let (domain, username, password) = pairs[i].clone();
                        let login_display = if domain.is_empty() {
                            username.clone()
                        } else {
                            format!("{}\\{}", domain, username)
                        };
                        tracing::info!("Trying {}...", login_display);
                        let mut c = match MssqlClient::connect(&host, port).await {
                            Ok(c) => c,
                            Err(e) => {
                                tracing::debug!("connect failed for {}: {}", login_display, e);
                                continue;
                            }
                        };
                        if let Err(e) = c.prelogin("", false).await {
                            tracing::debug!("prelogin failed for {}: {}", login_display, e);
                            continue;
                        }
                        let ok = if windows_auth {
                            c.login_ntlm(
                                &host_name,
                                &app_name,
                                &host,
                                &db,
                                &domain,
                                &username,
                                &password,
                                &host_name,
                                None,
                                &[],
                            )
                            .await
                        } else {
                            c.login_sql(&host_name, &app_name, &host, &db, &username, &password)
                                .await
                        };
                        match ok {
                            Ok(true) => {
                                tracing::info!("Logged in as {}", login_display);
                                let _ = winner_tx.send(c).await;
                                break;
                            }
                            Ok(false) => {
                                tracing::debug!("login failed for {}", login_display);
                            }
                            Err(e) => {
                                tracing::debug!("login error for {}: {}", login_display, e);
                            }
                        }
                    }
                })
            })
            .collect();

        let done_tx2 = done_tx.clone();
        tokio::spawn(async move {
            for h in worker_handles {
                let _ = h.await;
            }
            let _ = done_tx2.send(()).await;
        });

        tokio::select! {
            Some(c) = winner_rx.recv() => c,
            Some(()) = done_rx.recv() => {
                eprintln!("No valid credential.");
                std::process::exit(1);
            }
            else => {
                eprintln!("No valid credential.");
                std::process::exit(1);
            }
        }
    } else {
        let nthash = if let Some(ref h) = args.hashes {
            let parts: Vec<&str> = h.splitn(2, ':').collect();
            if parts.len() >= 2 && !parts[1].is_empty() {
                hex::decode(parts[1]).ok()
            } else {
                None
            }
        } else {
            None
        };

        let password = if password.is_empty() && nthash.is_none() && !username.is_empty() {
            rpassword::prompt_password("Password: ").unwrap_or_default()
        } else {
            password
        };

        let mut c = MssqlClient::connect(host, port).await?;
        c.prelogin("", false).await?;

        let ok = if args.windows_auth || nthash.is_some() {
            c.login_ntlm(
                &args.host_name,
                &args.app_name,
                host,
                db,
                &domain,
                &username,
                &password,
                &args.host_name,
                nthash.as_deref(),
                &[],
            )
            .await?
        } else {
            c.login_sql(
                &args.host_name,
                &args.app_name,
                host,
                db,
                &username,
                &password,
            )
            .await?
        };

        if !ok {
            eprintln!("Login failed.");
            std::process::exit(1);
        }
        c
    };

    if let Some(cmds) = args.command {
        for c in cmds {
            println!("SQL> {}", c);
            // TODO: client.send_batch(&c) and print rows
        }
    } else if let Some(path) = &args.file {
        let s = tokio::fs::read_to_string(path).await?;
        for line in s.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("--") {
                continue;
            }
            println!("SQL> {}", line);
            // TODO: client.send_batch(line)
        }
    } else {
        shell::run(client, args.show).await?;
    }

    Ok(())
}
