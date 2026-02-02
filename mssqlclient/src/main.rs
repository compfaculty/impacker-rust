//! mssqlclient: TDS/MSSQL client with interactive SQL shell (impacket mssqlclient equivalent).

mod shell;

use anyhow::Result;
use clap::Parser;
use impacker_tds::MssqlClient;
use std::path::PathBuf;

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

    let mut client = MssqlClient::connect(host, port).await?;
    client.prelogin("", false).await?;

    let ok = if args.windows_auth || nthash.is_some() {
        client
            .login_ntlm(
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
        client
            .login_sql(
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
