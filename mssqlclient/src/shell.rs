//! Interactive SQL shell for mssqlclient.

use anyhow::Result;
use impacker_tds::MssqlClient;
use std::io::{self, Write};
use tokio::io::{AsyncBufReadExt, BufReader};

pub async fn run(mut _client: MssqlClient, _show_queries: bool) -> Result<()> {
    println!("[!] Press help for extra shell commands");
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin).lines();
    loop {
        print!("SQL> ");
        io::stdout().flush()?;
        let line = match reader.next_line().await? {
            Some(l) => l,
            None => break,
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("exit") || line.eq_ignore_ascii_case("quit") {
            break;
        }
        if line.eq_ignore_ascii_case("help") {
            println!("  exit                       - exit shell");
            println!("  help                       - this help");
            println!("  <SQL>                      - execute SQL (batch not yet implemented)");
            continue;
        }
        // TODO: client.send_batch(line) and print rows
        println!("(batch execution not yet implemented)");
    }
    Ok(())
}
