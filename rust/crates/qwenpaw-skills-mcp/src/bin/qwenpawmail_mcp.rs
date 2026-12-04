//! Standalone pure-Rust `qwenpawmail-mcp` stdio JSON-RPC 2.0 MCP server binary.

#![forbid(unsafe_code)]

use qwenpaw_skills_mcp::MailMcpServer;
use tokio::io::{stdin, stdout, BufReader};

#[tokio::main]
async fn main() {
    let server = match MailMcpServer::from_env() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("qwenpawmail-mcp init error: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = server.serve_stdio(BufReader::new(stdin()), stdout()).await {
        eprintln!("qwenpawmail-mcp fatal error: {err}");
        std::process::exit(1);
    }
}
