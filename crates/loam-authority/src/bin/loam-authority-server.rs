//! Standalone in-memory Axum reference **Authority** server and OpenAPI generator CLI.

use std::net::SocketAddr;
use std::sync::Arc;

use loam_authority::{MemoryAuthority, server};
use loam_core::SystemClock;

#[derive(Debug)]
struct CliArgs {
    print_openapi: bool,
    bind: SocketAddr,
    authority_id: String,
    max_clock_skew_ms: Option<u64>,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut print_openapi = false;
    let mut bind: SocketAddr = "127.0.0.1:8080"
        .parse()
        .expect("default bind address is valid");
    let mut authority_id = "loam-memory-authority".to_string();
    let mut max_clock_skew_ms: Option<u64> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--print-openapi" => print_openapi = true,
            "--bind" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--bind requires a socket address".to_string())?;
                bind = raw
                    .parse()
                    .map_err(|e| format!("invalid --bind address '{raw}': {e}"))?;
            }
            "--authority-id" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--authority-id requires a non-empty value".to_string())?;
                if raw.is_empty() {
                    return Err("--authority-id cannot be empty".to_string());
                }
                authority_id = raw;
            }
            "--max-clock-skew-ms" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--max-clock-skew-ms requires a u64 value".to_string())?;
                let ms = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --max-clock-skew-ms '{raw}': {e}"))?;
                max_clock_skew_ms = Some(ms);
            }
            "--help" | "-h" => {
                println!(
                    "Usage: loam-authority-server [--print-openapi] [--bind ADDR] [--authority-id ID] [--max-clock-skew-ms MS]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    Ok(CliArgs {
        print_openapi,
        bind,
        authority_id,
        max_clock_skew_ms,
    })
}

#[tokio::main]
async fn main() {
    let args = parse_args().unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });

    if args.print_openapi {
        print!("{}", server::openapi_yaml());
        return;
    }

    let authority = Arc::new(MemoryAuthority::new(
        args.authority_id.clone(),
        args.max_clock_skew_ms,
        Arc::new(SystemClock),
    ));
    let app = server::router(authority);
    let listener = tokio::net::TcpListener::bind(args.bind)
        .await
        .unwrap_or_else(|e| {
            eprintln!("failed to bind {}: {e}", args.bind);
            std::process::exit(1);
        });
    eprintln!(
        "loam-authority-server ({}) listening on http://{}",
        args.authority_id, args.bind
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .unwrap_or_else(|e| {
            eprintln!("server error: {e}");
            std::process::exit(1);
        });
}
