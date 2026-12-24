//! `tenon`: scan, wrap, proxy, shield, lock, diff, keygen, doctor, history,
//! undo.

mod undo;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use tenon_protocol::lock::{McpLock, ToolsStatus};
use tenon_proxy::config::{Policy, load_servers, wrap};
use tenon_proxy::launch::{LaunchArgs, capture, diff, launch};
use tenon_proxy::transport::resolve_program;
use tenon_proxy::{Mode, keys, serve};
use tenon_shield::{Shield, ShieldConfig};

#[derive(Parser)]
#[command(
    name = "tenon",
    version,
    about = "Deterministic security gateway for MCP"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    Audit,
    Enforce,
}

impl From<ModeArg> for Mode {
    fn from(mode: ModeArg) -> Self {
        match mode {
            ModeArg::Audit => Self::Audit,
            ModeArg::Enforce => Self::Enforce,
        }
    }
}

#[derive(clap::Args)]
struct Files {
    /// MCP client configuration.
    #[arg(long, default_value = ".mcp.json")]
    config: PathBuf,
    #[arg(long, default_value = "mcp-lock.json")]
    lock: PathBuf,
    #[arg(long, default_value = "tenon.toml")]
    policy: PathBuf,
}

#[derive(Subcommand)]
enum Command {
    /// Statically scan a repository. Exits 1 on critical or high findings.
    Scan {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, conflicts_with = "sarif")]
        json: bool,
        #[arg(long)]
        sarif: bool,
        /// Write mcp-lock.json and tenon.toml into the scanned folder, unless
        /// they already exist.
        #[arg(long)]
        write: bool,
    },
    /// Route every server in the client configuration through the proxy.
    Wrap {
        #[command(flatten)]
        files: Files,
        #[arg(long)]
        mode: Option<ModeArg>,
    },
    /// Run one server behind the gateway (normally started by your MCP client).
    Proxy {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "mcp-lock.json")]
        lock: PathBuf,
        #[arg(long, default_value = "tenon.toml")]
        policy: PathBuf,
        #[arg(long)]
        mode: Option<ModeArg>,
        /// Bridge address, or `off`.
        #[arg(long)]
        bridge: Option<String>,
        /// Serve Streamable HTTP on this loopback address instead of stdio.
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        /// The server command.
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Run the server-side shield in front of an MCP server.
    Shield {
        #[arg(long, default_value = "shield.toml")]
        config: PathBuf,
    },
    /// Connect to every server and pin its tools into mcp-lock.json.
    Lock {
        #[command(flatten)]
        files: Files,
    },
    /// Show how the live servers differ from mcp-lock.json. Exits 1 on drift.
    Diff {
        #[command(flatten)]
        files: Files,
    },
    /// Create an Ed25519 identity and print its public key.
    Keygen {
        #[arg(long, default_value = ".tenon/client.key")]
        out: PathBuf,
    },
    /// Show recent calls: lane, status and what can be undone.
    History(undo::HistoryArgs),
    /// Roll back what calls changed, newest first. Exits 1 if anything could
    /// not be.
    Undo(undo::UndoArgs),
    /// Check this project's Tenon setup.
    Doctor {
        #[command(flatten)]
        files: Files,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse().command).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("tenon: {error}");
            ExitCode::from(2)
        }
    }
}

fn absolute(path: &Path) -> Result<String, String> {
    std::path::absolute(path)
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn write_json(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("{}: {e}", path.display()))
}

async fn run(command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Scan {
            path,
            json,
            sarif,
            write,
        } => scan(&path, json, sarif, write),
        Command::Wrap { files, mode } => {
            let mut args = vec![
                "--config".to_string(),
                absolute(&files.config)?,
                "--lock".into(),
                absolute(&files.lock)?,
                "--policy".into(),
                absolute(&files.policy)?,
            ];
            if let Some(mode) = mode {
                args.push("--mode".into());
                args.push(match mode {
                    ModeArg::Audit => "audit".into(),
                    ModeArg::Enforce => "enforce".into(),
                });
            }
            let executable = std::env::current_exe().map_err(|e| e.to_string())?;
            let (json, wrapped) = wrap(&files.config, &executable.to_string_lossy(), &args)
                .map_err(|e| e.to_string())?;
            let backup = files.config.with_extension("json.tenon-backup");
            if !backup.exists() {
                std::fs::copy(&files.config, &backup).map_err(|e| e.to_string())?;
            }
            write_json(&files.config, &json)?;
            println!(
                "wrapped {} (original: {})",
                wrapped.join(", "),
                backup.display()
            );
            println!("next: tenon lock");
            Ok(ExitCode::SUCCESS)
        }
        Command::Proxy {
            server,
            config,
            lock,
            policy,
            mode,
            bridge,
            listen,
            command,
        } => {
            let engine = launch(LaunchArgs {
                server,
                command,
                config,
                lock,
                policy,
                mode: mode.map(Mode::from),
                bridge,
            })
            .await?;
            match listen {
                Some(address) => {
                    let listener = tokio::net::TcpListener::bind(address)
                        .await
                        .map_err(|e| e.to_string())?;
                    let address = listener.local_addr().map_err(|e| e.to_string())?;
                    eprintln!("tenon: MCP on http://{address}/mcp");
                    serve::http(engine, listener)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                None => serve::stdio(engine).await.map_err(|e| e.to_string())?,
            }
            // Reading stdin holds a blocking thread the runtime cannot cancel.
            std::process::exit(0);
        }
        Command::Shield { config } => {
            let parsed = ShieldConfig::load(&config)?;
            let keypair = keys::load_or_create(&parsed.key_file)?;
            eprintln!(
                "tenon shield: public key {} (give this to proxies)",
                keypair.public_key().to_hex()
            );
            let listener = tokio::net::TcpListener::bind(&parsed.listen)
                .await
                .map_err(|e| format!("{}: {e}", parsed.listen))?;
            let address = listener.local_addr().map_err(|e| e.to_string())?;
            eprintln!("tenon shield: {address} -> {}", parsed.upstream);
            let shield = Shield::new(parsed, keypair).map_err(|e| e.to_string())?;
            shield.serve(listener).await.map_err(|e| e.to_string())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Lock { files } => {
            let lock = capture(&files.config, &files.policy).await?;
            lock.save(&files.lock).map_err(|e| e.to_string())?;
            for (name, server) in &lock.servers {
                let tools: Vec<&str> = server
                    .tools
                    .iter()
                    .flat_map(|t| t.keys().map(String::as_str))
                    .collect();
                println!("{name}: pinned {}", tools.join(", "));
            }
            println!("wrote {}. Review it and commit it.", files.lock.display());
            Ok(ExitCode::SUCCESS)
        }
        Command::Diff { files } => {
            let lock = McpLock::load(&files.lock).map_err(|e| e.to_string())?;
            let found = diff(&lock, &files.config, &files.policy).await?;
            if found.is_empty() {
                println!("no drift");
                return Ok(ExitCode::SUCCESS);
            }
            for (name, change) in found {
                if !change.launch.is_empty() {
                    println!(
                        "{name}: launch changed: {} (not started)",
                        change.launch.join(", ")
                    );
                }
                for tool in &change.tools.added {
                    println!("{name}: + {tool}");
                }
                for tool in &change.tools.removed {
                    println!("{name}: - {tool}");
                }
                for tool in &change.tools.changed {
                    println!("{name}: ~ {} ({})", tool.tool, tool.fields.join(", "));
                }
                for line in &change.surface {
                    println!("{name}: ~ {}", tenon_proxy::policy::visible(line));
                }
            }
            Ok(ExitCode::FAILURE)
        }
        Command::Keygen { out } => {
            let keypair = keys::create(&out)?;
            println!(
                "secret key: {} (keep it out of version control)",
                out.display()
            );
            println!("public key: {}", keypair.public_key().to_hex());
            println!("key id:     {}", keypair.kid());
            Ok(ExitCode::SUCCESS)
        }
        Command::Doctor { files } => Ok(doctor(&files).await),
        Command::History(args) => undo::history(args).await,
        Command::Undo(args) => undo::undo(args).await,
    }
}

fn scan(path: &Path, json: bool, sarif: bool, write: bool) -> Result<ExitCode, String> {
    let report = tenon_scanner::scan_dir(path).map_err(|e| e.to_string())?;
    if json || sarif {
        let value = if sarif {
            report.to_sarif()
        } else {
            serde_json::to_value(&report).map_err(|e| e.to_string())?
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        );
    } else {
        for f in &report.findings {
            println!(
                "{:?} {} {}:{}\n  {}\n  {}",
                f.severity, f.rule_id, f.file, f.line, f.title, f.snippet
            );
        }
        println!(
            "score {} ({}), {} findings, {} files",
            report.score,
            report.grade,
            report.findings.len(),
            report.files_scanned
        );
        for warning in &report.warnings {
            println!("warning: {warning}");
        }
    }
    if write {
        let policy = path.join("tenon.toml");
        if !policy.exists() {
            std::fs::write(&policy, &report.policy_toml).map_err(|e| e.to_string())?;
        }
        let lock = path.join("mcp-lock.json");
        if let Some(generated) = &report.lock
            && !lock.exists()
        {
            generated.save(&lock).map_err(|e| e.to_string())?;
        }
    }
    let severe = report
        .findings
        .iter()
        .any(|f| f.severity.deduction() >= tenon_scanner::Severity::High.deduction());
    Ok(if severe {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

async fn doctor(files: &Files) -> ExitCode {
    let mut healthy = true;
    let mut check = |ok: bool, text: String| {
        println!("{} {text}", if ok { "ok  " } else { "FAIL" });
        healthy &= ok;
    };
    let policy = Policy::load(&files.policy);
    check(
        policy.is_ok(),
        match &policy {
            Ok(_) => format!("policy {}", files.policy.display()),
            Err(e) => e.to_string(),
        },
    );
    let lock = McpLock::load(&files.lock);
    match &lock {
        Ok(l) if l.tools_status == Some(ToolsStatus::PendingLiveCapture) => check(
            false,
            "lock is pending_live_capture: run `tenon lock`".into(),
        ),
        Ok(l) => check(true, format!("lock pins {} tools", l.tools.len())),
        Err(e) => check(false, format!("lock {}: {e}", files.lock.display())),
    }
    match load_servers(&files.config) {
        Ok(servers) => {
            for (name, spec) in servers {
                if let Some(command) = &spec.command {
                    check(
                        resolve_program(command).is_some(),
                        format!("{name}: `{command}` on PATH"),
                    );
                }
                if let Ok(lock) = &lock {
                    let drift = lock.server_drift(&name, &spec.pin);
                    check(
                        drift.is_empty(),
                        format!("{name}: launch matches the lock {}", drift.join(", ")),
                    );
                }
            }
        }
        Err(e) => check(false, e.to_string()),
    }
    if let Ok(policy) = &policy {
        match tokio::net::TcpListener::bind(&policy.proxy.bridge).await {
            Ok(_) => check(true, format!("bridge port {} is free", policy.proxy.bridge)),
            Err(e) => check(
                e.kind() == std::io::ErrorKind::AddrInUse,
                format!(
                    "bridge {}: {e} (a running proxy is fine)",
                    policy.proxy.bridge
                ),
            ),
        }
    }
    if healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
