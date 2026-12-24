//! `tenon history` and `tenon undo`.
//!
//! Files are restored here. An inverse call needs a connection to its server,
//! so when one is planned the running proxy is asked to do the whole job.

use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tenon_protocol::receipt::ReceiptLog;
use tenon_proxy::bridge::request_undo;
use tenon_proxy::keys;
use tenon_proxy::launch::Workspace;
use tenon_proxy::policy::visible;
use tenon_proxy::recourse::journal;
use tenon_recourse::rollback::{
    Action, Executed, Item, Outcome, Report, Request, Selector, rollback,
};
use tenon_recourse::wal::{Entry, Journal};

#[derive(clap::Args)]
pub struct HistoryArgs {
    /// Only this session.
    #[arg(long)]
    session: Option<String>,
    #[arg(long, default_value_t = 20)]
    limit: usize,
    #[arg(long)]
    json: bool,
    #[arg(long, default_value = "tenon.toml")]
    policy: std::path::PathBuf,
}

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("which").args(["last", "receipt", "session"])))]
pub struct UndoArgs {
    /// The newest N calls that can still be undone (default 1).
    #[arg(long)]
    last: Option<usize>,
    /// One call, by receipt id or a prefix of at least 8 characters.
    #[arg(long)]
    receipt: Option<String>,
    /// Everything a session changed.
    #[arg(long)]
    session: Option<String>,
    /// Show what would be done, and do nothing.
    #[arg(long)]
    dry_run: bool,
    /// Overwrite files changed since the agent wrote them.
    #[arg(long)]
    force: bool,
    #[arg(long)]
    json: bool,
    #[arg(long, default_value = "tenon.toml")]
    policy: std::path::PathBuf,
}

/// `None` when nothing has been recorded in this workspace.
async fn open(policy: &Path) -> Result<Option<(Workspace, Journal)>, String> {
    let workspace = Workspace::open(policy)?;
    let database = workspace.state.join("receipts.db");
    if !database.exists() {
        return Ok(None);
    }
    let key = keys::load(&workspace.state.join("receipts.key"))?;
    let receipts = ReceiptLog::open(&database, key)
        .map_err(|e| e.to_string())?
        .sender();
    let journal = journal(
        &workspace.policy,
        &workspace.state,
        &workspace.sandbox,
        receipts,
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(Some((workspace, journal)))
}

fn pretty(value: &impl serde::Serialize) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

pub async fn history(args: HistoryArgs) -> Result<ExitCode, String> {
    let entries = match open(&args.policy).await? {
        Some((_, journal)) => journal
            .history(args.session.as_deref(), args.limit)
            .await
            .map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    if args.json {
        pretty(&entries)?;
    } else if entries.is_empty() {
        println!("nothing recorded");
    } else {
        print_history(&entries);
    }
    Ok(ExitCode::SUCCESS)
}

fn age(timestamp_ms: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    match now.saturating_sub(timestamp_ms) / 1000 {
        s if s < 60 => format!("{s}s ago"),
        s if s < 3600 => format!("{}m ago", s / 60),
        s if s < 86_400 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86_400),
    }
}

fn short(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

fn print_history(entries: &[Entry]) {
    println!(
        "{:<12}  {:<8}  {:<4}  {:<11}  {:<4}  call",
        "receipt", "when", "lane", "status", "undo"
    );
    for entry in entries {
        let status = match entry.status {
            Some(status) => status.as_str().to_string(),
            None => format!("{:?}", entry.decision).to_uppercase(),
        };
        // Names and paths are what the agent sent: nothing of theirs may
        // drive the terminal.
        let target = entry
            .target
            .as_deref()
            .map_or(String::new(), |t| format!("  {}", visible(t)));
        println!(
            "{:<12}  {:<8}  {:<4}  {:<11}  {:<4}  {}/{}{target}",
            short(&entry.receipt_id),
            age(entry.timestamp_ms),
            entry.lane,
            status,
            if entry.reversible { "yes" } else { "-" },
            visible(&entry.server),
            visible(&entry.tool),
        );
    }
    if let Some(latest) = entries.first() {
        println!("\nsession {}", latest.session_id);
    }
}

pub async fn undo(args: UndoArgs) -> Result<ExitCode, String> {
    let Some((workspace, journal)) = open(&args.policy).await? else {
        match args.json {
            true => pretty(&Report {
                dry_run: args.dry_run,
                items: Vec::new(),
            })?,
            false => println!("nothing to undo"),
        }
        return Ok(ExitCode::SUCCESS);
    };
    let selector = match (&args.receipt, &args.session) {
        (Some(receipt), _) => Selector::Receipt(receipt.clone()),
        (None, Some(session)) => Selector::Session(session.clone()),
        (None, None) => Selector::Last(args.last.unwrap_or(1)),
    };
    let request = |dry_run| Request {
        selector: selector.clone(),
        dry_run,
        force: args.force,
    };
    // Looked at first: only an inverse call needs the running proxy.
    let plan = rollback(&journal, request(true), |_| async { Executed::Unreachable })
        .await
        .map_err(|e| e.to_string())?;
    let calls = plan
        .items
        .iter()
        .any(|i| i.action == Action::Compensate && i.outcome == Outcome::Planned);
    let report = if args.dry_run {
        plan
    } else {
        let asked = match calls {
            true => ask_proxy(&workspace, &args).await?,
            false => None,
        };
        match asked {
            Some(report) => report,
            None => rollback(&journal, request(false), |_| async {
                Executed::Unreachable
            })
            .await
            .map_err(|e| e.to_string())?,
        }
    };
    if args.json {
        pretty(&report)?;
    } else {
        print_report(&report);
    }
    Ok(if report.ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Hands the job to the proxy holding the bridge. `None` if none is running.
async fn ask_proxy(workspace: &Workspace, args: &UndoArgs) -> Result<Option<Report>, String> {
    let Ok(address) = workspace.policy.proxy.bridge.parse() else {
        return Ok(None);
    };
    let mut body = json!({"force": args.force});
    match (&args.receipt, &args.session) {
        (Some(receipt), _) => body["receipt"] = json!(receipt),
        (None, Some(session)) => body["session"] = json!(session),
        (None, None) => body["last"] = json!(args.last.unwrap_or(1)),
    }
    let token = workspace.state.join("bridge.token");
    // A failure from here on may follow calls already made: say so rather than
    // try again another way.
    let answer = request_undo(address, &token, &body).await.map_err(|e| {
        format!("the running proxy stopped answering: {e}. Check `tenon history` before retrying")
    })?;
    match answer {
        Some((200 | 409, text)) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| format!("unreadable answer from the running proxy: {e}")),
        // The proxy cannot do it; nothing was started.
        Some((400 | 503, _)) | None => Ok(None),
        Some((status, text)) => {
            let message = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or(text);
            Err(format!("the running proxy answered {status}: {message}"))
        }
    }
}

fn word(item: &Item) -> &'static str {
    match item.outcome {
        Outcome::RolledBack => "rolled back",
        Outcome::Planned => match item.action {
            Action::Delete => "would delete",
            Action::Compensate => "would call",
            _ => "would restore",
        },
        Outcome::Conflict => "conflict",
        Outcome::Refused => "refused",
        Outcome::AlreadyRolledBack => "already rolled back",
        Outcome::Unchanged => "unchanged",
        Outcome::Expired => "expired",
        Outcome::Skipped => "skipped",
        Outcome::Failed => "failed",
    }
}

fn print_report(report: &Report) {
    if report.items.is_empty() {
        println!("nothing to undo");
        return;
    }
    for item in &report.items {
        let target = item
            .target
            .as_deref()
            .map_or(String::new(), |t| format!("  {}", visible(t)));
        println!(
            "{:<19}  {}  {}{target}  [{}]",
            word(item),
            item.lane,
            visible(&item.tool),
            short(&item.receipt_id),
        );
        if !item.detail.is_empty() {
            println!("    {}", visible(&item.detail));
        }
        if item.outcome == Outcome::Conflict
            && let (Some(expected), Some(current)) = (&item.expected_hash, &item.current_hash)
        {
            println!("    expected {expected}");
            println!("    found    {current}");
            println!("    `--force` overwrites it");
        }
        if let Some(call) = &item.call
            && item.outcome != Outcome::RolledBack
        {
            println!(
                "    call {}/{} {}",
                visible(&call.server),
                visible(&call.tool),
                visible(&call.arguments.to_string())
            );
        }
    }
    let done = report
        .items
        .iter()
        .filter(|i| i.outcome == Outcome::RolledBack)
        .count();
    match report.dry_run {
        true => println!("\ndry run: nothing was changed"),
        false => println!("\n{done} of {} rolled back", report.items.len()),
    }
}
