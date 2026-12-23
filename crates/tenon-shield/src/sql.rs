//! Read-only SQL verification on the parsed statement tree. Anything the
//! parser does not understand is refused.

use std::ops::ControlFlow;

use serde::Deserialize;
use sqlparser::ast::{Expr, ObjectName, Query, SetExpr, Statement, TableFactor, Visit, Visitor};
use sqlparser::dialect::{MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dialect {
    Postgres,
    Mysql,
    Sqlite,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a read-only query: {0}")]
pub struct SqlViolation(pub String);

/// Functions a `SELECT` can use to change state or reach files and networks.
const FORBIDDEN_FUNCTIONS: &[&str] = &[
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_stat_file",
    "lo_import",
    "lo_export",
    "lo_unlink",
    "lo_create",
    "lo_put",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "pg_reload_conf",
    "pg_rotate_logfile",
    "set_config",
    "setval",
    "nextval",
    "dblink",
    "dblink_exec",
    "dblink_send_query",
    "pg_sleep",
    "pg_advisory_lock",
    "pg_notify",
    "pg_switch_wal",
    "pg_create_restore_point",
    "pg_drop_replication_slot",
    "query_to_xml",
    "load_file",
    "sleep",
    "benchmark",
    "get_lock",
    "sys_exec",
    "sys_eval",
    "load_extension",
    "writefile",
    "readfile",
    "edit",
    "fts3_tokenizer",
];

struct ReadOnly;

fn refuse(reason: impl Into<String>) -> ControlFlow<SqlViolation> {
    ControlFlow::Break(SqlViolation(reason.into()))
}

fn keyword(statement: &Statement) -> String {
    let text = statement.to_string();
    text.split_whitespace()
        .next()
        .unwrap_or("statement")
        .to_ascii_uppercase()
}

fn check_name(name: &ObjectName) -> ControlFlow<SqlViolation> {
    let last = name.0.last().map(ToString::to_string).unwrap_or_default();
    let last = last.trim_matches(['"', '`', '[', ']']).to_ascii_lowercase();
    if FORBIDDEN_FUNCTIONS.contains(&last.as_str()) {
        return refuse(format!("function `{last}` is not allowed"));
    }
    ControlFlow::Continue(())
}

fn check_body(body: &SetExpr) -> ControlFlow<SqlViolation> {
    match body {
        SetExpr::Select(select) if select.into.is_some() => refuse("SELECT INTO writes a table"),
        SetExpr::Select(_) | SetExpr::Values(_) | SetExpr::Table(_) => ControlFlow::Continue(()),
        SetExpr::Query(query) => check_body(&query.body),
        SetExpr::SetOperation { left, right, .. } => {
            check_body(left)?;
            check_body(right)
        }
        SetExpr::Insert(statement)
        | SetExpr::Update(statement)
        | SetExpr::Delete(statement)
        | SetExpr::Merge(statement) => refuse(format!(
            "{} inside a query modifies data",
            keyword(statement)
        )),
    }
}

impl Visitor for ReadOnly {
    type Break = SqlViolation;

    /// Also reached for statements nested in CTEs and subqueries.
    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<SqlViolation> {
        match statement {
            Statement::Query(_)
            | Statement::Explain { .. }
            | Statement::ExplainTable { .. }
            | Statement::ShowTables { .. }
            | Statement::ShowColumns { .. }
            | Statement::ShowDatabases { .. }
            | Statement::ShowSchemas { .. }
            | Statement::ShowViews { .. }
            | Statement::ShowVariable { .. }
            | Statement::ShowVariables { .. }
            | Statement::ShowStatus { .. }
            | Statement::ShowCreate { .. }
            | Statement::ShowFunctions { .. }
            | Statement::ShowCollation { .. } => ControlFlow::Continue(()),
            other => refuse(format!("{} is not a read", keyword(other))),
        }
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<SqlViolation> {
        if !query.locks.is_empty() {
            return refuse("FOR UPDATE / FOR SHARE takes row locks");
        }
        check_body(&query.body)
    }

    fn pre_visit_table_factor(&mut self, table: &TableFactor) -> ControlFlow<SqlViolation> {
        match table {
            TableFactor::Table {
                name,
                args: Some(_),
                ..
            }
            | TableFactor::Function { name, .. } => check_name(name),
            _ => ControlFlow::Continue(()),
        }
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<SqlViolation> {
        match expr {
            Expr::Function(function) => check_name(&function.name),
            _ => ControlFlow::Continue(()),
        }
    }
}

/// Comment forms that MySQL executes, or reads differently from the parser.
fn mysql_comment_trick(sql: &str) -> bool {
    sql.contains("/*!")
        || sql.contains("/*+")
        || sql
            .match_indices("--")
            .any(|(at, _)| !sql[at + 2..].starts_with([' ', '\t', '\n', '\r', '-']))
}

/// Accepts exactly one statement that cannot change anything.
pub fn check_read_only(sql: &str, dialect: Dialect) -> Result<(), SqlViolation> {
    let violation = |reason: &str| SqlViolation(reason.to_string());
    if dialect == Dialect::Mysql && mysql_comment_trick(sql) {
        return Err(violation("executable or ambiguous comment"));
    }
    let parsed = match dialect {
        Dialect::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, sql),
        Dialect::Mysql => Parser::parse_sql(&MySqlDialect {}, sql),
        Dialect::Sqlite => Parser::parse_sql(&SQLiteDialect {}, sql),
    };
    let statements = parsed.map_err(|e| {
        let upper = sql.to_ascii_uppercase();
        if upper.contains("OUTFILE") || upper.contains("DUMPFILE") {
            violation("INTO OUTFILE / DUMPFILE writes a server file")
        } else {
            SqlViolation(format!("could not be parsed: {e}"))
        }
    })?;
    match statements.as_slice() {
        [statement] => match statement.visit(&mut ReadOnly) {
            ControlFlow::Break(violation) => Err(violation),
            ControlFlow::Continue(()) => Ok(()),
        },
        [] => Err(violation("empty query")),
        _ => Err(violation("stacked statements")),
    }
}
