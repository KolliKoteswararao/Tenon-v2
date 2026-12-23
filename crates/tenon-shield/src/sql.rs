//! Read-only SQL verification on the parsed statement tree. Anything the
//! parser does not understand is refused.

use std::ops::ControlFlow;

use serde::Deserialize;
use sqlparser::ast::{Expr, ObjectName, Query, SetExpr, Statement, TableFactor, Visit, Visitor};
use sqlparser::dialect::{MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::{Parser, ParserError};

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

/// The only functions a read may call: pure scalar, aggregate, window and
/// set-returning built-ins. Anything else, including every user-defined
/// function, is refused, so a new way to change state or reach a file or the
/// network does not have to be known about to be blocked.
const SAFE_FUNCTIONS: &[&str] = &[
    // aggregates and windows
    "array_agg",
    "avg",
    "bool_and",
    "bool_or",
    "corr",
    "count",
    "covar_pop",
    "covar_samp",
    "cume_dist",
    "dense_rank",
    "every",
    "first_value",
    "group_concat",
    "json_agg",
    "jsonb_agg",
    "lag",
    "last_value",
    "lead",
    "max",
    "min",
    "mode",
    "nth_value",
    "ntile",
    "percent_rank",
    "percentile_cont",
    "percentile_disc",
    "rank",
    "row_number",
    "stddev",
    "stddev_pop",
    "stddev_samp",
    "string_agg",
    "sum",
    "total",
    "var_pop",
    "var_samp",
    "variance",
    // conditionals
    "coalesce",
    "greatest",
    "if",
    "ifnull",
    "iif",
    "isnull",
    "least",
    "nullif",
    // text
    "btrim",
    "char",
    "char_length",
    "character_length",
    "concat",
    "concat_ws",
    "format",
    "hex",
    "initcap",
    "instr",
    "left",
    "length",
    "lower",
    "lpad",
    "ltrim",
    "md5",
    "octet_length",
    "position",
    "printf",
    "quote",
    "regexp_match",
    "regexp_matches",
    "regexp_replace",
    "repeat",
    "replace",
    "reverse",
    "right",
    "rpad",
    "rtrim",
    "split_part",
    "starts_with",
    "strpos",
    "substr",
    "substring",
    "trim",
    "unicode",
    "upper",
    // numbers
    "abs",
    "ceil",
    "ceiling",
    "exp",
    "floor",
    "ln",
    "log",
    "mod",
    "power",
    "rand",
    "random",
    "round",
    "sign",
    "sqrt",
    "trunc",
    // dates and times
    "age",
    "curdate",
    "current_date",
    "current_time",
    "current_timestamp",
    "curtime",
    "date",
    "date_add",
    "date_format",
    "date_part",
    "date_sub",
    "date_trunc",
    "datediff",
    "datetime",
    "day",
    "extract",
    "from_unixtime",
    "hour",
    "julianday",
    "localtime",
    "localtimestamp",
    "make_date",
    "minute",
    "month",
    "now",
    "second",
    "str_to_date",
    "strftime",
    "time",
    "timestampdiff",
    "to_char",
    "to_date",
    "to_number",
    "to_timestamp",
    "unix_timestamp",
    "unixepoch",
    "year",
    // types, JSON and arrays
    "array_length",
    "cardinality",
    "cast",
    "convert",
    "generate_series",
    "json_array_elements",
    "json_array_elements_text",
    "json_array_length",
    "json_build_object",
    "json_each",
    "json_extract",
    "json_extract_path",
    "json_extract_path_text",
    "json_typeof",
    "json_unquote",
    "jsonb_array_elements",
    "jsonb_array_elements_text",
    "jsonb_array_length",
    "jsonb_build_object",
    "jsonb_each",
    "jsonb_extract_path",
    "jsonb_extract_path_text",
    "jsonb_object_keys",
    "jsonb_typeof",
    "row",
    "row_to_json",
    "to_json",
    "to_jsonb",
    "typeof",
    "unnest",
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

/// Unqualified, or in Postgres's own catalog: `evil.count()` is not `count()`.
/// A quoted name is matched exactly, as the database would.
fn check_name(name: &ObjectName) -> ControlFlow<SqlViolation> {
    let parts: Option<Vec<String>> = name
        .0
        .iter()
        .map(|part| {
            let ident = part.as_ident()?;
            Some(match ident.quote_style {
                Some(_) => ident.value.clone(),
                None => ident.value.to_ascii_lowercase(),
            })
        })
        .collect();
    let safe = |f: &str| SAFE_FUNCTIONS.contains(&f);
    match parts.as_deref() {
        Some([function]) if safe(function) => ControlFlow::Continue(()),
        Some([schema, function]) if schema == "pg_catalog" && safe(function) => {
            ControlFlow::Continue(())
        }
        _ => refuse(format!("function `{name}` is not on the safe list")),
    }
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

/// `U&"..."` and `U&'...'` spell a name or string as escape codes, hiding it
/// from every check that reads the text.
fn unicode_escape(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    lower.match_indices("u&").any(|(at, _)| {
        let prefixed = lower[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        !prefixed && lower[at + 2..].starts_with(['"', '\''])
    })
}

fn parse(sql: &str, dialect: Dialect) -> Result<Vec<Statement>, ParserError> {
    match dialect {
        Dialect::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, sql),
        Dialect::Mysql => Parser::parse_sql(&MySqlDialect {}, sql),
        Dialect::Sqlite => Parser::parse_sql(&SQLiteDialect {}, sql),
    }
}

/// Whether a string in an argument not declared as SQL has to be checked
/// anyway. A bare word such as `analytics` or `json` is data, unless it parses
/// as a statement on its own (`VACUUM`).
pub fn may_be_sql(text: &str, dialect: Dialect) -> bool {
    let word = text
        .chars()
        .all(|c| c.is_alphanumeric() || "_-.:".contains(c))
        && !text.contains("--");
    !word || parse(text, dialect).is_ok_and(|statements| !statements.is_empty())
}

/// Accepts exactly one statement that cannot change anything.
pub fn check_read_only(sql: &str, dialect: Dialect) -> Result<(), SqlViolation> {
    let violation = |reason: &str| SqlViolation(reason.to_string());
    if dialect == Dialect::Mysql && mysql_comment_trick(sql) {
        return Err(violation("executable or ambiguous comment"));
    }
    if unicode_escape(sql) {
        return Err(violation("Unicode escape syntax (U&)"));
    }
    let parsed = parse(sql, dialect);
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
