//! A Supabase `anon` key is published to every browser by design; a
//! `service_role` key bypasses row level security. They look the same.

mod common;

use common::scan;
use tenon_scanner::{ScanReport, Severity};

const HEADER: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const SIGNATURE: &str = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
// {"iss":"supabase","ref":"abcdefgh","role":"anon"}
const ANON: &str = "eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoIiwicm9sZSI6ImFub24ifQ";
// {"iss":"supabase","ref":"abcdefgh","role":"service_role"}
const SERVICE: &str =
    "eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoIiwicm9sZSI6InNlcnZpY2Vfcm9sZSJ9";
// {"iss":"https://auth.acme.test","role":"anon"}
const FOREIGN: &str = "eyJpc3MiOiJodHRwczovL2F1dGguYWNtZS50ZXN0Iiwicm9sZSI6ImFub24ifQ";

fn jwt(claims: &str) -> String {
    [HEADER, claims, SIGNATURE].join(".")
}

fn secrets(report: &ScanReport) -> Vec<(&str, Severity)> {
    report
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("TENON-SECRET"))
        .map(|f| (f.rule_id, f.severity))
        .collect()
}

#[test]
fn a_supabase_anon_key_is_information_and_costs_nothing() {
    let key = jwt(ANON);
    for (path, content) in [
        ("src/db.ts", format!("const anonKey = \"{key}\";\n")),
        (".env", format!("NEXT_PUBLIC_SUPABASE_ANON_KEY={key}\n")),
        ("src/a.ts", format!("const apiKey = \"{key}\";\n")),
    ] {
        let report = scan(&[(path, &content)]);
        assert_eq!(
            secrets(&report),
            [("TENON-SECRET-03", Severity::Info)],
            "{path}"
        );
        assert_eq!((report.score, report.grade.as_str()), (100, "A+"), "{path}");
        assert!(!serde_json::to_string(&report).unwrap().contains(&key));
        assert_eq!(report.to_sarif()["runs"][0]["results"][0]["level"], "note");
    }
}

#[test]
fn a_service_role_key_stays_critical() {
    let report = scan(&[("src/db.ts", &format!("const key = \"{}\";\n", jwt(SERVICE)))]);
    assert_eq!(secrets(&report), [("TENON-SECRET-01", Severity::Critical)]);
    assert!(report.score <= 69);
}

#[test]
fn an_anon_role_from_another_issuer_stays_critical() {
    let report = scan(&[("src/a.ts", &format!("const t = \"{}\";\n", jwt(FOREIGN)))]);
    assert_eq!(secrets(&report), [("TENON-SECRET-01", Severity::Critical)]);
}

#[test]
fn an_anon_key_does_not_hide_a_service_key_on_the_same_line() {
    let line = format!("const k = [\"{}\", \"{}\"];\n", jwt(ANON), jwt(SERVICE));
    let report = scan(&[("src/a.ts", &line)]);
    assert!(secrets(&report).contains(&("TENON-SECRET-01", Severity::Critical)));
}
