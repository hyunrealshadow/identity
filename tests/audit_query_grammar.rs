//! Cross-package Lucene audit-query grammar test against `packages/lucene-input`.

use identity_domain::{
    audit::{AuditQueryExpr, AuditTextMatcher, parse_audit_query},
    time_zone::TimeZone,
};
use jiff::Timestamp;

fn ref_now() -> Timestamp {
    "2026-11-20T10:30:45Z".parse::<Timestamp>().unwrap()
}

fn utc() -> TimeZone {
    TimeZone::parse("UTC").unwrap()
}

/// The query input's tree shape for a parsed query: see `grammar-cases.json`.
fn shape(expr: &AuditQueryExpr) -> serde_json::Value {
    use serde_json::json;
    match expr {
        AuditQueryExpr::And(items) => {
            json!({ "and": items.iter().map(shape).collect::<Vec<_>>() })
        }
        AuditQueryExpr::Or(items) => {
            json!({ "or": items.iter().map(shape).collect::<Vec<_>>() })
        }
        AuditQueryExpr::Not(inner) => json!({ "not": shape(inner) }),
        AuditQueryExpr::Text { field, matcher } => {
            let value = match matcher {
                AuditTextMatcher::Exact(value) | AuditTextMatcher::Wildcard(value) => value.clone(),
                AuditTextMatcher::Prefix(prefix) => format!("{prefix}*"),
                AuditTextMatcher::Contains(middle) => format!("*{middle}*"),
                AuditTextMatcher::Exists => "*".to_owned(),
            };
            json!({ "field": field.as_str(), "value": value })
        }
        AuditQueryExpr::FreeText(text) => json!({ "text": text }),
        other => json!({ "unsupported": format!("{other:?}") }),
    }
}

#[test]
fn follows_the_query_input_grammar_cases() {
    let cases: serde_json::Value = serde_json::from_str(include_str!(
        "../packages/lucene-input/src/lib/grammar-cases.json"
    ))
    .unwrap();

    for case in cases["valid"].as_array().unwrap() {
        let query = case["query"].as_str().unwrap();
        let parsed = parse_audit_query(query, ref_now(), utc())
            .unwrap_or_else(|error| panic!("{query:?} should parse: {error}"));
        if let Some(tree) = case.get("tree") {
            assert_eq!(&shape(&parsed), tree, "tree of {query:?}");
        }
    }
    for query in cases["invalid"].as_array().unwrap() {
        let query = query.as_str().unwrap();
        assert!(
            parse_audit_query(query, ref_now(), utc()).is_err(),
            "{query:?} should be rejected"
        );
    }
}
