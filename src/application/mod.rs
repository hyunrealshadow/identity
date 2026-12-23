extern crate identity_domain as domain;
extern crate self as application;

pub mod authentication;
pub use authentication as auth;
pub mod audit;
pub mod authorization;
pub mod client;
pub mod console;
pub mod data_protection;
pub mod email;
pub mod error;
pub mod install;
pub mod instance_overview;
pub mod key;
pub mod observability;
pub mod openid_connect;
pub mod pagination;
pub mod pseudonym;
pub mod rbac;
pub mod secret;
pub mod setting;
pub mod user;

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    #[test]
    fn application_layer_does_not_depend_on_infrastructure() {
        let mut violations = Vec::new();
        let mut scanned_files = 0;
        collect_infrastructure_references(
            Path::new(env!("CARGO_MANIFEST_DIR")),
            &mut scanned_files,
            &mut violations,
        );

        assert!(
            scanned_files > 0,
            "expected to scan Rust source files in identity-application"
        );
        assert!(
            violations.is_empty(),
            "application layer must not depend on infrastructure:\n{}",
            violations.join("\n")
        );
    }

    fn collect_infrastructure_references(
        path: &Path,
        scanned_files: &mut usize,
        violations: &mut Vec<String>,
    ) {
        if path.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                collect_infrastructure_references(
                    &entry.unwrap().path(),
                    scanned_files,
                    violations,
                );
            }
            return;
        }

        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            return;
        }

        *scanned_files += 1;
        let content = fs::read_to_string(path).unwrap();
        let forbidden = [
            concat!("identity_", "infrastructure"),
            concat!("crate::", "infrastructure"),
            concat!("infra", "structure::"),
        ];
        for (index, line) in content.lines().enumerate() {
            if forbidden.iter().any(|pattern| line.contains(pattern)) {
                violations.push(format!("{}:{}", path.display(), index + 1));
            }
        }
    }
}
