//! The diagnostics seam: datastore health (reachability, mount and
//! maintenance state, free space, last GC, verify coverage) for every enabled
//! endpoint as [`Finding`]s, with garbage collection offered as the repair for
//! a datastore whose GC is failing or holding bad chunks.

use plugin_toolkit::anyhow::{anyhow, Result};
use plugin_toolkit::contract::diagnostics::{
    DiagnoseArgs, DiagnosticsProvider, Finding, RepairArgs, RepairOutcome, RepairSpec, Severity,
};
use plugin_toolkit::contract::BoxFuture;

use crate::tools::{datastore_health, default_min_free_pct, DatastoreHealth};
use crate::{endpoint, groups, plan, PROVIDER};

const GC: &str = "gc";

pub struct PbsDiagnostics;

fn finding(id: String, severity: Severity, title: String, detail: String) -> Finding {
    Finding {
        id,
        provider: PROVIDER.to_owned(),
        severity,
        title,
        detail,
        repair: None,
    }
}

fn datastore_finding(endpoint: &str, h: DatastoreHealth) -> Finding {
    let severity = if !h.problems.is_empty() {
        Severity::Crit
    } else if !h.warnings.is_empty() {
        Severity::Warn
    } else {
        Severity::Ok
    };
    let gc_trouble = h
        .problems
        .iter()
        .chain(&h.warnings)
        .any(|p| p.contains("GC"));
    let title = match severity {
        Severity::Ok => format!("datastore '{}' on '{endpoint}' is healthy", h.datastore),
        _ => format!(
            "datastore '{}' on '{endpoint}' needs attention",
            h.datastore
        ),
    };
    let mut f = finding(
        format!("datastore::{endpoint}::{}", h.datastore),
        severity,
        title,
        h.problems
            .iter()
            .chain(&h.warnings)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n"),
    );
    if gc_trouble {
        f.repair = Some(RepairSpec {
            id: format!("{GC}::{endpoint}::{}", h.datastore),
            description: format!(
                "Start garbage collection on datastore '{}' of '{endpoint}'",
                h.datastore
            ),
            automatic: false,
            privileged: true,
            delegate: None,
        });
    }
    f
}

async fn diagnose_endpoint(name: &str) -> Vec<Finding> {
    let health = match endpoint::connect(Some(name)).await {
        Ok(c) => datastore_health(&c, default_min_free_pct()).await,
        Err(e) => Err(e),
    };
    match health {
        Ok(out) => out
            .datastores
            .into_iter()
            .map(|h| datastore_finding(name, h))
            .collect(),
        Err(e) => vec![finding(
            format!("unreachable::{name}"),
            Severity::Crit,
            format!("pbs endpoint '{name}' cannot be read"),
            format!("{e:#}"),
        )],
    }
}

async fn diagnose() -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for name in endpoint::enabled_names()? {
        findings.extend(diagnose_endpoint(&name).await);
    }
    Ok(findings)
}

async fn repair(args: RepairArgs) -> Result<RepairOutcome> {
    let target = args
        .repair_id
        .strip_prefix(GC)
        .and_then(|r| r.strip_prefix("::"))
        .and_then(|r| r.split_once("::"))
        .ok_or_else(|| anyhow!("unknown repair '{}'", args.repair_id))?;
    let (name, datastore) = target;
    let c = endpoint::connect(Some(name)).await?;
    let outcome = plan::run("pbs.gc.run", &c, &groups::gc_steps(datastore)).await;
    Ok(RepairOutcome {
        id: args.repair_id.clone(),
        provider: PROVIDER.to_owned(),
        ok: outcome.is_ok(),
        message: match outcome {
            Ok(_) => format!("garbage collection started on '{datastore}' of '{name}'"),
            Err(e) => format!("{e:#}"),
        },
    })
}

impl DiagnosticsProvider for PbsDiagnostics {
    fn name(&self) -> &str {
        PROVIDER
    }

    fn diagnose(&self, _args: DiagnoseArgs) -> BoxFuture<'_, Result<Vec<Finding>>> {
        Box::pin(diagnose())
    }

    fn repair(&self, args: RepairArgs) -> BoxFuture<'_, Result<RepairOutcome>> {
        Box::pin(repair(args))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn health(problems: &[&str], warnings: &[&str]) -> DatastoreHealth {
        DatastoreHealth {
            datastore: "main".into(),
            mount_status: None,
            maintenance: None,
            total: Some(100),
            avail: Some(50),
            gc_last_run_state: None,
            ok: problems.is_empty(),
            problems: problems.iter().map(|p| p.to_string()).collect(),
            warnings: warnings.iter().map(|w| w.to_string()).collect(),
        }
    }

    #[test]
    fn healthy_datastore_is_ok_without_repair() {
        let f = datastore_finding("a", health(&[], &[]));
        assert_eq!(f.severity, Severity::Ok);
        assert!(f.repair.is_none());
    }

    #[test]
    fn failing_gc_is_critical_and_offers_gc() {
        let f = datastore_finding("a", health(&["last GC: TASK ERROR"], &[]));
        assert_eq!(f.severity, Severity::Crit);
        assert_eq!(f.repair.map(|r| r.id).as_deref(), Some("gc::a::main"));
    }

    #[test]
    fn warnings_alone_are_a_warning() {
        let f = datastore_finding("a", health(&[], &["verify job v1 last run: WARNINGS: 1"]));
        assert_eq!(f.severity, Severity::Warn);
        assert!(f.repair.is_none());
    }
}
