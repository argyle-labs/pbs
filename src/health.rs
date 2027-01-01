use plugin_toolkit::contract::diagnostics::{
    DiagnoseArgs, DiagnosticsProvider, Finding, FindingKind, Severity,
};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

use crate::api::{self, Datastore, DatastoreStatus, GcStatus};
use crate::client::PbsClient;
use crate::instance;
use crate::schedule::{raw_jobs, Kind};

const DATASTORE: &str = "datastore";
const UNREACHABLE: &str = "unreachable";

#[derive(Debug, Clone, Copy)]
pub struct PbsDiagnostics;

fn finding(kind: &str, subject: String, severity: Severity, cause: String, detail: String) -> Finding {
    Finding {
        source: crate::PROVIDER.to_string(),
        kind: FindingKind::from(kind),
        subject,
        severity,
        cause,
        detail,
        remediation: Vec::new(),
    }
}

pub fn datastore_finding(instance: &str, h: DatastoreHealth) -> Finding {
    let severity = if !h.problems.is_empty() {
        Severity::Crit
    } else if !h.warnings.is_empty() {
        Severity::Warn
    } else {
        Severity::Ok
    };
    let cause = match severity {
        Severity::Ok => "healthy".to_string(),
        _ => h.problems.first().or(h.warnings.first()).cloned().unwrap_or_default(),
    };
    finding(
        DATASTORE,
        format!("{instance}/{}", h.datastore),
        severity,
        cause,
        h.problems.iter().chain(&h.warnings).cloned().collect::<Vec<_>>().join("\n"),
    )
}

async fn diagnose() -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for i in instance::enabled()? {
        let health = match instance::connect_to(&i).await {
            Ok(c) => datastore_health(&c, default_min_free_pct()).await,
            Err(e) => Err(e),
        };
        match health {
            Ok(out) => findings.extend(out.datastores.into_iter().map(|h| datastore_finding(&i.name, h))),
            Err(e) => findings.push(finding(
                UNREACHABLE,
                i.name.clone(),
                Severity::Crit,
                format!("pbs instance `{}` cannot be read", i.name),
                format!("{e:#}"),
            )),
        }
    }
    Ok(findings)
}

impl DiagnosticsProvider for PbsDiagnostics {
    fn name(&self) -> &str {
        crate::PROVIDER
    }

    fn kinds(&self) -> Vec<FindingKind> {
        vec![FindingKind::from(DATASTORE), FindingKind::from(UNREACHABLE)]
    }

    fn diagnose(&self, _args: DiagnoseArgs) -> BoxFuture<'_, Result<Vec<Finding>>> {
        Box::pin(diagnose())
    }
}

fn default_min_free_pct() -> u8 {
    10
}

#[derive(Debug, Clone, PartialEq)]
pub struct DatastoreHealth {
    pub datastore: String,
    pub mount_status: Option<String>,
    pub maintenance: Option<String>,
    pub total: Option<u64>,
    pub avail: Option<u64>,
    pub gc_last_run_state: Option<String>,
    pub ok: bool,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DatastoreHealthOutput {
    pub ok: bool,
    pub datastores: Vec<DatastoreHealth>,
}

async fn datastore_health(c: &PbsClient, min_free_pct: u8) -> Result<DatastoreHealthOutput> {
    let mut datastores = Vec::new();
    let verify = raw_jobs(c, Kind::Verify)
        .await
        .map_err(|e| format!("verify jobs unreadable: {e:#}"));
    for ds in api::datastores(c).await? {
        let status = api::datastore_status(c, &ds.store).await;
        let gc = match status {
            Ok(_) => Some(api::gc_status(c, &ds.store).await),
            Err(_) => None,
        };
        let mut h = assess_datastore(ds, status, gc, min_free_pct);
        match &verify {
            Ok(jobs) => {
                let (problems, warnings) = verify_findings(&h.datastore, jobs);
                h.problems.extend(problems);
                h.warnings.extend(warnings);
            }
            Err(e) => h.problems.push(e.clone()),
        }
        h.ok = h.problems.is_empty();
        datastores.push(h);
    }
    Ok(DatastoreHealthOutput {
        ok: datastores.iter().all(|d| d.ok),
        datastores,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum RunState {
    Ok,
    Warning,
    Failure,
}

fn run_state(state: &str) -> RunState {
    let state = state.trim();
    if state.eq_ignore_ascii_case("ok") {
        RunState::Ok
    } else if state
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case("warnings:"))
    {
        RunState::Warning
    } else {
        RunState::Failure
    }
}

fn verify_findings(store: &str, jobs: &[Value]) -> (Vec<String>, Vec<String>) {
    let str_of = |j: &Value, k: &str| j.get(k).and_then(Value::as_str).map(str::to_string);
    let mine: Vec<&Value> = jobs
        .iter()
        .filter(|j| str_of(j, "store").as_deref() == Some(store))
        .collect();
    if mine.is_empty() {
        return (
            vec!["no verify job: corrupt chunks surface only at restore".to_string()],
            Vec::new(),
        );
    }
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    if !mine.iter().any(|j| str_of(j, "schedule").is_some()) {
        problems.push("verify jobs exist but none is scheduled".to_string());
    }
    for j in &mine {
        let Some(state) = str_of(j, "last-run-state") else {
            continue;
        };
        let line = format!(
            "verify job {} last run: {state}",
            str_of(j, "id").unwrap_or_default()
        );
        match run_state(&state) {
            RunState::Ok => {}
            RunState::Warning => warnings.push(line),
            RunState::Failure => problems.push(line),
        }
    }
    (problems, warnings)
}

fn assess_datastore(
    ds: Datastore,
    status: Result<DatastoreStatus>,
    gc: Option<Result<GcStatus>>,
    min_free_pct: u8,
) -> DatastoreHealth {
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    if ds.mount_status.as_deref() == Some("notmounted") {
        problems.push("removable datastore is not mounted".to_string());
    }
    if let Some(m) = &ds.maintenance {
        problems.push(format!("in maintenance mode: {m}"));
    }
    let (total, avail) = match &status {
        Ok(st) => {
            if st.total == 0 {
                problems.push("reports 0 bytes total: backing path empty or unmounted".into());
            } else if (st.avail as u128) * 100 < (st.total as u128) * min_free_pct as u128 {
                problems.push(format!(
                    "{} of {} bytes free, under {min_free_pct}%",
                    st.avail, st.total
                ));
            }
            (Some(st.total), Some(st.avail))
        }
        Err(e) => {
            problems.push(format!(
                "status unreadable (chunk store missing or stale mount): {e:#}"
            ));
            (None, None)
        }
    };
    let gc_last_run_state = match gc {
        Some(Ok(gc)) => {
            if let Some(state) = gc.last_run_state.as_deref() {
                match run_state(state) {
                    RunState::Ok => {}
                    RunState::Warning => warnings.push(format!("last GC: {state}")),
                    RunState::Failure => problems.push(format!("last GC: {state}")),
                }
            }
            if gc.still_bad > 0 {
                problems.push(format!("GC found {} chunks still bad", gc.still_bad));
            }
            gc.last_run_state
        }
        Some(Err(e)) => {
            problems.push(format!("GC status unreadable: {e:#}"));
            None
        }
        None => None,
    };
    DatastoreHealth {
        datastore: ds.store,
        mount_status: ds.mount_status,
        maintenance: ds.maintenance,
        total,
        avail,
        gc_last_run_state,
        ok: problems.is_empty(),
        problems,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::fixtures::*;
    use crate::client::mock::MockTransport;
    use crate::client::Method;
    use plugin_toolkit::serde_json::json;

    #[tokio::test]
    async fn datastore_health_flags_an_unreadable_store_and_passes_a_healthy_one() {
        let m = MockTransport::new();
        m.on(Method::Get, "/admin/datastore", 200, DATASTORE_LIST);
        m.on(
            Method::Get,
            "/admin/datastore/main/status",
            200,
            DATASTORE_STATUS,
        );
        m.on(Method::Get, "/admin/datastore/main/gc", 200, GC_STATUS);
        m.on(Method::Get, "/admin/verify", 200, VERIFY_LIST);
        m.on(
            Method::Get,
            "/admin/datastore/archive/status",
            400,
            r#"{"data":null,"message":"unable to open chunk store at \"/mnt/pbs/.chunks\""}"#,
        );
        let h = datastore_health(&m.client(), 10).await.unwrap();
        let f = datastore_finding("willow", h.datastores[1].clone());
        assert_eq!(f.severity, Severity::Crit);
        assert_eq!(f.subject, "willow/archive");
        assert!(!h.ok);
        assert!(h.datastores[0].ok, "{:?}", h.datastores[0].problems);
        assert_eq!(h.datastores[0].gc_last_run_state.as_deref(), Some("OK"));
        let archive = &h.datastores[1];
        assert!(!archive.ok);
        assert!(
            archive.problems[0].starts_with("status unreadable"),
            "{:?}",
            archive.problems
        );
        assert!(archive
            .problems
            .iter()
            .any(|p| p.starts_with("no verify job")));
        assert!(!m.log().iter().any(|l| l.contains("archive/gc")));
    }

    #[test]
    fn verify_job_coverage_problems() {
        let jobs = vec![
            json!({"id": "a", "store": "main", "schedule": "sat 03:00", "last-run-state": "OK"}),
            json!({"id": "b", "store": "main", "last-run-state": "TASK ERROR: 3 snapshots failed"}),
            json!({"id": "w", "store": "main", "last-run-state": "WARNINGS: 2"}),
            json!({"id": "c", "store": "cold"}),
        ];
        assert_eq!(
            verify_findings("main", &jobs),
            (
                vec!["verify job b last run: TASK ERROR: 3 snapshots failed".to_string()],
                vec!["verify job w last run: WARNINGS: 2".to_string()]
            )
        );
        assert_eq!(
            verify_findings("cold", &jobs).0,
            vec!["verify jobs exist but none is scheduled".to_string()]
        );
        assert!(verify_findings("none", &jobs).0[0].starts_with("no verify job"));
    }

    #[test]
    fn run_state_classifies_case_insensitively() {
        assert_eq!(run_state("OK"), RunState::Ok);
        assert_eq!(run_state("ok"), RunState::Ok);
        assert_eq!(run_state("WARNINGS: 3"), RunState::Warning);
        assert_eq!(run_state("warnings: 1"), RunState::Warning);
        assert_eq!(run_state("TASK ERROR: EIO"), RunState::Failure);
        assert_eq!(run_state("unknown"), RunState::Failure);
    }

    fn ds(mount: Option<&str>, maintenance: Option<&str>) -> Datastore {
        Datastore {
            store: "main".into(),
            comment: None,
            backend_type: None,
            mount_status: mount.map(str::to_string),
            maintenance: maintenance.map(str::to_string),
        }
    }

    fn st(total: u64, avail: u64) -> Result<DatastoreStatus> {
        Ok(DatastoreStatus {
            total,
            used: total - avail,
            avail,
            backend_type: None,
            counts: None,
            gc_status: None,
        })
    }

    #[test]
    fn datastore_health_problems() {
        let h = assess_datastore(
            ds(Some("notmounted"), Some("read-only")),
            st(0, 0),
            None,
            10,
        );
        assert_eq!(h.problems.len(), 3, "{:?}", h.problems);
        let low = assess_datastore(ds(None, None), st(1000, 99), None, 10);
        assert!(low.problems[0].contains("under 10%"));
        assert!(assess_datastore(ds(None, None), st(1000, 100), None, 10).ok);
        let gc = GcStatus {
            last_run_state: Some("TASK ERROR: EIO".into()),
            still_bad: 2,
            ..GcStatus::default()
        };
        let h = assess_datastore(ds(None, None), st(1000, 500), Some(Ok(gc)), 10);
        assert_eq!(
            h.problems,
            vec!["last GC: TASK ERROR: EIO", "GC found 2 chunks still bad"]
        );
        let gc = GcStatus {
            last_run_state: Some("WARNINGS: 1".into()),
            ..GcStatus::default()
        };
        let h = assess_datastore(ds(None, None), st(1000, 500), Some(Ok(gc)), 10);
        assert!(h.ok);
        assert_eq!(h.warnings, vec!["last GC: WARNINGS: 1"]);
    }
}
