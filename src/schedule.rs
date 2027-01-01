use plugin_toolkit::contract::paging::Page;
use plugin_toolkit::contract::schedule::{
    ProviderSchedule, ScheduleDraft, ScheduleHost, ScheduleQuery, ScheduleRef,
};
use plugin_toolkit::contract::task::{TaskRef, TaskState};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::{Map, Value};
use plugin_toolkit::utils::time::Timestamp;

use crate::api::{self, store_path};
use crate::client::{encode, PbsClient};
use crate::instance;
use crate::task::task_id;

#[derive(Debug, Clone, Copy)]
pub struct PbsSchedules;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sync,
    Verify,
    Gc,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Verify => "verify",
            Self::Gc => "gc",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "sync" => Ok(Self::Sync),
            "verify" => Ok(Self::Verify),
            "gc" => Ok(Self::Gc),
            other => bail!("pbs runs `sync`, `verify` and `gc` schedules, not `{other}`"),
        }
    }

    fn job_query(self) -> Vec<(&'static str, String)> {
        match self {
            Self::Sync => vec![("sync-direction", "all".to_string())],
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobId {
    pub instance: String,
    pub kind: Kind,
    pub id: String,
}

impl JobId {
    pub fn parse(schedule_id: &str) -> Result<Self> {
        let mut parts = schedule_id.splitn(3, '/');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(i), Some(k), Some(id)) if !i.is_empty() && !id.is_empty() => Ok(Self {
                instance: i.to_string(),
                kind: Kind::parse(k)?,
                id: id.to_string(),
            }),
            _ => bail!("schedule id `{schedule_id}` is not `<instance>/<kind>/<id>`"),
        }
    }

    fn render(&self) -> String {
        format!("{}/{}/{}", self.instance, self.kind.name(), self.id)
    }
}

const CRON_ALIASES: [(&str, &str); 5] = [
    ("@hourly", "hourly"),
    ("@daily", "daily"),
    ("@weekly", "weekly"),
    ("@monthly", "monthly"),
    ("@yearly", "yearly"),
];

const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

pub fn to_calendar(cron: &str) -> Result<String> {
    let cron = cron.trim();
    if let Some((_, event)) = CRON_ALIASES.iter().find(|(c, _)| *c == cron) {
        return Ok((*event).to_string());
    }
    let fields: Vec<&str> = cron.split_whitespace().collect();
    let [minute, hour, "*", "*", dow] = fields.as_slice() else {
        bail!("cron `{cron}` has no PBS calendar form; use `M H * * *`, `M H * * D` or `@daily`");
    };
    let minute: u8 = minute.parse().context("cron minute")?;
    let hour: u8 = hour.parse().context("cron hour")?;
    if minute > 59 || hour > 23 {
        bail!("cron `{cron}` is out of range");
    }
    let time = format!("{hour:02}:{minute:02}");
    match *dow {
        "*" => Ok(time),
        d => {
            let day = d
                .parse::<usize>()
                .ok()
                .and_then(|n| DAYS.get(n % 7))
                .ok_or_else(|| anyhow!("cron day-of-week `{d}` is not 0-7"))?;
            Ok(format!("{day} {time}"))
        }
    }
}

pub fn to_cron(calendar: &str) -> String {
    let calendar = calendar.trim();
    if let Some((cron, _)) = CRON_ALIASES.iter().find(|(_, e)| *e == calendar) {
        return (*cron).to_string();
    }
    let (day, time) = match calendar.split_once(' ') {
        Some((d, t)) => (DAYS.iter().position(|x| *x == d), t),
        None => (None, calendar),
    };
    let hm = time
        .split_once(':')
        .and_then(|(h, m)| Some((h.parse::<u8>().ok()?, m.parse::<u8>().ok()?)));
    match (hm, day, calendar.contains(' ')) {
        (Some((h, m)), None, false) => format!("{m} {h} * * *"),
        (Some((h, m)), Some(d), true) => format!("{m} {h} * * {d}"),
        _ => calendar.to_string(),
    }
}

fn last_state(raw: Option<&str>) -> Option<TaskState> {
    raw.map(|s| {
        let s = s.trim();
        if s.eq_ignore_ascii_case("ok")
            || (s.len() >= 9 && s[..9].eq_ignore_ascii_case("warnings:"))
        {
            TaskState::Succeeded
        } else {
            TaskState::Failed
        }
    })
}

fn at(epoch: Option<i64>) -> Option<Timestamp> {
    epoch.filter(|e| *e > 0).and_then(Timestamp::from_unix_seconds)
}

pub fn job_schedule(instance: &str, kind: Kind, raw: &Value) -> Option<ProviderSchedule> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str).map(str::to_string);
    let id = s("id")?;
    let calendar = s("schedule");
    Some(ProviderSchedule {
        schedule: ScheduleRef {
            schedule_id: JobId {
                instance: instance.to_string(),
                kind,
                id,
            }
            .render(),
        },
        kind: kind.name().to_string(),
        target: s("store"),
        enabled: calendar.is_some(),
        cron: calendar.as_deref().map(to_cron).unwrap_or_default(),
        last_run_at: at(raw.get("last-run-endtime").and_then(Value::as_i64)),
        last_state: last_state(s("last-run-state").as_deref()),
    })
}

pub fn gc_schedule(instance: &str, gc: &api::GcStatus, store: &str) -> ProviderSchedule {
    ProviderSchedule {
        schedule: ScheduleRef {
            schedule_id: JobId {
                instance: instance.to_string(),
                kind: Kind::Gc,
                id: store.to_string(),
            }
            .render(),
        },
        kind: Kind::Gc.name().to_string(),
        target: Some(store.to_string()),
        enabled: gc.schedule.is_some(),
        cron: gc.schedule.as_deref().map(to_cron).unwrap_or_default(),
        last_run_at: at(gc.last_run_endtime),
        last_state: last_state(gc.last_run_state.as_deref()),
    }
}

pub async fn raw_jobs(c: &PbsClient, kind: Kind) -> Result<Vec<Value>> {
    c.get(&format!("/admin/{}", kind.name()), &kind.job_query())
        .await
}

async fn instance_schedules(name: &str, c: &PbsClient) -> Result<Vec<ProviderSchedule>> {
    let mut out = Vec::new();
    for kind in [Kind::Sync, Kind::Verify] {
        out.extend(
            raw_jobs(c, kind)
                .await?
                .iter()
                .filter_map(|j| job_schedule(name, kind, j)),
        );
    }
    for ds in api::datastores(c).await? {
        let gc = api::gc_status(c, &ds.store).await?;
        out.push(gc_schedule(name, &gc, &ds.store));
    }
    Ok(out)
}

fn matches(s: &ProviderSchedule, needle: Option<&str>) -> bool {
    let Some(needle) = needle.map(str::to_lowercase) else {
        return true;
    };
    s.kind.contains(&needle)
        || s.target
            .as_deref()
            .is_some_and(|t| t.to_lowercase().contains(&needle))
}

async fn list(query: ScheduleQuery) -> Result<Page<ProviderSchedule>> {
    let mut all = Vec::new();
    for i in instance::enabled()? {
        let c = instance::connect_to(&i).await?;
        all.extend(
            instance_schedules(&i.name, &c)
                .await?
                .into_iter()
                .filter(|s| matches(s, query.search.as_deref())),
        );
    }
    all.sort_by(|a, b| a.schedule.schedule_id.cmp(&b.schedule.schedule_id));
    Ok(Page::from_slice(all, &query.page))
}

async fn config_digest(c: &PbsClient, path: &str) -> Result<Option<String>> {
    Ok(c.get_envelope(path, &[])
        .await?
        .extra
        .get("digest")
        .and_then(Value::as_str)
        .map(str::to_string))
}

fn config_path(job: &JobId) -> String {
    match job.kind {
        Kind::Gc => format!("/config/datastore/{}", encode(&job.id)),
        k => format!("/config/{}/{}", k.name(), encode(&job.id)),
    }
}

fn schedule_key(kind: Kind) -> &'static str {
    match kind {
        Kind::Gc => "gc-schedule",
        _ => "schedule",
    }
}

pub fn schedule_body(kind: Kind, calendar: Option<&str>, digest: Option<&str>) -> Value {
    let key = schedule_key(kind);
    let mut body = Map::new();
    match calendar {
        Some(c) => {
            body.insert(key.into(), json!(c));
        }
        None => {
            body.insert("delete".into(), json!([key]));
        }
    }
    if let Some(d) = digest {
        body.insert("digest".into(), json!(d));
    }
    Value::Object(body)
}

async fn write_schedule(c: &PbsClient, job: &JobId, calendar: Option<&str>) -> Result<()> {
    let path = config_path(job);
    let digest = config_digest(c, &path).await?;
    let _: Value = c
        .put(
            &path,
            schedule_body(job.kind, calendar, digest.as_deref()),
        )
        .await?;
    Ok(())
}

async fn find(c: &PbsClient, job: &JobId) -> Result<ProviderSchedule> {
    instance_schedules(&job.instance, c)
        .await?
        .into_iter()
        .find(|s| s.schedule.schedule_id == job.render())
        .ok_or_else(|| anyhow!("no pbs schedule `{}`", job.render()))
}

fn new_job(draft: &ScheduleDraft) -> Result<JobId> {
    let kind = Kind::parse(&draft.kind)?;
    let target = draft
        .target
        .as_deref()
        .ok_or_else(|| anyhow!("a new {} schedule needs a datastore target", kind.name()))?;
    let (named, store) = match target.split_once('/') {
        Some((i, s)) => (Some(i), s),
        None => (None, target),
    };
    crate::enroll::validate_datastore(store)?;
    let instance = instance::select(named)?.name;
    let id = match kind {
        Kind::Gc => store.to_string(),
        Kind::Verify => format!("orca-verify-{store}"),
        Kind::Sync => bail!("a sync job needs a remote; create it on the server, then schedule it"),
    };
    Ok(JobId { instance, kind, id })
}

async fn set(draft: ScheduleDraft) -> Result<ProviderSchedule> {
    let job = match draft.schedule_id.as_deref() {
        Some(id) => JobId::parse(id)?,
        None => new_job(&draft)?,
    };
    let calendar = draft
        .enabled
        .then(|| to_calendar(&draft.cron))
        .transpose()?;
    let c = instance::connect(Some(&job.instance)).await?;
    let exists = draft.schedule_id.is_some() || job.kind == Kind::Gc || {
        let jobs = raw_jobs(&c, job.kind).await?;
        jobs.iter()
            .any(|j| j.get("id").and_then(Value::as_str) == Some(job.id.as_str()))
    };
    if exists {
        write_schedule(&c, &job, calendar.as_deref()).await?;
    } else {
        let store = draft
            .target
            .as_deref()
            .map(|t| t.rsplit('/').next().unwrap_or(t))
            .unwrap_or_default();
        let mut body = json!({ "id": job.id, "store": store });
        if let Some(cal) = &calendar {
            body["schedule"] = json!(cal);
        }
        let _: Value = c
            .post(&format!("/config/{}", job.kind.name()), body)
            .await?;
    }
    find(&c, &job).await
}

async fn delete(schedule: ScheduleRef) -> Result<()> {
    let job = JobId::parse(&schedule.schedule_id)?;
    let c = instance::connect(Some(&job.instance)).await?;
    match job.kind {
        Kind::Gc => write_schedule(&c, &job, None).await,
        _ => {
            let _: Value = c.delete(&config_path(&job), &[]).await?;
            Ok(())
        }
    }
}

fn run_path(job: &JobId) -> String {
    match job.kind {
        Kind::Gc => store_path(&job.id, "/gc"),
        k => format!("/admin/{}/{}/run", k.name(), encode(&job.id)),
    }
}

async fn run(schedule: ScheduleRef) -> Result<TaskRef> {
    let job = JobId::parse(&schedule.schedule_id)?;
    let c = instance::connect(Some(&job.instance)).await?;
    let upid: Value = c.post(&run_path(&job), json!({})).await?;
    let upid = upid
        .as_str()
        .ok_or_else(|| anyhow!("PBS returned no task id for `{}`", job.render()))?;
    Ok(TaskRef {
        task_id: task_id(&job.instance, upid),
    })
}

impl ScheduleHost for PbsSchedules {
    fn name(&self) -> &str {
        crate::PROVIDER
    }

    fn list_schedules(
        &self,
        query: ScheduleQuery,
    ) -> BoxFuture<'_, Result<Page<ProviderSchedule>>> {
        Box::pin(list(query))
    }

    fn set_schedule(&self, draft: ScheduleDraft) -> BoxFuture<'_, Result<ProviderSchedule>> {
        Box::pin(set(draft))
    }

    fn delete_schedule(&self, schedule: ScheduleRef) -> BoxFuture<'_, Result<()>> {
        Box::pin(delete(schedule))
    }

    fn run_schedule(&self, schedule: ScheduleRef) -> BoxFuture<'_, Result<TaskRef>> {
        Box::pin(run(schedule))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::fixtures::*;

    #[test]
    fn calendar_and_cron_round_trip() {
        for (cron, cal) in [
            ("@daily", "daily"),
            ("30 2 * * *", "02:30"),
            ("0 3 * * 6", "sat 03:00"),
        ] {
            assert_eq!(to_calendar(cron).unwrap(), cal);
            assert_eq!(to_cron(cal), cron);
        }
        assert!(to_calendar("0 3 1 * *").is_err());
        assert_eq!(to_cron("mon..fri 22:00"), "mon..fri 22:00");
    }

    #[test]
    fn schedule_ids_name_instance_kind_and_job() {
        let id = JobId::parse("willow/verify/v-main").unwrap();
        assert_eq!(id.kind, Kind::Verify);
        assert_eq!(id.render(), "willow/verify/v-main");
        assert!(JobId::parse("willow/prune/x").is_err());
        assert!(JobId::parse("willow/gc").is_err());
    }

    #[test]
    fn verify_jobs_list_as_schedules() {
        let job = &data(VERIFY_LIST)[0];
        let s = job_schedule("willow", Kind::Verify, job).unwrap();
        assert_eq!(s.schedule.schedule_id, "willow/verify/v-main-weekly");
        assert_eq!(s.cron, "0 3 * * 6");
        assert!(s.enabled);
        assert_eq!(s.last_state, Some(TaskState::Succeeded));
        assert_eq!(s.target.as_deref(), Some("main"));
    }

    #[test]
    fn disabling_clears_the_schedule_key() {
        assert_eq!(
            schedule_body(Kind::Gc, None, Some("d")),
            json!({"delete": ["gc-schedule"], "digest": "d"})
        );
        assert_eq!(
            schedule_body(Kind::Verify, Some("daily"), None),
            json!({"schedule": "daily"})
        );
    }
}
