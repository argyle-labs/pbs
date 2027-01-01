use plugin_toolkit::contract::paging::{Page, PageParams};
use plugin_toolkit::contract::task::{
    ProviderTask, TaskHost, TaskLogLine, TaskLogQuery, TaskQuery, TaskRef, TaskState,
};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;
use plugin_toolkit::utils::time::Timestamp;

use crate::api::{self, Task, TaskFilter, TaskStatus};
use crate::client::{encode, PbsClient};
use crate::instance;

#[derive(Debug, Clone, Copy)]
pub struct PbsTasks;

pub fn task_id(instance: &str, upid: &str) -> String {
    format!("{instance}/{upid}")
}

pub fn split_id(task_id: &str) -> Result<(&str, &str)> {
    task_id
        .split_once('/')
        .filter(|(i, u)| !i.is_empty() && u.starts_with("UPID:"))
        .ok_or_else(|| anyhow!("task id `{task_id}` is not `<instance>/UPID:…`"))
}

fn state(running: bool, exit: Option<&str>) -> TaskState {
    match exit.map(str::trim) {
        _ if running => TaskState::Running,
        Some(s) if s.eq_ignore_ascii_case("ok") => TaskState::Succeeded,
        Some(s) if s.len() >= 9 && s[..9].eq_ignore_ascii_case("warnings:") => TaskState::Succeeded,
        _ => TaskState::Failed,
    }
}

fn at(epoch: Option<i64>) -> Option<Timestamp> {
    epoch.filter(|e| *e > 0).and_then(Timestamp::from_unix_seconds)
}

fn failure(state: TaskState, exit: Option<&str>) -> Option<String> {
    (state == TaskState::Failed)
        .then(|| exit.unwrap_or("stopped without an exit status").to_string())
}

pub fn from_list(instance: &str, t: Task) -> ProviderTask {
    let state = state(t.endtime.is_none(), t.status.as_deref());
    ProviderTask {
        task: TaskRef {
            task_id: task_id(instance, &t.upid),
        },
        error: failure(state, t.status.as_deref()),
        kind: t.worker_type,
        target: t.worker_id,
        state,
        started_at: at(Some(t.starttime)),
        finished_at: at(t.endtime),
    }
}

pub fn from_status(instance: &str, t: TaskStatus) -> ProviderTask {
    let state = state(t.status == "running", t.exitstatus.as_deref());
    ProviderTask {
        task: TaskRef {
            task_id: task_id(instance, &t.upid),
        },
        error: failure(state, t.exitstatus.as_deref()),
        kind: t.task_type,
        target: t.id,
        state,
        started_at: at(Some(t.starttime)),
        finished_at: at(t.endtime),
    }
}

fn matches(t: &ProviderTask, query: &TaskQuery) -> bool {
    let Some(needle) = query.search.as_deref().map(str::to_lowercase) else {
        return true;
    };
    t.kind.to_lowercase().contains(&needle)
        || t.target
            .as_deref()
            .is_some_and(|x| x.to_lowercase().contains(&needle))
}

async fn list(query: TaskQuery) -> Result<Page<ProviderTask>> {
    let window = query.page.start_offset() + query.page.effective_limit() + 1;
    let filter = TaskFilter {
        running: query.running_only,
        limit: u64::try_from(window).unwrap_or(u64::MAX),
        ..TaskFilter::default()
    };
    let mut all = Vec::new();
    for i in instance::enabled()? {
        let c = instance::connect_to(&i).await?;
        all.extend(
            api::tasks(&c, &filter)
                .await?
                .into_iter()
                .map(|t| from_list(&i.name, t))
                .filter(|t| matches(t, &query)),
        );
    }
    all.sort_by_key(|t| std::cmp::Reverse(t.started_at));
    Ok(Page::from_slice(all, &query.page))
}

async fn on(task_id: &str) -> Result<(String, String, PbsClient)> {
    let (name, upid) = split_id(task_id)?;
    let c = instance::connect(Some(name)).await?;
    Ok((name.to_string(), upid.to_string(), c))
}

async fn status(task: TaskRef) -> Result<ProviderTask> {
    let (name, upid, c) = on(&task.task_id).await?;
    Ok(from_status(&name, api::task_status(&c, &upid).await?))
}

async fn log(query: TaskLogQuery) -> Result<Page<TaskLogLine>> {
    let (_, upid, c) = on(&query.task.task_id).await?;
    let page: &PageParams = &query.page;
    let start = u64::try_from(page.start_offset()).unwrap_or(u64::MAX);
    let limit = u64::try_from(page.effective_limit()).unwrap_or(u64::MAX);
    let log = api::task_log(&c, &upid, start, limit).await?;
    let lines = log
        .lines
        .into_iter()
        .map(|l| TaskLogLine {
            line: l.n,
            text: l.t,
        })
        .collect();
    Ok(Page::from_fetched(lines, page))
}

async fn cancel(task: TaskRef) -> Result<ProviderTask> {
    let (name, upid, c) = on(&task.task_id).await?;
    let _: Value = c
        .delete(&format!("/nodes/{}/tasks/{}", api::NODE, encode(&upid)), &[])
        .await?;
    let mut t = from_status(&name, api::task_status(&c, &upid).await?);
    if t.state == TaskState::Running {
        t.state = TaskState::Cancelled;
    }
    Ok(t)
}

impl TaskHost for PbsTasks {
    fn name(&self) -> &str {
        crate::PROVIDER
    }

    fn list_tasks(&self, query: TaskQuery) -> BoxFuture<'_, Result<Page<ProviderTask>>> {
        Box::pin(list(query))
    }

    fn task_status(&self, task: TaskRef) -> BoxFuture<'_, Result<ProviderTask>> {
        Box::pin(status(task))
    }

    fn task_log(&self, query: TaskLogQuery) -> BoxFuture<'_, Result<Page<TaskLogLine>>> {
        Box::pin(log(query))
    }

    fn cancel_task(&self, task: TaskRef) -> BoxFuture<'_, Result<ProviderTask>> {
        Box::pin(cancel(task))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(endtime: Option<i64>, status: Option<&str>) -> Task {
        Task {
            upid: "UPID:pbs:1:2:3:4:garbage_collection:main:root@pam:".into(),
            node: "pbs".into(),
            starttime: 1_700_000_000,
            endtime,
            status: status.map(str::to_string),
            user: "root@pam".into(),
            worker_type: "garbage_collection".into(),
            worker_id: Some("main".into()),
        }
    }

    #[test]
    fn task_ids_carry_the_instance() {
        let t = from_list("willow", listed(None, None));
        assert_eq!(t.state, TaskState::Running);
        assert_eq!(
            split_id(&t.task.task_id).unwrap(),
            ("willow", "UPID:pbs:1:2:3:4:garbage_collection:main:root@pam:")
        );
        assert!(split_id("UPID:x").is_err());
    }

    #[test]
    fn exit_status_maps_to_state() {
        assert_eq!(
            from_list("a", listed(Some(1), Some("OK"))).state,
            TaskState::Succeeded
        );
        assert_eq!(
            from_list("a", listed(Some(1), Some("WARNINGS: 2"))).state,
            TaskState::Succeeded
        );
        let failed = from_list("a", listed(Some(1), Some("no space left")));
        assert_eq!(failed.state, TaskState::Failed);
        assert_eq!(failed.error.as_deref(), Some("no space left"));
    }
}
