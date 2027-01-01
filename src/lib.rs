#![allow(clippy::disallowed_types)]

pub mod api;
pub mod client;
pub mod config_backup;
pub mod enroll;
pub mod groups;
pub mod health;
pub mod instance;
pub mod plan;
pub mod schedule;
pub mod task;
pub mod times;
pub mod tls;
pub mod tools;

pub const PROVIDER: &str = "pbs";

use plugin_toolkit::service::{
    BoxFuture, Mount, Routes, Runtime, ServiceBackend, ServiceError, ServiceStatus, WorkloadSpec,
};

const DEFAULT_IMAGE: &str = "gitea.scottkey.me/argyle-labs/pbs";
const IMAGE_TAG: &str = "4.2";

fn image_ref() -> String {
    resolve_image(std::env::var("ORCA_PBS_IMAGE").ok())
}

fn resolve_image(override_value: Option<String>) -> String {
    override_value
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| format!("{DEFAULT_IMAGE}:{IMAGE_TAG}"))
}

const CONFIG_DIR: &str = "/etc/proxmox-backup";
const LIB_DIR: &str = "/var/lib/proxmox-backup";
const LOG_DIR: &str = "/var/log/proxmox-backup";
const RUN_DIR: &str = "/run/proxmox-backup";

pub const RESTORE_CRITICAL: &[&str] = &[
    "datastore.cfg",
    "user.cfg",
    "shadow.json",
    "token.shadow",
    "tfa.json",
    "acl.cfg",
    "domains.cfg",
    "ldap_passwords.json",
    "remote.cfg",
    "sync.cfg",
    "verification.cfg",
    "prune.cfg",
    "traffic-control.cfg",
    "node.cfg",
    "acme/",
    "notifications.cfg",
    "notifications-priv.cfg",
    "metricserver.cfg",
    "tape.cfg",
    "tape-job.cfg",
    "media-pool.cfg",
    "tape-encryption-keys.json",
    "tape-encryption-key-config.json",
    "s3.cfg",
    "subscription",
    "authkey.key",
    "authkey.pub",
    "csrf.key",
    "proxy.key",
    "proxy.pem",
];

pub(crate) fn plain_name(s: &str, max: usize) -> bool {
    let mut chars = s.chars();
    (1..=max).contains(&s.len())
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn validate_instance(instance: &str) -> plugin_toolkit::prelude::Result<()> {
    if !plain_name(instance, 64) {
        plugin_toolkit::prelude::bail!(
            "invalid instance {instance:?}: must match ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$"
        );
    }
    Ok(())
}

pub fn config_volume(instance: &str) -> String {
    format!("{instance}-config")
}

pub fn logs_volume(instance: &str) -> String {
    format!("{instance}-logs")
}

pub fn lib_volume(instance: &str) -> String {
    format!("{instance}-lib")
}

#[derive(Debug, Clone)]
pub struct PbsBackend {
    provider: &'static str,
}

impl PbsBackend {
    pub fn new(provider: &'static str) -> Self {
        Self { provider }
    }
}

impl ServiceBackend for PbsBackend {
    fn provider(&self) -> &str {
        self.provider
    }

    fn runtimes(&self) -> Vec<Runtime> {
        vec![Runtime::Docker, Runtime::Podman, Runtime::Lxc, Runtime::Vm]
    }

    fn default_port(&self) -> u16 {
        8007
    }

    fn data_paths(&self) -> Vec<String> {
        vec![CONFIG_DIR.to_string(), LIB_DIR.to_string()]
    }

    fn workload_spec<'a>(
        &'a self,
        runtime: Runtime,
        instance: &'a str,
        routes: &'a Routes,
    ) -> BoxFuture<'a, Result<WorkloadSpec, ServiceError>> {
        Box::pin(async move {
            match runtime {
                Runtime::Docker | Runtime::Podman => Ok(WorkloadSpec {
                    name: instance.to_string(),
                    image: Some(image_ref()),
                    env: Vec::new(),
                    mounts: vec![
                        Mount::volume(config_volume(instance), CONFIG_DIR),
                        Mount::volume(lib_volume(instance), LIB_DIR),
                        Mount::volume(logs_volume(instance), LOG_DIR),
                        Mount::tmpfs(RUN_DIR).with_size("16m"),
                    ],
                    ports: vec![format!("{}:8007", routes.publish_port(8007))],
                    loopback_publish: false,
                    ..Default::default()
                }),
                Runtime::Lxc | Runtime::Vm => {
                    Err(ServiceError::unimplemented("pbs.workload_spec (lxc/vm)"))
                }
            }
        })
    }

    fn configure<'a>(
        &'a self,
        _instance: &'a str,
        _routes: &'a Routes,
        _config: &'a str,
    ) -> BoxFuture<'a, Result<(), ServiceError>> {
        Box::pin(async move { Err(ServiceError::unimplemented("pbs.configure")) })
    }

    fn status<'a>(
        &'a self,
        _instance: &'a str,
        _routes: &'a Routes,
    ) -> BoxFuture<'a, Result<ServiceStatus, ServiceError>> {
        Box::pin(async move { Err(ServiceError::unimplemented("pbs.status")) })
    }
}

pub fn link_anchor() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declares_provider() {
        let b = PbsBackend::new("pbs");
        assert_eq!(b.provider(), "pbs");
    }

    #[test]
    fn docker_is_a_declared_runtime() {
        assert!(PbsBackend::new("pbs").runtimes().contains(&Runtime::Docker));
    }

    #[tokio::test]
    async fn docker_workload_spec_carries_config_volume_and_port() {
        let b = PbsBackend::new("pbs");
        let routes = Routes::new();
        let spec = b
            .workload_spec(Runtime::Docker, "pbs-willow", &routes)
            .await
            .unwrap();

        assert_eq!(spec.name, "pbs-willow");
        assert_eq!(
            spec.image.as_deref(),
            Some("gitea.scottkey.me/argyle-labs/pbs:4.2")
        );
        assert_eq!(spec.ports, vec!["8007:8007".to_string()]);

        let cfg = spec
            .mounts
            .iter()
            .find(|m| m.target == "/etc/proxmox-backup")
            .expect("config mount");
        assert_eq!(cfg.source, "pbs-willow-config");
        assert!(!cfg.read_only);
    }

    #[tokio::test]
    async fn instance_pbs_reattaches_the_live_volumes() {
        let spec = PbsBackend::new("pbs")
            .workload_spec(Runtime::Docker, "pbs", &Routes::new())
            .await
            .unwrap();
        let source = |target: &str| {
            spec.mounts
                .iter()
                .find(|m| m.target == target)
                .map(|m| m.source.clone())
        };
        assert_eq!(source("/etc/proxmox-backup").as_deref(), Some("pbs-config"));
        assert_eq!(
            source("/var/log/proxmox-backup").as_deref(),
            Some("pbs-logs")
        );
        assert_eq!(
            source("/var/lib/proxmox-backup").as_deref(),
            Some("pbs-lib")
        );
    }

    #[tokio::test]
    async fn docker_spec_mounts_run_dir_as_tmpfs() {
        let spec = PbsBackend::new("pbs")
            .workload_spec(Runtime::Docker, "pbs", &Routes::new())
            .await
            .unwrap();
        let run = spec
            .mounts
            .iter()
            .find(|m| m.target == "/run/proxmox-backup")
            .expect("tmpfs mount");
        assert_eq!(run.kind, plugin_toolkit::deploy_target::MountKind::Tmpfs);
        assert_eq!(run.size.as_deref(), Some("16m"));
        assert!(spec.mounts.iter().all(|m| m.validation_error().is_none()));
    }

    #[test]
    fn every_live_config_file_is_known_and_backed_up() {
        let live: Vec<&str> = include_str!("../tests/fixtures/etc_proxmox_backup.ls")
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        assert!(live.contains(&"user.cfg") && live.contains(&"token.shadow"));
        let unknown: Vec<&&str> = live
            .iter()
            .filter(|n| !config_backup::transient(n) && !RESTORE_CRITICAL.contains(n))
            .collect();
        assert!(
            unknown.is_empty(),
            "PBS writes files RESTORE_CRITICAL does not list: {unknown:?}"
        );

        let paths = PbsBackend::new("pbs").data_paths();
        for f in RESTORE_CRITICAL {
            let full = format!("{CONFIG_DIR}/{f}");
            assert!(
                paths.iter().any(|p| full.starts_with(&format!("{p}/"))),
                "{full} is not under any data path"
            );
        }
    }

    #[test]
    fn backup_spec_captures_config_and_lib_with_no_excludes() {
        let spec = PbsBackend::new("pbs").backup_spec();
        assert_eq!(
            spec.include,
            vec![CONFIG_DIR.to_string(), LIB_DIR.to_string()]
        );
        assert!(spec.exclude.is_empty(), "excludes: {:?}", spec.exclude);
    }

    #[test]
    fn resolve_image_defaults_to_the_registry_ci_actually_publishes_to() {
        assert_eq!(resolve_image(None), "gitea.scottkey.me/argyle-labs/pbs:4.2");
    }

    #[test]
    fn resolve_image_honours_an_override() {
        assert_eq!(
            resolve_image(Some("ghcr.io/argyle-labs/pbs:9.9".to_string())),
            "ghcr.io/argyle-labs/pbs:9.9"
        );
    }

    #[test]
    fn resolve_image_ignores_a_blank_override() {
        assert_eq!(
            resolve_image(Some("   ".to_string())),
            "gitea.scottkey.me/argyle-labs/pbs:4.2"
        );
    }

    #[tokio::test]
    async fn lxc_and_vm_remain_unimplemented() {
        let b = PbsBackend::new("pbs");
        let routes = Routes::new();
        assert!(b.workload_spec(Runtime::Lxc, "pbs", &routes).await.is_err());
        assert!(b.workload_spec(Runtime::Vm, "pbs", &routes).await.is_err());
    }
}
