use plugin_toolkit::contract::config::OrcaEnv;
use plugin_toolkit::instances::{instances, InstanceConfig, PluginInstance};
use plugin_toolkit::prelude::*;
use plugin_toolkit::secrets;
use plugin_toolkit::tool_manifest::minimal_ctx;

use crate::client::{ApiToken, PbsClient, ReqwestTransport};
use crate::tls::{Fingerprint, TlsPolicy};
use crate::PROVIDER;

#[orca::object]
pub struct PbsInstance {
    pub token_id: String,
    #[orca(default)]
    pub insecure: bool,
    #[orca(optional)]
    pub fingerprint: Option<String>,
    pub routes: Routes,
}

impl InstanceConfig for PbsInstance {
    const PLUGIN: &'static str = PROVIDER;
}

const TOKEN_SECRET: &str = "token_secret";

pub fn enabled() -> Result<Vec<PluginInstance<PbsInstance>>> {
    let mut ctx = minimal_ctx(OrcaEnv::default());
    ctx.set_plugin_principal(PROVIDER);
    let mut all: Vec<_> = instances::<PbsInstance>(&ctx)?
        .into_iter()
        .filter(|i| i.enabled)
        .collect();
    all.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(all)
}

pub fn select(name: Option<&str>) -> Result<PluginInstance<PbsInstance>> {
    let mut all = enabled()?;
    match name {
        Some(n) => all
            .into_iter()
            .find(|i| i.name == n)
            .ok_or_else(|| anyhow!("no enabled pbs instance named `{n}`")),
        None => match all.len() {
            1 => Ok(all.remove(0)),
            0 => bail!("no enabled pbs instance"),
            n => bail!("{n} pbs instances enabled; name one"),
        },
    }
}

fn token(instance: &PluginInstance<PbsInstance>) -> Result<ApiToken> {
    let decl = instance.secrets.get(TOKEN_SECRET).ok_or_else(|| {
        anyhow!(
            "pbs instance `{}` has no `{TOKEN_SECRET}` secret",
            instance.name
        )
    })?;
    let secret = secrets::get_required(&decl.path.to_string())?;
    ApiToken::new(&instance.config.token_id, secret.expose_secret().as_str())
}

pub async fn connect_to(instance: &PluginInstance<PbsInstance>) -> Result<PbsClient> {
    let token = token(instance)?;
    let pin = instance
        .config
        .fingerprint
        .as_deref()
        .filter(|f| !f.trim().is_empty())
        .map(Fingerprint::parse)
        .transpose()?;
    let policy = TlsPolicy::from_config(pin, instance.config.insecure);
    let base = route::resolve_reachable(
        &instance.name,
        &instance.config.routes,
        policy.probe_insecure(),
    )
    .await?;
    Ok(PbsClient::new(
        &base,
        token,
        Box::new(ReqwestTransport::new(&policy)?),
    ))
}

pub async fn connect_named(name: Option<&str>) -> Result<(String, PbsClient)> {
    let instance = select(name)?;
    let client = connect_to(&instance).await?;
    Ok((instance.name, client))
}

pub async fn connect(name: Option<&str>) -> Result<PbsClient> {
    Ok(connect_named(name).await?.1)
}

#[cfg(test)]
pub(crate) mod test_store {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;
    use std::sync::Arc;

    use plugin_toolkit::abi::{DbOp, DbReply, DbRow, DbValue, SecretOp, SecretReply};
    use plugin_toolkit::capsink::with_cap_sink;
    use plugin_toolkit::contract::config::Config as OrcaConfig;
    use plugin_toolkit::serde_json;

    use plugin_toolkit::contract::ToolCtx;

    #[derive(Default)]
    pub struct Store {
        pub rows: Vec<DbRow>,
        pub secrets: HashMap<String, String>,
        pub fail_secret_set: bool,
        pub fail_db_update: bool,
    }

    fn handle(store: &mut Store, cap: &str, json: &str) -> std::result::Result<String, String> {
        match cap {
            "db.op" => {
                let op: DbOp = serde_json::from_str(json).map_err(|e| e.to_string())?;
                let mut reply = DbReply::default();
                match op {
                    DbOp::List { .. } => reply.rows = store.rows.clone(),
                    DbOp::Insert { row, .. } => {
                        store.rows.push(row);
                        reply.affected = 1;
                    }
                    DbOp::Update { .. } if store.fail_db_update => {
                        return Err("database is locked".into());
                    }
                    DbOp::Update { key_col, row, .. } => {
                        if let Some(r) = store
                            .rows
                            .iter_mut()
                            .find(|r| r.get(&key_col) == row.get(&key_col))
                        {
                            *r = row;
                            reply.affected = 1;
                        }
                    }
                    DbOp::Delete { key_col, key, .. } => {
                        let before = store.rows.len();
                        store
                            .rows
                            .retain(|r| r.get(&key_col) != Some(&DbValue::Text(key.clone())));
                        reply.affected = (before - store.rows.len()) as u64;
                    }
                    other => return Err(format!("unexpected db op {}", other.kind())),
                }
                serde_json::to_string(&reply).map_err(|e| e.to_string())
            }
            "secret.op" => {
                let op: SecretOp = serde_json::from_str(json).map_err(|e| e.to_string())?;
                let mut reply = SecretReply::default();
                match op {
                    SecretOp::Get { name } => reply.value = store.secrets.get(&name).cloned(),
                    SecretOp::Set { .. } if store.fail_secret_set => {
                        return Err("secret backend unavailable".into());
                    }
                    SecretOp::Set { name, value, .. } => {
                        store.secrets.insert(name, value);
                    }
                    SecretOp::Exists { name } => reply.found = store.secrets.contains_key(&name),
                    SecretOp::Delete { name } => {
                        reply.found = store.secrets.remove(&name).is_some()
                    }
                }
                serde_json::to_string(&reply).map_err(|e| e.to_string())
            }
            other => Err(format!("unexpected capability {other}")),
        }
    }

    pub fn with_store<R>(store: &Rc<RefCell<Store>>, body: impl FnOnce() -> R) -> R {
        let s = store.clone();
        with_cap_sink(
            Box::new(move |cap: &str, json: &str| handle(&mut s.borrow_mut(), cap, json)),
            body,
        )
    }

    pub fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    pub fn ctx() -> ToolCtx {
        ToolCtx::new(Arc::new(OrcaConfig::under(std::path::Path::new("/tmp"))))
    }
}
