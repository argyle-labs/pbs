//! PBS endpoint registry — `pbs.{list,detail,create,update,delete}`.
//!
//! The shared `endpoints` table persists `routes`, `enabled`, `insecure` and
//! `token_id`; anything else declared on the row would be dropped on write.
//! So the token secret and the TLS fingerprint pin live in the secrets domain
//! under `pbs.<endpoint>.token_secret` and `pbs.<endpoint>.fingerprint`. The
//! fingerprint is not sensitive; it is stored there only because the row has
//! no column for it.

use plugin_toolkit::prelude::*;
use plugin_toolkit::secrets;

use crate::client::{validate_token_id, ApiToken, PbsClient, ReqwestTransport};
use crate::tls::{Fingerprint, TlsPolicy};
use crate::PROVIDER;

#[endpoint_resource(plugin = "pbs", skip = "create, update, delete")]
pub struct PbsEndpoint {
    /// API token id, `user@realm!tokenid`.
    pub token_id: String,
    /// Skip TLS verification. Prefer a fingerprint pin.
    pub insecure: bool,
}

const SECRET_FIELD: &str = "token_secret";
const FINGERPRINT_FIELD: &str = "fingerprint";

pub(crate) fn secret_name(endpoint: &str, field: &str) -> String {
    secrets::scoped_name(PROVIDER, endpoint, field)
}

/// Endpoint names become the middle segment of `pbs.<name>.<field>`; a `.`
/// would split into a different secret scope.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ok {
        bail!("invalid endpoint name '{name}': must match ^[A-Za-z0-9_-]{{1,64}}$");
    }
    Ok(())
}

fn entry(row: &EndpointRow) -> EndpointEntry {
    EndpointEntry {
        name: row.name.clone(),
        token_id: row.token_id.clone(),
        insecure: row.insecure,
        routes: row.routes.clone(),
        enabled: row.enabled,
    }
}

fn fingerprint(endpoint: &str) -> Result<Option<Fingerprint>> {
    secrets::get(&secret_name(endpoint, FINGERPRINT_FIELD))?
        .filter(|s| !s.trim().is_empty())
        .map(|s| Fingerprint::parse(&s))
        .transpose()
}

fn token(row: &EndpointRow) -> Result<ApiToken> {
    let secret = secrets::get(&secret_name(&row.name, SECRET_FIELD))?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "no token secret stored for pbs endpoint '{}'; set one with \
                 `pbs.update --name {} --token-secret <secret>`",
                row.name,
                row.name
            )
        })?;
    ApiToken::new(&row.token_id, secret)
}

/// Pick the named endpoint, or the only one registered.
pub fn select(endpoint: Option<&str>) -> Result<EndpointRow> {
    match endpoint {
        Some(name) => endpoint_db::get(name)?
            .ok_or_else(|| anyhow!("no pbs endpoint named `{name}` — see `pbs.list`")),
        None => {
            let mut all = endpoint_db::list()?;
            match all.len() {
                1 => Ok(all.remove(0)),
                0 => bail!("no pbs endpoints registered — add one with `pbs.create`"),
                n => bail!("{n} pbs endpoints registered — pass `endpoint` to pick one"),
            }
        }
    }
}

/// Resolve an endpoint into a ready client over its first reachable route.
pub async fn connect(endpoint: Option<&str>) -> Result<PbsClient> {
    Ok(connect_named(endpoint).await?.1)
}

/// [`connect`], also returning the resolved endpoint name.
pub async fn connect_named(endpoint: Option<&str>) -> Result<(String, PbsClient)> {
    let row = select(endpoint)?;
    if !row.enabled {
        bail!("pbs endpoint '{}' is disabled", row.name);
    }
    let token = token(&row)?;
    let policy = TlsPolicy::from_config(fingerprint(&row.name)?, row.insecure);
    let base = route::resolve_reachable(&row.name, &row.routes, policy.probe_insecure()).await?;
    let client = PbsClient::new(&base, token, Box::new(ReqwestTransport::new(&policy)?));
    Ok((row.name, client))
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct PbsCreateArgs {
    #[arg(long)]
    pub name: String,
    /// API token id, `user@realm!tokenid` (e.g. `root@pam!orca`).
    #[arg(long)]
    #[serde(alias = "token_id")]
    pub token_id: String,
    /// Orca secret `pbs.<name>.staged` holding the API token secret, written
    /// first with `orca secrets upsert --name pbs.<name>.staged --value-stdin`
    /// so the value never appears on a command line. It is copied to
    /// `pbs.<name>.token_secret` and the staged copy is deleted.
    #[arg(long)]
    #[serde(alias = "token_secret_ref")]
    pub token_secret_ref: String,
    /// SHA-256 fingerprint of the PBS certificate (`AA:BB:…`). Pins TLS to
    /// that certificate; the usual choice for PBS's self-signed cert.
    #[arg(long)]
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// Skip TLS verification entirely. Ignored when `fingerprint` is set.
    #[arg(long)]
    #[serde(default)]
    pub insecure: bool,
    /// Reachable path(s), tried in order. Repeatable: `--route kind=url`,
    /// e.g. `--route lan_v4=https://10.0.0.5:8007`.
    #[arg(long = "route", value_parser = route::parse_route, action = clap::ArgAction::Append)]
    #[serde(default)]
    pub routes: Vec<Route>,
    /// Apply. Omitted, validates and reports the plan without writing.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[orca_struct]
#[derive(Debug)]
#[serde(rename_all = "camelCase")]
pub struct PbsCreateOutput {
    pub endpoint: EndpointEntry,
    pub fingerprint_pinned: bool,
    pub dry_run: bool,
}

/// The value behind a caller-supplied secret reference.
/// Only `pbs.<endpoint>.staged` for this endpoint is accepted: the staged
/// secret is deleted after the copy, so any other name could make this verb
/// read or destroy a secret that belongs to something else. The rejected
/// reference is not echoed, since a caller may have pasted the value itself.
fn resolve_ref(reference: &str, endpoint: &str) -> Result<String> {
    if reference != format!("pbs.{endpoint}.staged") {
        bail!("token_secret_ref must be the orca secret pbs.{endpoint}.staged");
    }
    secrets::get(reference)?
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            anyhow!(
                "no orca secret named '{reference}'; write it first with \
                 `orca secrets upsert --name {reference} --value-stdin`"
            )
        })
}

/// The staged copy is no longer needed once stored. A failure here leaves a
/// duplicate of a value orca already holds, so it is logged, not fatal.
fn drop_staged(reference: &str) {
    if let Err(e) = secrets::delete(reference) {
        tracing::warn!(secret = %reference, error = %e, "could not delete the staged token secret");
    }
}

fn store_secrets(name: &str, token_secret: Option<&str>, fp: Option<&Fingerprint>) -> Result<()> {
    if let Some(s) = token_secret {
        secrets::set(
            &secret_name(name, SECRET_FIELD),
            s,
            Some(&format!("PBS API token secret for endpoint '{name}'")),
        )?;
    }
    if let Some(fp) = fp {
        secrets::set(
            &secret_name(name, FINGERPRINT_FIELD),
            &fp.to_string(),
            Some(&format!(
                "PBS TLS certificate pin for endpoint '{name}' (not sensitive)"
            )),
        )?;
    }
    Ok(())
}

/// Register a PBS endpoint. The token secret is read from an orca secret
/// reference and kept in the secrets domain, never on the row. Admin-only,
/// dry run included.
#[orca_tool(domain = "pbs", verb = "create", role = "admin", execute_gated = false)]
pub(crate) async fn pbs_create(args: PbsCreateArgs, ctx: &ToolCtx) -> Result<PbsCreateOutput> {
    crate::plan::require_admin("pbs.create", ctx.caller().as_ref())?;
    validate_name(&args.name)?;
    validate_token_id(&args.token_id)?;
    let token_secret = resolve_ref(&args.token_secret_ref, &args.name)?;
    let fp = args
        .fingerprint
        .as_deref()
        .map(Fingerprint::parse)
        .transpose()?;
    let row = EndpointRow {
        name: args.name,
        token_id: args.token_id,
        insecure: args.insecure,
        routes: Routes::from(args.routes),
        enabled: true,
    };
    if !args.execute {
        if endpoint_db::get(&row.name)?.is_some() {
            bail!("pbs endpoint '{}' already exists", row.name);
        }
        return Ok(PbsCreateOutput {
            endpoint: entry(&row),
            fingerprint_pinned: fp.is_some(),
            dry_run: true,
        });
    }
    endpoint_db::insert(&row).map_err(|e| runtime::map_insert_conflict(e, PROVIDER, &row.name))?;
    if let Err(e) = store_secrets(&row.name, Some(&token_secret), fp.as_ref()) {
        if let Err(rollback) = endpoint_db::remove(&row.name) {
            tracing::warn!(endpoint = %row.name, error = %rollback, "rollback of endpoint row failed");
        }
        return Err(e);
    }
    drop_staged(&args.token_secret_ref);
    Ok(PbsCreateOutput {
        endpoint: entry(&row),
        fingerprint_pinned: fp.is_some(),
        dry_run: false,
    })
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct PbsUpdateArgs {
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    #[serde(default, alias = "token_id")]
    pub token_id: Option<String>,
    /// Replace the stored token secret with the value of orca secret
    /// `pbs.<name>.staged` (see `pbs.create`); the staged copy is deleted.
    #[arg(long)]
    #[serde(default, alias = "token_secret_ref")]
    pub token_secret_ref: Option<String>,
    /// Replace the TLS pin. An empty string removes it.
    #[arg(long)]
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[arg(long)]
    #[serde(default)]
    pub insecure: Option<bool>,
    /// Replace the reachable-path set. Omit to leave routes unchanged.
    #[arg(long = "route", value_parser = route::parse_route, action = clap::ArgAction::Append)]
    #[serde(default)]
    pub routes: Vec<Route>,
    #[arg(long)]
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Apply. Omitted, validates and reports the plan without writing.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[orca_struct]
#[derive(Debug)]
#[serde(rename_all = "camelCase")]
pub struct PbsUpdateOutput {
    pub endpoint: EndpointEntry,
    /// Fields written; on a dry run, the fields that would be.
    pub applied: Vec<String>,
    pub dry_run: bool,
}

/// Patch a PBS endpoint. Everything is validated before the first write. A new
/// token secret is written before the row, then the row, then the pin.
#[orca_tool(domain = "pbs", verb = "update", role = "admin", execute_gated = false)]
pub(crate) async fn pbs_update(args: PbsUpdateArgs, ctx: &ToolCtx) -> Result<PbsUpdateOutput> {
    crate::plan::require_admin("pbs.update", ctx.caller().as_ref())?;
    validate_name(&args.name)?;
    let token_secret = args
        .token_secret_ref
        .as_deref()
        .map(|r| resolve_ref(r, &args.name))
        .transpose()?;
    let fp_change = match args.fingerprint.as_deref().map(str::trim) {
        Some("") => Some(None),
        Some(s) => Some(Some(Fingerprint::parse(s)?)),
        None => None,
    };
    if let Some(id) = &args.token_id {
        validate_token_id(id)?;
    }
    let mut row = endpoint_db::get(&args.name)?
        .ok_or_else(|| runtime::missing_row_error(PROVIDER, &args.name))?;
    let mut row_fields = Vec::new();
    if let Some(id) = args.token_id {
        row.token_id = id;
        row_fields.push("token_id");
    }
    if let Some(v) = args.insecure {
        row.insecure = v;
        row_fields.push("insecure");
    }
    if !args.routes.is_empty() {
        row.routes = Routes::from(args.routes);
        row_fields.push("routes");
    }
    if let Some(v) = args.enabled {
        row.enabled = v;
        row_fields.push("enabled");
    }
    if row_fields.is_empty() && token_secret.is_none() && fp_change.is_none() {
        bail!("no fields to update; pass at least one flag");
    }
    if !args.execute {
        let mut plan: Vec<String> = token_secret.iter().map(|_| "token_secret".into()).collect();
        plan.extend(row_fields.iter().map(|f| f.to_string()));
        if fp_change.is_some() {
            plan.push("fingerprint".into());
        }
        return Ok(PbsUpdateOutput {
            endpoint: entry(&row),
            applied: plan,
            dry_run: true,
        });
    }

    // Everything is validated above; from here each write is recorded so a
    // later failure reports what already landed.
    let mut applied: Vec<String> = Vec::new();
    let fail = |applied: &[String], e: plugin_toolkit::anyhow::Error| {
        anyhow!(
            "pbs.update '{}': {e:#}; already applied: [{}]",
            args.name,
            applied.join(", ")
        )
    };
    // The secret goes first so a new token_id never sits beside the old
    // token's secret. If the row write then fails while token_id changes, the
    // endpoint holds the old token_id with the new secret and cannot
    // authenticate; the old secret is
    // gone, so the fix is forward: re-run the same update, which works because
    // the staged copy is only deleted on success.
    if let Some(s) = &token_secret {
        store_secrets(&row.name, Some(s), None)?;
        applied.push("token_secret".to_string());
    }
    if !row_fields.is_empty() {
        match endpoint_db::update(&row) {
            Ok(true) => applied.extend(row_fields.iter().map(|f| f.to_string())),
            Ok(false) => {
                return Err(fail(
                    &applied,
                    anyhow!("update reported no row change for `{}`", row.name),
                ))
            }
            Err(e) => return Err(fail(&applied, e)),
        }
    }
    if let Some(fp) = &fp_change {
        let res = match fp {
            Some(fp) => store_secrets(&row.name, None, Some(fp)),
            None => secrets::delete(&secret_name(&row.name, FINGERPRINT_FIELD)).map(|_| ()),
        };
        res.map_err(|e| fail(&applied, e))?;
        applied.push("fingerprint".to_string());
    }
    if let Some(r) = &args.token_secret_ref {
        drop_staged(r);
    }
    Ok(PbsUpdateOutput {
        endpoint: entry(&row),
        applied,
        dry_run: false,
    })
}

#[orca_struct(args)]
#[serde(rename_all = "camelCase")]
pub struct PbsDeleteArgs {
    #[arg(long)]
    pub name: String,
    /// Apply. Omitted, validates and reports the plan without writing.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[orca_struct]
#[serde(rename_all = "camelCase")]
pub struct PbsDeleteOutput {
    pub name: String,
    /// The row was removed; on a dry run, that it exists to remove.
    pub changed: bool,
    pub secrets_removed: Vec<String>,
    pub dry_run: bool,
}

/// Remove a PBS endpoint and its stored secrets. The token itself stays on
/// the PBS server. Admin-only, dry run included.
#[orca_tool(domain = "pbs", verb = "delete", role = "admin", execute_gated = false)]
pub(crate) async fn pbs_delete(args: PbsDeleteArgs, ctx: &ToolCtx) -> Result<PbsDeleteOutput> {
    crate::plan::require_admin("pbs.delete", ctx.caller().as_ref())?;
    validate_name(&args.name)?;
    if !args.execute {
        let mut secrets_removed = Vec::new();
        for field in [SECRET_FIELD, FINGERPRINT_FIELD] {
            if secrets::exists(&secret_name(&args.name, field))? {
                secrets_removed.push(field.to_string());
            }
        }
        return Ok(PbsDeleteOutput {
            changed: endpoint_db::get(&args.name)?.is_some(),
            name: args.name,
            secrets_removed,
            dry_run: true,
        });
    }
    let changed = endpoint_db::remove(&args.name)?;
    let mut secrets_removed = Vec::new();
    for field in [SECRET_FIELD, FINGERPRINT_FIELD] {
        if secrets::delete(&secret_name(&args.name, field))? {
            secrets_removed.push(field.to_string());
        }
    }
    Ok(PbsDeleteOutput {
        name: args.name,
        changed,
        secrets_removed,
        dry_run: false,
    })
}

#[cfg(test)]
pub(crate) mod test_store {
    //! In-memory stand-in for core's `db.op` + `secret.op` capabilities.

    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::rc::Rc;
    use std::sync::Arc;

    use plugin_toolkit::abi::{DbOp, DbReply, DbRow, DbValue, SecretOp, SecretReply};
    use plugin_toolkit::capsink::with_cap_sink;
    use plugin_toolkit::contract::config::{Config as OrcaConfig, Model};
    use plugin_toolkit::serde_json;

    use super::*;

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
        ToolCtx::new(Arc::new(OrcaConfig {
            anthropic_api_key: None,
            lmstudio_url: String::new(),
            ollama_url: String::new(),
            default_model: Model::LMStudio {
                id: String::new(),
                url: String::new(),
            },
            app_dir: std::path::PathBuf::from("/tmp"),
            memory_root: std::path::PathBuf::from("/tmp"),
            db_path: std::path::PathBuf::from("/tmp/orca-pbs-endpoint-test.db"),
            ports: Default::default(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use plugin_toolkit::abi::DbValue;

    use super::test_store::*;
    use super::*;

    const FP: &str = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";

    /// A store with the staged secrets the create/update args reference.
    fn staged(mut store: Store) -> Rc<RefCell<Store>> {
        store
            .secrets
            .insert("pbs.willow.staged".into(), "tok-secret-1".into());
        store
            .secrets
            .insert("pbs.a.staged".into(), "tok-secret-a".into());
        store
            .secrets
            .insert("pbs.b.staged".into(), "tok-secret-b".into());
        Rc::new(RefCell::new(store))
    }

    fn admin_ctx() -> ToolCtx {
        ctx().with_auth(crate::plan::admin())
    }

    #[test]
    fn dry_runs_validate_and_write_nothing() {
        let store = staged(Store::default());
        with_store(&store, || {
            let rt = rt();
            let dry = rt
                .block_on(pbs_create(
                    PbsCreateArgs {
                        execute: false,
                        ..create_args("willow")
                    },
                    &admin_ctx(),
                ))
                .unwrap();
            assert!(dry.dry_run && dry.fingerprint_pinned);
            assert!(endpoint_db::get("willow").unwrap().is_none());
            rt.block_on(pbs_create(create_args("willow"), &admin_ctx()))
                .unwrap();
            let up = rt
                .block_on(pbs_update(
                    PbsUpdateArgs {
                        name: "willow".into(),
                        insecure: Some(true),
                        ..Default::default()
                    },
                    &admin_ctx(),
                ))
                .unwrap();
            assert!(up.dry_run);
            assert_eq!(up.applied, vec!["insecure"]);
            assert!(!endpoint_db::get("willow").unwrap().unwrap().insecure);
            let del = rt
                .block_on(pbs_delete(
                    PbsDeleteArgs {
                        name: "willow".into(),
                        execute: false,
                    },
                    &admin_ctx(),
                ))
                .unwrap();
            assert!(del.dry_run && del.changed);
            assert!(endpoint_db::get("willow").unwrap().is_some());
        });
        assert!(store
            .borrow()
            .secrets
            .contains_key("pbs.willow.token_secret"));
    }

    fn create_args(name: &str) -> PbsCreateArgs {
        PbsCreateArgs {
            name: name.into(),
            token_id: "root@pam!orca".into(),
            token_secret_ref: format!("pbs.{name}.staged"),
            fingerprint: Some(FP.to_lowercase()),
            insecure: false,
            routes: vec![route::parse_route("lan_v4=https://10.0.0.5:8007").unwrap()],
            execute: true,
        }
    }

    #[test]
    fn create_keeps_secret_and_pin_off_the_row() {
        let store = staged(Store::default());
        let out = with_store(&store, || {
            rt().block_on(pbs_create(create_args("willow"), &admin_ctx()))
                .unwrap()
        });
        assert!(out.fingerprint_pinned);
        let s = store.borrow();
        assert_eq!(s.secrets["pbs.willow.token_secret"], "tok-secret-1");
        assert_eq!(s.secrets["pbs.willow.fingerprint"], FP);
        assert!(
            !s.secrets.contains_key("pbs.willow.staged"),
            "the staged copy is removed after the copy"
        );
        assert!(
            s.rows.iter().all(|r| !r
                .values()
                .any(|v| *v == DbValue::Text("tok-secret-1".into()))),
            "token secret must never land on the endpoint row"
        );
        drop(s);
        let row = with_store(&store, || select(Some("willow")).unwrap());
        assert_eq!(row.token_id, "root@pam!orca");
        let tok = with_store(&store, || token(&row).unwrap());
        assert_eq!(tok.secret(), "tok-secret-1");
        assert_eq!(
            with_store(&store, || fingerprint("willow").unwrap()),
            Some(Fingerprint::parse(FP).unwrap())
        );
    }

    #[test]
    fn create_rolls_back_row_when_secret_store_fails() {
        let store = staged(Store {
            fail_secret_set: true,
            ..Default::default()
        });
        let err = with_store(&store, || {
            rt().block_on(pbs_create(create_args("willow"), &admin_ctx()))
                .unwrap_err()
        });
        assert!(!err.to_string().contains("tok-secret-1"));
        assert!(store.borrow().rows.is_empty());
    }

    #[test]
    fn create_rejects_bad_inputs() {
        let store = staged(Store::default());
        with_store(&store, || {
            let rt = rt();
            let mut a = create_args("bad.name");
            assert!(rt.block_on(pbs_create(a, &admin_ctx())).is_err());
            a = create_args("ok");
            a.token_id = "root@pam".into();
            assert!(rt.block_on(pbs_create(a, &admin_ctx())).is_err());
            a = create_args("ok");
            a.fingerprint = Some("nope".into());
            assert!(rt.block_on(pbs_create(a, &admin_ctx())).is_err());
        });
        assert!(store.borrow().rows.is_empty());
    }

    #[test]
    fn update_can_clear_pin_and_rotate_secret() {
        let store = staged(Store::default());
        let out = with_store(&store, || {
            let rt = rt();
            rt.block_on(pbs_create(create_args("willow"), &admin_ctx()))
                .unwrap();
            secrets::set("pbs.willow.staged", "tok-secret-2", None).unwrap();
            rt.block_on(pbs_update(
                PbsUpdateArgs {
                    name: "willow".into(),
                    token_secret_ref: Some("pbs.willow.staged".into()),
                    fingerprint: Some(String::new()),
                    execute: true,
                    ..Default::default()
                },
                &admin_ctx(),
            ))
            .unwrap()
        });
        assert_eq!(out.applied, vec!["token_secret", "fingerprint"]);
        let s = store.borrow();
        assert_eq!(s.secrets["pbs.willow.token_secret"], "tok-secret-2");
        assert!(!s.secrets.contains_key("pbs.willow.fingerprint"));
        assert!(
            !s.secrets.contains_key("pbs.willow.staged"),
            "update removes the staged copy"
        );
    }

    #[test]
    fn delete_removes_row_and_secrets() {
        let store = staged(Store::default());
        let out = with_store(&store, || {
            let rt = rt();
            rt.block_on(pbs_create(create_args("willow"), &admin_ctx()))
                .unwrap();
            rt.block_on(pbs_delete(
                PbsDeleteArgs {
                    name: "willow".into(),
                    execute: true,
                },
                &admin_ctx(),
            ))
            .unwrap()
        });
        assert!(out.changed);
        assert_eq!(out.secrets_removed, vec!["token_secret", "fingerprint"]);
        assert!(!store
            .borrow()
            .secrets
            .keys()
            .any(|k| k.starts_with("pbs.willow.")));
    }

    #[test]
    fn a_missing_secret_reference_is_refused_before_any_write() {
        let store = Rc::new(RefCell::new(Store::default()));
        let a = create_args("willow");
        let err = with_store(&store, || {
            rt().block_on(pbs_create(a, &admin_ctx())).unwrap_err()
        });
        assert!(err.to_string().contains("--value-stdin"), "{err}");
        assert!(store.borrow().rows.is_empty());
    }

    #[test]
    fn update_with_a_bad_pin_changes_nothing() {
        let store = staged(Store::default());
        let err = with_store(&store, || {
            let rt = rt();
            rt.block_on(pbs_create(create_args("willow"), &admin_ctx()))
                .unwrap();
            rt.block_on(pbs_update(
                PbsUpdateArgs {
                    name: "willow".into(),
                    insecure: Some(true),
                    fingerprint: Some("nope".into()),
                    execute: true,
                    ..Default::default()
                },
                &admin_ctx(),
            ))
            .unwrap_err()
        });
        assert!(err.to_string().contains("fingerprint"), "{err}");
        let row = with_store(&store, || select(Some("willow")).unwrap());
        assert!(!row.insecure);
    }

    #[test]
    fn select_needs_a_name_when_several_exist() {
        let store = staged(Store::default());
        with_store(&store, || {
            let rt = rt();
            rt.block_on(pbs_create(create_args("a"), &admin_ctx()))
                .unwrap();
            assert_eq!(select(None).unwrap().name, "a");
            rt.block_on(pbs_create(create_args("b"), &admin_ctx()))
                .unwrap();
            assert!(select(None)
                .unwrap_err()
                .to_string()
                .contains("pass `endpoint`"));
        });
    }

    #[test]
    fn secret_refs_outside_pbs_staged_are_refused_and_untouched() {
        let store = staged(Store::default());
        store
            .borrow_mut()
            .secrets
            .insert("gitea.main.token".into(), "other".into());
        store
            .borrow_mut()
            .secrets
            .insert("pbs.other.token_secret".into(), "other".into());
        for r in [
            "gitea.main.token",
            "pbs.other.token_secret",
            "pbs.a.staged",
            "pbs..staged",
            "pbs.a.b.staged",
            "pasted-secret-value",
        ] {
            let mut a = create_args("willow");
            a.token_secret_ref = r.into();
            let err = with_store(&store, || {
                rt().block_on(pbs_create(a, &admin_ctx())).unwrap_err()
            })
            .to_string();
            assert!(err.contains("pbs.willow.staged"), "{r}: {err}");
            assert!(!err.contains(r), "rejected ref echoed: {err}");
        }
        let s = store.borrow();
        assert!(s.rows.is_empty());
        assert_eq!(s.secrets["gitea.main.token"], "other");
        assert_eq!(s.secrets["pbs.other.token_secret"], "other");
        assert_eq!(s.secrets["pbs.a.staged"], "tok-secret-a");
    }

    #[test]
    fn update_failure_after_a_write_lists_what_applied() {
        let store = staged(Store::default());
        with_store(&store, || {
            rt().block_on(pbs_create(create_args("willow"), &admin_ctx()))
                .unwrap();
            secrets::set("pbs.willow.staged", "tok-secret-2", None).unwrap();
        });
        store.borrow_mut().fail_db_update = true;
        let err = with_store(&store, || {
            rt().block_on(pbs_update(
                PbsUpdateArgs {
                    name: "willow".into(),
                    insecure: Some(true),
                    token_secret_ref: Some("pbs.willow.staged".into()),
                    execute: true,
                    ..Default::default()
                },
                &admin_ctx(),
            ))
            .unwrap_err()
        })
        .to_string();
        assert!(err.contains("already applied: [token_secret]"), "{err}");
        assert!(!err.contains("tok-secret-2"), "{err}");
        assert!(
            store.borrow().secrets.contains_key("pbs.willow.staged"),
            "the staged copy is kept so re-running the update heals it"
        );
    }

    /// A new token_id must never sit beside the old token's secret: if the
    /// secret write fails, the row keeps the old id.
    #[test]
    fn update_writes_the_secret_before_a_new_token_id() {
        let store = staged(Store::default());
        with_store(&store, || {
            rt().block_on(pbs_create(create_args("willow"), &admin_ctx()))
                .unwrap();
            secrets::set("pbs.willow.staged", "tok-secret-2", None).unwrap();
        });
        store.borrow_mut().fail_secret_set = true;
        with_store(&store, || {
            rt().block_on(pbs_update(
                PbsUpdateArgs {
                    name: "willow".into(),
                    token_id: Some("orca@pbs!new".into()),
                    token_secret_ref: Some("pbs.willow.staged".into()),
                    execute: true,
                    ..Default::default()
                },
                &admin_ctx(),
            ))
            .unwrap_err()
        });
        let row = with_store(&store, || select(Some("willow")).unwrap());
        assert_eq!(row.token_id, "root@pam!orca");
        assert!(
            store.borrow().secrets.contains_key("pbs.willow.staged"),
            "the staged secret survives a failed copy"
        );
    }
}
