use plugin_toolkit::prelude::*;

use crate::api::{
    self, Datastore, DatastoreStatus, GcStatus, Namespace,
};
use crate::client::PbsClient;
use crate::instance;
use crate::plan::{self, ApiCall, Change, Step};

#[orca::object(args)]
pub struct DatastoreListArgs {
    #[arg(long)]
    #[orca(default)]
    pub instance: Option<String>,
}

#[orca::object]
pub struct DatastoreListOutput {
    pub datastores: Vec<Datastore>,
}

#[orca::tool(
    id = "01a267d5-278b-70ca-b2ac-048072c3fce0",
    domain = "pbs",
    verb = "datastore.list",
    role = "read",
    description = "List the datastores on a PBS server."
)]
pub async fn pbs_datastore_list(
    args: DatastoreListArgs,
    _ctx: &ToolCtx,
) -> Result<DatastoreListOutput> {
    let c = instance::connect(args.instance.as_deref()).await?;
    Ok(DatastoreListOutput {
        datastores: api::datastores(&c).await?,
    })
}

#[orca::object(args)]
pub struct DatastoreDetailArgs {
    #[arg(long)]
    #[orca(default)]
    pub instance: Option<String>,
    #[arg(long)]
    pub datastore: String,
}

#[orca::object]
pub struct DatastoreDetailOutput {
    pub datastore: String,
    pub status: DatastoreStatus,
    #[orca(description = "Last GC result plus its schedule and next run.")]
    pub gc: GcStatus,
}

#[orca::tool(
    id = "01a267d5-278b-7d3b-97c6-00d1810e911d",
    domain = "pbs",
    verb = "datastore.detail",
    role = "read",
    description = "Usage, per-type group/snapshot counts and GC state of one datastore."
)]
pub async fn pbs_datastore_detail(
    args: DatastoreDetailArgs,
    _ctx: &ToolCtx,
) -> Result<DatastoreDetailOutput> {
    let c = instance::connect(args.instance.as_deref()).await?;
    datastore_detail(&c, &args.datastore).await
}

async fn datastore_detail(c: &PbsClient, store: &str) -> Result<DatastoreDetailOutput> {
    Ok(DatastoreDetailOutput {
        datastore: store.to_string(),
        status: api::datastore_status(c, store).await?,
        gc: api::gc_status(c, store).await?,
    })
}

#[orca::object(args)]
pub struct NamespaceListArgs {
    #[arg(long)]
    #[orca(default)]
    pub instance: Option<String>,
    #[arg(long)]
    pub datastore: String,
}

#[orca::object]
pub struct NamespaceListOutput {
    pub datastore: String,
    pub namespaces: Vec<Namespace>,
}

#[orca::tool(
    id = "01a267d5-278b-78e7-bdca-db528eccd5a7",
    domain = "pbs",
    verb = "namespace.list",
    role = "read",
    description = "List every namespace in a datastore (the root is `\"\"`)."
)]
pub async fn pbs_namespace_list(
    args: NamespaceListArgs,
    _ctx: &ToolCtx,
) -> Result<NamespaceListOutput> {
    let c = instance::connect(args.instance.as_deref()).await?;
    Ok(NamespaceListOutput {
        namespaces: api::namespaces(&c, &args.datastore).await?,
        datastore: args.datastore,
    })
}

#[orca::object(args)]
pub struct NamespaceCreateArgs {
    #[arg(long)]
    #[orca(default)]
    pub instance: Option<String>,
    #[arg(long)]
    pub datastore: String,
    #[orca(description = "Full namespace path, e.g. `hosts/freyr`. Missing parents are created.")]
    #[arg(long)]
    pub ns: String,
    #[arg(skip)]
    #[orca(skip)]
    pub execute: bool,
}

pub fn namespace_create_steps(store: &str, existing: &[Namespace], ns: &str) -> Vec<Step> {
    let path = format!(
        "/admin/datastore/{}/namespace",
        crate::client::encode(store)
    );
    api::missing_namespace_chain(existing, ns)
        .into_iter()
        .map(|(parent, name)| {
            let full = if parent.is_empty() {
                name.clone()
            } else {
                format!("{parent}/{name}")
            };
            let mut body = json!({ "name": name });
            if !parent.is_empty() {
                body["parent"] = json!(parent);
            }
            Step::new(
                format!("{store}:{full}"),
                "create-namespace",
                ApiCall::Post {
                    path: path.clone(),
                    body,
                },
            )
        })
        .collect()
}

#[orca::tool(
    id = "01a267d5-278b-7da0-b123-50d4fa701c35",
    description = "Create a namespace (and its missing parents). Dry-run by default.",
    domain = "pbs",
    verb = "namespace.create",
    role = "admin",
    core_planned = false,
    dry_run_aware = true
)]
pub async fn pbs_namespace_create(args: NamespaceCreateArgs, ctx: &ToolCtx) -> Result<Change> {
    let args = NamespaceCreateArgs {
        execute: !ctx.dry_run(),
        ..args
    };
    require_admin("pbs.namespace.create", ctx)?;
    const TOOL: &str = "pbs.namespace.create";
    api::validate_ns(&args.ns)?;
    let c = instance::connect(args.instance.as_deref()).await?;
    let existing = api::namespaces(&c, &args.datastore).await?;
    let steps = namespace_create_steps(&args.datastore, &existing, &args.ns);
    let summary = format!("namespace {} on datastore {}", args.ns, args.datastore);
    plan::plan_or_apply(
        TOOL,
        &args,
        args.execute,
        ctx.relay_caller().as_ref(),
        &c,
        summary,
        steps,
        vec![],
        None,
    )
    .await
}

#[orca::object(args)]
pub struct NamespaceDeleteArgs {
    #[arg(long)]
    #[orca(default)]
    pub instance: Option<String>,
    #[arg(long)]
    pub datastore: String,
    #[arg(long)]
    pub ns: String,
    #[orca(
        description = "Also destroy every backup group in and below the namespace. Without it PBS refuses to delete a namespace that still holds backups."
    )]
    #[arg(long)]
    #[orca(default)]
    pub delete_groups: bool,
    #[orca(
        description = "The dry run's change targets to apply (execute only). Comma-separated on the CLI."
    )]
    #[arg(long, value_delimiter = ',')]
    #[orca(default)]
    pub items: Vec<String>,
    #[arg(skip)]
    #[orca(skip)]
    pub execute: bool,
}

#[orca::tool(
    id = "01a267d5-278b-7a15-9da4-5bdbd50be6cc",
    description = "Delete a namespace. Dry-run by default.",
    domain = "pbs",
    verb = "namespace.delete",
    role = "admin",
    core_planned = false,
    dry_run_aware = true
)]
pub async fn pbs_namespace_delete(args: NamespaceDeleteArgs, ctx: &ToolCtx) -> Result<Change> {
    let args = NamespaceDeleteArgs {
        execute: !ctx.dry_run(),
        ..args
    };
    require_admin("pbs.namespace.delete", ctx)?;
    api::validate_ns(&args.ns)?;
    let c = instance::connect(args.instance.as_deref()).await?;
    namespace_delete(&c, &args, ctx.relay_caller().as_ref()).await
}

async fn namespace_delete(
    c: &PbsClient,
    args: &NamespaceDeleteArgs,
    caller: Option<&plugin_toolkit::contract::CallerIdentity>,
) -> Result<Change> {
    const TOOL: &str = "pbs.namespace.delete";
    let existing = api::namespaces(c, &args.datastore).await?;
    let contents = if args.delete_groups {
        Some(api::ns_contents(c, &args.datastore, &existing, &args.ns).await?)
    } else {
        None
    };
    let (steps, notes) =
        namespace_delete_steps(&args.datastore, &existing, &args.ns, contents.as_ref());
    if args.execute {
        require_caller_admin(TOOL, caller)?;
        plan::refuse_drifted(TOOL, &steps, &args.items)?;
    }
    let summary = format!(
        "delete namespace {} on datastore {}",
        args.ns, args.datastore
    );
    plan::plan_or_apply(
        TOOL,
        args,
        args.execute,
        caller,
        c,
        summary,
        steps,
        notes,
        Some(&args.items),
    )
    .await
}

pub fn namespace_delete_steps(
    store: &str,
    existing: &[Namespace],
    ns: &str,
    contents: Option<&api::NsContents>,
) -> (Vec<Step>, Vec<String>) {
    if !existing.iter().any(|n| n.ns == ns) {
        return (Vec::new(), vec![format!("namespace {ns} does not exist")]);
    }
    let delete_groups = contents.is_some();
    let target = match contents {
        Some(c) => format!("{store}:{ns}#{}", c.fingerprint()),
        None => format!("{store}:{ns}"),
    };
    let step = Step::new(
        target,
        "delete-namespace",
        ApiCall::Delete {
            path: format!(
                "/admin/datastore/{}/namespace",
                crate::client::encode(store)
            ),
            query: vec![
                ("ns".into(), ns.to_string()),
                ("delete-groups".into(), delete_groups.to_string()),
            ],
        },
    )
    .detail(match contents {
        Some(c) => format!(
            "removes {} groups ({} snapshots) in and below it",
            c.groups, c.snapshots
        ),
        None => "fails if any backup group remains".to_string(),
    });
    (vec![step], Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::fixtures::*;
    use crate::client::mock::MockTransport;
    use crate::client::Method;
    use crate::plan::admin;
    use plugin_toolkit::serde_json::{json, Value};

    fn existing() -> Vec<Namespace> {
        plugin_toolkit::serde_json::from_value(data(NAMESPACE_LIST)).unwrap()
    }

    #[test]
    fn namespace_create_plans_missing_parent_first() {
        let steps = namespace_create_steps("main", &[], "hosts/maple");
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].target, "main:hosts");
        assert_eq!(
            steps[1].call,
            ApiCall::Post {
                path: "/admin/datastore/main/namespace".into(),
                body: json!({"name": "maple", "parent": "hosts"}),
            }
        );
        assert!(namespace_create_steps("main", &existing(), "hosts/freyr").is_empty());
    }

    #[test]
    fn namespace_delete_is_a_noop_when_absent() {
        let (steps, notes) = namespace_delete_steps("main", &existing(), "hosts/gone", None);
        assert!(steps.is_empty());
        assert!(notes[0].contains("does not exist"));
        let contents = api::NsContents {
            groups: 1,
            snapshots: 14,
            last_backup: 1_791_000_000,
        };
        let (steps, _) =
            namespace_delete_steps("main", &existing(), "hosts/freyr", Some(&contents));
        assert_eq!(steps[0].target, "main:hosts/freyr#g1.s14@1791000000");
        let grown = api::NsContents {
            snapshots: 15,
            ..contents
        };
        let (now, _) = namespace_delete_steps("main", &existing(), "hosts/freyr", Some(&grown));
        let (kept, _) = plan::confirm("t", now, &[steps[0].item()]).unwrap();
        assert!(kept.is_empty(), "new backups must void the confirmation");
        assert_eq!(
            steps[0].call,
            ApiCall::Delete {
                path: "/admin/datastore/main/namespace".into(),
                query: vec![
                    ("ns".into(), "hosts/freyr".into()),
                    ("delete-groups".into(), "true".into())
                ],
            }
        );
    }

    #[tokio::test]
    async fn namespace_create_applies_in_order() {
        let m = MockTransport::new();
        m.ok(Method::Post, "/admin/datastore/main/namespace", json!(null));
        let c = m.client();
        let steps = namespace_create_steps("main", &[], "hosts/maple");
        let out = plan::plan_or_apply(
            "pbs.namespace.create",
            &json!({}),
            true,
            Some(&admin()),
            &c,
            "s".into(),
            steps,
            vec![],
            None,
        )
        .await
        .unwrap();
        assert!(matches!(out, Change::Applied(_)));
        assert_eq!(m.mutations().len(), 2);
        assert_eq!(m.body_of(0), json!({"name": "hosts"}));
        assert_eq!(m.body_of(1), json!({"name": "maple", "parent": "hosts"}));
    }

    #[tokio::test]
    async fn datastore_detail_combines_status_and_gc() {
        let m = MockTransport::new();
        m.on(
            Method::Get,
            "/admin/datastore/main/status",
            200,
            DATASTORE_STATUS,
        );
        m.on(Method::Get, "/admin/datastore/main/gc", 200, GC_STATUS);
        let d = datastore_detail(&m.client(), "main").await.unwrap();
        assert_eq!(d.status.used, 1_099_511_627_776);
        assert_eq!(d.gc.next_run, Some(1_759_636_800));
    }

    #[tokio::test]
    async fn namespace_delete_refuses_when_its_backups_changed() {
        let m = MockTransport::new();
        m.on(
            Method::Get,
            "/admin/datastore/main/namespace",
            200,
            NAMESPACE_LIST,
        );
        m.on(
            Method::Get,
            "/admin/datastore/main/groups",
            200,
            GROUPS_LIST,
        );
        m.ok(
            Method::Delete,
            "/admin/datastore/main/namespace",
            Value::Null,
        );
        let mut args = NamespaceDeleteArgs {
            datastore: "main".into(),
            ns: "hosts/freyr".into(),
            delete_groups: true,
            ..Default::default()
        };
        let Change::Plan(p) = namespace_delete(&m.client(), &args, Some(&crate::plan::admin()))
            .await
            .unwrap()
        else {
            panic!()
        };
        args.items = p.changes.iter().map(|c| c.target.clone()).collect();
        assert_eq!(
            args.items,
            vec!["delete-namespace main:hosts/freyr#g3.s36@1791000000"]
        );
        let mut grown: Value = plugin_toolkit::serde_json::from_str(GROUPS_LIST).unwrap();
        grown["data"][0]["backup-count"] = json!(13);
        m.on(
            Method::Get,
            "/admin/datastore/main/groups",
            200,
            &grown.to_string(),
        );
        args.execute = true;
        let err = namespace_delete(&m.client(), &args, Some(&admin()))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("changed or vanished since the dry run"),
            "{err}"
        );
        assert!(m.mutations().is_empty(), "{:?}", m.mutations());
    }
}
