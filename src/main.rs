plugin_toolkit::instrument::bootstrap!();
use plugin_toolkit::plugin::PluginServer;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    pbs::link_anchor();
    PluginServer::named(pbs::PROVIDER, plugin_toolkit::plugin_version!())
        .tools(["pbs."])
        .instance_config::<pbs::instance::PbsInstance>()
        .service(pbs::PbsBackend::new(pbs::PROVIDER))
        .task(pbs::task::PbsTasks)
        .schedule(pbs::schedule::PbsSchedules)
        .diagnostics(pbs::health::PbsDiagnostics)
        .account(pbs::enroll::PbsAccounts)
        .backend(
            pbs::config_backup::backend_def(),
            Box::new(pbs::config_backup::dispatcher),
        )
        .serve()
}
