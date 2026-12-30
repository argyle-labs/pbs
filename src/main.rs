plugin_toolkit::instrument::bootstrap!();
use pbs::diagnostics::PbsDiagnostics;
use pbs::PbsBackend;
use plugin_toolkit::plugin::Plugin;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    Plugin::named("pbs")
        .service(PbsBackend::new(pbs::PROVIDER))
        .diagnostics(PbsDiagnostics)
        .backend(
            pbs::config_backup::backend_def(),
            Box::new(pbs::config_backup::dispatcher),
        )
        .serve()
}
