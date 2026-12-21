use std::time::Duration;

use clap::Parser;

use tls_pqc_audit::cli::{CliArgs, parse_target};
use tls_pqc_audit::probe;
use tls_pqc_audit::report::{ScanReport, print_json, print_table};

#[tokio::main]
async fn main() {
    let args = CliArgs::parse();
    let timeout_dur = Duration::from_secs(args.timeout_secs.max(1));
    let cfg = tls_pqc_audit::transport_audit::ScanConcurrencyConfig::clamped(args.concurrency, 2);
    let targets: Vec<_> = args
        .targets
        .into_iter()
        .map(|raw| parse_target(&raw, args.default_port))
        .collect();
    let reports = tls_pqc_audit::transport_audit::run_bounded_targets(targets, cfg, move |target| async move {
        let (modern, legacy) = tokio::join!(
            probe::probe_modern(&target.host, target.port, timeout_dur),
            probe::probe_legacy(&target.host, target.port, timeout_dur),
        );
        let cert_audit = probe::audit_cert_chain(&target.host, &modern.cert_chain_der);
        let dns = probe::dns::resolve_target(&target.host, target.port, timeout_dur).await.ok();
        let transport_audit = Some(tls_pqc_audit::transport_audit::TransportAudit::from_probe_results(
            &modern,
            Some(&legacy),
            None,
            None,
        ));
        let grade_report = tls_pqc_audit::report::grade::evaluate_grade_with_transport(
            &modern,
            &legacy,
            &cert_audit,
            transport_audit.as_ref(),
        );
        ScanReport {
            host: target.host,
            port: target.port,
            modern,
            legacy,
            cert_audit,
            grade_report,
            dns,
            transport_audit,
        }
    })
    .await;

    if args.json {
        print_json(&reports);
    } else {
        print_table(&reports);
    }
}
