use linuxpilot::{
    app::{AppState, router},
    config::{Config, LogFormat},
};
use std::fmt;
use tracing::{Event, Subscriber, field::Visit};
use tracing_subscriber::{
    fmt::{FmtContext, FormatEvent, FormatFields, format::Writer},
    registry::LookupSpan,
};

struct JsonFieldVisitor {
    fields: serde_json::Map<String, serde_json::Value>,
}

impl Visit for JsonFieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        self.fields.insert(
            field.name().to_string(),
            serde_json::json!(format!("{value:?}")),
        );
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.fields
            .insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), serde_json::json!(value));
    }
}

struct JsonLineFormat;

impl<S, N> FormatEvent<S, N> for JsonLineFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut visitor = JsonFieldVisitor {
            fields: serde_json::Map::new(),
        };
        event.record(&mut visitor);
        let meta = event.metadata();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut obj = serde_json::Map::new();
        obj.insert("timestamp".into(), serde_json::json!(ts));
        obj.insert("level".into(), serde_json::json!(meta.level().as_str()));
        obj.insert("target".into(), serde_json::json!(meta.target()));
        if let Some(msg) = visitor.fields.remove("message") {
            obj.insert("message".into(), msg);
        }
        if !visitor.fields.is_empty() {
            obj.insert("fields".into(), serde_json::Value::Object(visitor.fields));
        }
        let line = serde_json::Value::Object(obj).to_string();
        writeln!(writer, "{line}")
    }
}

fn init_logging(format: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "linuxpilot=info,tower_http=info".into());
    match format {
        LogFormat::Text => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .event_format(JsonLineFormat)
                .init();
        }
    }
}

async fn shutdown_signal() {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM signal handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
}

fn write_stdout_line(text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    match out
        .write_all(text.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
    {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn print_usage() {
    let _ = write_stdout_line(&format!(
        "linuxpilot {} — self-hosted Linux server administration daemon\n\n\
         Usage:\n  \
           linuxpilot [--config FILE]                                     Run the web & API server\n  \
           linuxpilot --check-config [--config FILE]                      Validate linuxpilot.toml and exit\n  \
           linuxpilot --print-openapi                                     Print the OpenAPI 3.1.0 schema JSON\n  \
           linuxpilot backup [--config FILE] --output PATH                Create a verified .lpbackup bundle\n  \
           linuxpilot restore [--config FILE] --input PATH (--verify-only | --apply)\n                                                                         Verify or restore a .lpbackup bundle\n  \
           linuxpilot --version | -V                                      Print version and exit\n  \
           linuxpilot --help | -h                                         Print this help message and exit",
        env!("CARGO_PKG_VERSION")
    ));
}

fn next_flag_value<'a>(
    args: &'a [String],
    i: usize,
    flag: &str,
    hint: &str,
) -> anyhow::Result<&'a str> {
    let val = args
        .get(i + 1)
        .map(String::as_str)
        .ok_or_else(|| anyhow::anyhow!("{flag} needs {hint}"))?;
    anyhow::ensure!(
        !val.starts_with("--"),
        "{flag} needs {hint}, got flag '{val}'"
    );
    Ok(val)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Handle --check-config regardless of whether --config precedes or follows it.
    if args.iter().any(|a| a == "--check-config")
        && !matches!(args.first().map(String::as_str), Some("backup" | "restore"))
    {
        if args.iter().any(|a| a == "--help" || a == "-h") {
            write_stdout_line("Usage: linuxpilot --check-config [--config FILE]")?;
            return Ok(());
        }
        let mut config_file: Option<std::path::PathBuf> = None;
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--check-config" => i += 1,
                "--config" => {
                    let path = next_flag_value(&args, i, "--config", "a file")?;
                    anyhow::ensure!(config_file.is_none(), "--config specified more than once");
                    config_file = Some(path.into());
                    i += 2;
                }
                other => anyhow::bail!(
                    "Unknown argument '{other}'. Usage: linuxpilot --check-config [--config FILE]"
                ),
            }
        }
        let cfg = match &config_file {
            Some(p) => Config::load_file(p)?,
            None => Config::default(),
        };
        println!(
            "Configuration OK: bind={} public_origin={} trusted_proxies={} log_format={}",
            cfg.bind,
            cfg.public_origin,
            cfg.trusted_proxies.len(),
            cfg.log_format.as_str()
        );
        return Ok(());
    }
    match args.first().map(String::as_str) {
        Some("--help" | "-h") => {
            print_usage();
            return Ok(());
        }
        Some("--version" | "-V") => {
            write_stdout_line(&format!("linuxpilot {}", env!("CARGO_PKG_VERSION")))?;
            return Ok(());
        }
        Some("--print-openapi") => {
            let doc = serde_json::to_string_pretty(&linuxpilot::modules::openapi::document())?;
            write_stdout_line(&doc)?;
            return Ok(());
        }
        Some("backup") => {
            if args.iter().skip(1).any(|a| a == "--help" || a == "-h") {
                write_stdout_line(
                    "Usage: linuxpilot backup [--config FILE] --output PATH\n\n\
                     Creates a mode-0600, SHA-256-checksummed .lpbackup bundle via online SQLite VACUUM INTO.",
                )?;
                return Ok(());
            }
            unsafe {
                libc::umask(0o077);
            }
            let mut config_file: Option<std::path::PathBuf> = None;
            let mut output: Option<std::path::PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--config" => {
                        let p = next_flag_value(&args, i, "--config", "a file")?;
                        config_file = Some(p.into());
                        i += 2;
                    }
                    "--output" => {
                        let p = next_flag_value(&args, i, "--output", "a file path")?;
                        output = Some(p.into());
                        i += 2;
                    }
                    other => anyhow::bail!(
                        "Unknown argument '{other}'. Usage: linuxpilot backup [--config FILE] --output PATH"
                    ),
                }
            }
            let output = output.ok_or_else(|| {
                anyhow::anyhow!("Usage: linuxpilot backup [--config FILE] --output PATH")
            })?;
            let cfg = match &config_file {
                Some(p) => Config::load_file(p)?,
                None => Config::default(),
            };
            let report =
                linuxpilot::backup::create_backup(&cfg, config_file.as_deref(), &output).await?;
            println!(
                "Backup created: {} (version={}, schema={}, db_bytes={}, audit_chain_valid={})",
                report.output.display(),
                report.manifest.linuxpilot_version,
                report.manifest.schema_version,
                report.manifest.db_size,
                report.manifest.audit_chain_valid
            );
            eprintln!(
                "Note: This backup contains session digests, TOTP secrets, and audit history. Keep it encrypted and restricted to administrators (mode 0600)."
            );
            return Ok(());
        }
        Some("restore") => {
            if args.iter().skip(1).any(|a| a == "--help" || a == "-h") {
                write_stdout_line(
                    "Usage: linuxpilot restore [--config FILE] --input PATH (--verify-only | --apply)\n\n\
                     Verifies SHA-256 checksums, schema compatibility, and the audit hash chain.\n\
                     Stop linuxpilot.service before running --apply.",
                )?;
                return Ok(());
            }
            unsafe {
                libc::umask(0o077);
            }
            unsafe {
                libc::umask(0o077);
            }
            let mut config_file: Option<std::path::PathBuf> = None;
            let mut input: Option<std::path::PathBuf> = None;
            let mut verify_only = false;
            let mut apply = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--config" => {
                        let p = next_flag_value(&args, i, "--config", "a file")?;
                        config_file = Some(p.into());
                        i += 2;
                    }
                    "--input" => {
                        let p = next_flag_value(&args, i, "--input", "a backup file path")?;
                        input = Some(p.into());
                        i += 2;
                    }
                    "--verify-only" => {
                        verify_only = true;
                        i += 1;
                    }
                    "--apply" => {
                        apply = true;
                        i += 1;
                    }
                    other => anyhow::bail!(
                        "Unknown argument '{other}'. Usage: linuxpilot restore [--config FILE] --input PATH (--verify-only | --apply)"
                    ),
                }
            }
            anyhow::ensure!(
                verify_only ^ apply,
                "Specify exactly one of --verify-only or --apply"
            );
            let input = input.ok_or_else(|| {
                anyhow::anyhow!(
                    "Usage: linuxpilot restore [--config FILE] --input PATH (--verify-only | --apply)"
                )
            })?;
            let cfg = match &config_file {
                Some(p) => Config::load_file(p)?,
                None => Config::default(),
            };
            let report = linuxpilot::backup::restore_backup(&cfg, &input, apply).await?;
            if report.applied {
                println!(
                    "Backup restored to {} (version={}, schema={}, sessions_revoked={}, audit_entries={})",
                    cfg.data_dir.join("linuxpilot.db").display(),
                    report.manifest.linuxpilot_version,
                    report.manifest.schema_version,
                    report.sessions_revoked,
                    report.audit.total_entries
                );
            } else {
                println!(
                    "Backup verified OK (version={}, schema={}, db_bytes={}, audit_valid={}, audit_entries={})",
                    report.manifest.linuxpilot_version,
                    report.manifest.schema_version,
                    report.manifest.db_size,
                    report.audit.valid,
                    report.audit.total_entries
                );
            }
            return Ok(());
        }
        _ => {}
    }

    // Neither filesystem initialization nor the HTTP listener may run as root.
    anyhow::ensure!(
        unsafe { libc::geteuid() } != 0,
        "The API must run as an unprivileged user"
    );
    unsafe {
        libc::umask(0o077);
    }
    let config = Config::load()?;
    init_logging(config.log_format);
    let _data_lock = linuxpilot::backup::DataDirLock::try_acquire(&config.data_dir)?;
    let bind = config.bind;
    let state = AppState::initialize(config).await?;
    let db_for_shutdown = state.db.clone();
    linuxpilot::modules::monitoring::start(state.clone());
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(
        %bind,
        helper = %state.config.helper_socket.display(),
        trusted_proxies = state.config.trusted_proxies.len(),
        "LinuxPilot listening; sign in with a Linux account"
    );
    let _ = linuxpilot_shared::notify::sd_notify("READY=1");
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        shutdown_signal().await;
        let _ = linuxpilot_shared::notify::sd_notify("STOPPING=1");
        tracing::info!("LinuxPilot shutting down gracefully");
    })
    .await?;
    // Flush SQLite WAL frames cleanly before exit.
    let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&db_for_shutdown)
        .await;
    db_for_shutdown.close().await;
    Ok(())
}
