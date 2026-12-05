use std::fmt;

use anyhow::Result;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::field::Visit;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime, UtcTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

use crate::config::{LogFormat, LoggingSection};

const ORANGE: &str = "\x1b[38;2;240;90;36m";
const ORANGE_DARK: &str = "\x1b[38;2;217;36;0m";
const GRAY: &str = "\x1b[38;2;120;120;120m";
const RESET: &str = "\x1b[0m";
const DEFAULT: &str = "";

pub fn init(config: &LoggingSection, level_override: Option<&str>) -> Result<()> {
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    type BoxedLayer = Box<dyn Layer<tracing_subscriber::Registry> + Send + Sync>;
    let mut layers: Vec<BoxedLayer> = Vec::new();

    let stdout = tracing_subscriber::fmt::layer()
        .with_target(true)
        .with_timer(UtcTime::rfc_3339());
    let filter = build_env_filter(config, level_override)?;
    layers.push(match config.format {
        LogFormat::Pretty => stdout
            .event_format(SkyportPrettyFormatter)
            .with_filter(filter)
            .boxed(),
        LogFormat::Json => stdout.json().with_filter(filter).boxed(),
    });

    if let Some(writer) = RotatingFile::open(config)? {
        let file = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_target(true)
            .with_timer(UtcTime::rfc_3339())
            .with_writer(writer);
        let filter = build_env_filter(config, level_override)?;
        layers.push(match config.format {
            LogFormat::Pretty => file.with_filter(filter).boxed(),
            LogFormat::Json => file.json().with_filter(filter).boxed(),
        });
    }

    tracing_subscriber::registry()
        .with(layers)
        .try_init()
        .map_err(anyhow::Error::msg)?;

    Ok(())
}

/// A log file rotated by size: once a write would take it past `max_bytes`
/// it becomes `<file>.1` (older ones shift up, the oldest past `keep` is
/// dropped) and a fresh file is started.
#[derive(Clone)]
pub struct RotatingFile {
    inner: std::sync::Arc<std::sync::Mutex<RotatingState>>,
}

struct RotatingState {
    path: std::path::PathBuf,
    file: std::fs::File,
    size: u64,
    max_bytes: u64,
    keep: u32,
}

impl RotatingFile {
    /// The writer for `config.file`, or `None` when file logging is off.
    pub fn open(config: &LoggingSection) -> Result<Option<Self>> {
        let path = config.file.trim();
        if path.is_empty() {
            return Ok(None);
        }
        Self::create(
            std::path::PathBuf::from(path),
            config.file_max_mib.max(1).saturating_mul(1024 * 1024),
            config.file_keep,
        )
        .map(Some)
    }

    fn create(path: std::path::PathBuf, max_bytes: u64, keep: u32) -> Result<Self> {
        use anyhow::Context;

        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let file = open_log(&path).with_context(|| format!("failed to open {}", path.display()))?;
        let size = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);

        Ok(Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(RotatingState {
                path,
                file,
                size,
                max_bytes,
                keep,
            })),
        })
    }
}

fn open_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o640);
    options.open(path)
}

impl RotatingState {
    fn rotated(&self, index: u32) -> std::path::PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(format!(".{index}"));
        name.into()
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        if self.keep == 0 {
            self.file.set_len(0)?;
        } else {
            let _ = std::fs::remove_file(self.rotated(self.keep));
            for index in (1..self.keep).rev() {
                let _ = std::fs::rename(self.rotated(index), self.rotated(index + 1));
            }
            std::fs::rename(&self.path, self.rotated(1))?;
            self.file = open_log(&self.path)?;
        }
        self.size = 0;
        Ok(())
    }
}

impl std::io::Write for RotatingFile {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.size > 0 && state.size + buffer.len() as u64 > state.max_bytes {
            // A failed rotation keeps appending rather than losing the line.
            let _ = state.rotate();
        }
        state.file.write_all(buffer)?;
        state.size += buffer.len() as u64;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .file
            .flush()
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for RotatingFile {
    type Writer = RotatingFile;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

#[derive(Default)]
struct SkyportPrettyFormatter;

impl<S, N> FormatEvent<S, N> for SkyportPrettyFormatter
where
    S: Subscriber + for<'span> LookupSpan<'span>,
    N: for<'writer> FormatFields<'writer> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let metadata = event.metadata();
        let level = *metadata.level();

        write!(writer, "{GRAY}")?;
        UtcTime::rfc_3339().format_time(&mut writer)?;
        write!(writer, "{RESET} ")?;
        write!(
            writer,
            "{}{:<5}{RESET} ",
            level_color(level),
            level_label(level)
        )?;
        write!(writer, "{GRAY}{}{RESET}", metadata.target())?;

        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);

        if let Some(message) = visitor.message.take() {
            write!(writer, " {}{message}{RESET}", message_color(level))?;
        }

        if !visitor.fields.is_empty() {
            write!(writer, " {GRAY}")?;
            write!(writer, "{}", visitor.fields.join(" "))?;
            write!(writer, "{RESET}")?;
        }

        for span in ctx
            .event_scope()
            .into_iter()
            .flat_map(|scope| scope.from_root())
        {
            write!(writer, " {GRAY}span={}{RESET}", span.name())?;
        }

        writeln!(writer)
    }
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        let rendered = format!("{:?}", value);

        if field.name() == "message" {
            self.message = Some(trim_debug_quotes(&rendered).to_string());
            return;
        }

        self.fields.push(format!("{}={}", field.name(), rendered));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
            return;
        }

        self.fields.push(format!("{}={}", field.name(), value));
    }
}

fn level_color(level: Level) -> &'static str {
    match level {
        Level::ERROR => ORANGE_DARK,
        Level::WARN => ORANGE,
        Level::INFO => DEFAULT,
        Level::DEBUG => GRAY,
        Level::TRACE => GRAY,
    }
}

fn message_color(level: Level) -> &'static str {
    match level {
        Level::ERROR => ORANGE_DARK,
        Level::WARN => ORANGE,
        Level::INFO => DEFAULT,
        Level::DEBUG => DEFAULT,
        Level::TRACE => DEFAULT,
    }
}

fn level_label(level: Level) -> &'static str {
    match level {
        Level::ERROR => "ERROR",
        Level::WARN => "WARN",
        Level::INFO => "INFO",
        Level::DEBUG => "DEBUG",
        Level::TRACE => "TRACE",
    }
}

fn build_env_filter(config: &LoggingSection, level_override: Option<&str>) -> Result<EnvFilter> {
    if let Some(level_override) = level_override {
        return EnvFilter::try_new(level_override).map_err(anyhow::Error::msg);
    }

    EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(config.level.as_str()))
        .map_err(anyhow::Error::msg)
}

fn trim_debug_quotes(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|trimmed| trimmed.strip_suffix('"'))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_logs_use_default_colors() {
        assert_eq!(level_color(Level::INFO), DEFAULT);
        assert_eq!(message_color(Level::INFO), DEFAULT);
    }

    #[test]
    fn warning_logs_keep_orange_colors() {
        assert_eq!(level_color(Level::WARN), ORANGE);
        assert_eq!(message_color(Level::WARN), ORANGE);
    }

    #[test]
    fn trims_message_debug_quotes() {
        assert_eq!(trim_debug_quotes("\"daemon starting\""), "daemon starting");
        assert_eq!(trim_debug_quotes("plain"), "plain");
    }

    #[test]
    fn debug_override_wins_over_config_level() {
        let config = LoggingSection {
            level: "info".to_string(),
            format: LogFormat::Pretty,
            file: String::new(),
            file_max_mib: 20,
            file_keep: 5,
        };

        let filter = build_env_filter(&config, Some("debug")).unwrap();

        assert_eq!(filter.to_string(), "debug");
    }

    /// A `MakeWriter` collecting everything written into a shared buffer.
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Captured;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture(log: impl FnOnce()) -> Vec<String> {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(Level::TRACE)
            .with_writer(captured.clone())
            .event_format(SkyportPrettyFormatter)
            .finish();
        tracing::subscriber::with_default(subscriber, log);
        let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        output.lines().map(str::to_string).collect()
    }

    #[test]
    fn pretty_lines_show_time_level_target_message_fields_and_spans() {
        let lines = capture(|| {
            let span = tracing::info_span!("reconcile");
            let _entered = span.enter();
            tracing::warn!(server_id = 5, name = "lobby", "server stalled");
        });

        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        let (time, rest) = line.strip_prefix(GRAY).unwrap().split_once(RESET).unwrap();
        assert!(time.ends_with('Z') && time.contains('T'), "{time}");
        assert_eq!(
            rest,
            format!(
                " {ORANGE}WARN {RESET} {GRAY}skyportd::logging::tests{RESET} {ORANGE}server stalled{RESET} {GRAY}server_id=5 name=lobby{RESET} {GRAY}span=reconcile{RESET}"
            )
        );
    }

    #[test]
    fn every_level_has_its_label_and_colors() {
        let lines = capture(|| {
            tracing::error!("e");
            tracing::warn!("w");
            tracing::info!("i");
            tracing::debug!("d");
            tracing::trace!("t");
        });

        let expected = [
            (ORANGE_DARK, "ERROR", ORANGE_DARK, "e"),
            (ORANGE, "WARN ", ORANGE, "w"),
            (DEFAULT, "INFO ", DEFAULT, "i"),
            (GRAY, "DEBUG", DEFAULT, "d"),
            (GRAY, "TRACE", DEFAULT, "t"),
        ];
        assert_eq!(lines.len(), expected.len());
        for (line, (level_color, label, message_color, message)) in lines.iter().zip(expected) {
            assert!(
                line.contains(&format!(
                    "{level_color}{label}{RESET} {GRAY}skyportd::logging::tests{RESET} {message_color}{message}{RESET}"
                )),
                "{line:?}"
            );
            assert!(line.ends_with(&format!("{message}{RESET}")), "{line:?}");
        }
    }

    #[test]
    fn events_without_a_message_only_show_fields() {
        let lines = capture(|| {
            tracing::info!(flag = true, label = ?"quoted");
        });

        assert!(
            lines[0].ends_with(&format!(
                "{GRAY}skyportd::logging::tests{RESET} {GRAY}flag=true label=\"quoted\"{RESET}"
            )),
            "{:?}",
            lines[0]
        );
    }

    #[test]
    fn formatted_and_string_messages_render_plainly() {
        let lines = capture(|| {
            let text = "formatted";
            tracing::info!("{text} message");
            tracing::info!(message = "explicit");
        });
        assert!(
            lines[0].ends_with(&format!("{DEFAULT}formatted message{RESET}")),
            "{:?}",
            lines[0]
        );
        assert!(
            lines[1].ends_with(&format!("{DEFAULT}explicit{RESET}")),
            "{:?}",
            lines[1]
        );
    }

    #[test]
    fn env_filters_come_from_the_override_or_the_config() {
        let config = |level: &str| LoggingSection {
            level: level.to_string(),
            format: LogFormat::Json,
            file: String::new(),
            file_max_mib: 20,
            file_keep: 5,
        };

        assert!(build_env_filter(&config("info"), Some("[[[")).is_err());
        if std::env::var_os("RUST_LOG").is_none() {
            assert_eq!(
                build_env_filter(&config("warn"), None).unwrap().to_string(),
                "warn"
            );
            assert_eq!(
                build_env_filter(&config("skyportd=debug"), None)
                    .unwrap()
                    .to_string(),
                "skyportd=debug"
            );
            assert!(build_env_filter(&config("[[["), None).is_err());
        }
    }

    #[test]
    fn log_files_rotate_by_size_and_keep_a_bounded_history() {
        use std::io::Write;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("logs/skyportd.log");
        let mut writer = RotatingFile::create(path.clone(), 10, 2).unwrap();
        for line in ["aaaaaaa\n", "bbbbbbb\n", "ccccccc\n", "ddddddd\n"] {
            writer.write_all(line.as_bytes()).unwrap();
        }
        let read = |suffix: &str| {
            std::fs::read_to_string(format!("{}{suffix}", path.display())).unwrap_or_default()
        };
        assert_eq!(read(""), "ddddddd\n");
        assert_eq!(read(".1"), "ccccccc\n");
        assert_eq!(read(".2"), "bbbbbbb\n");
        assert!(!std::path::Path::new(&format!("{}.3", path.display())).exists());

        // Reopening appends and counts what is already there.
        let mut reopened = RotatingFile::create(path.clone(), 10, 2).unwrap();
        reopened.write_all(b"e\n").unwrap();
        assert_eq!(read(""), "ddddddd\ne\n");
        reopened.write_all(b"ffff\n").unwrap();
        assert_eq!(read(""), "ffff\n");
        assert_eq!(read(".1"), "ddddddd\ne\n");

        // keep = 0 truncates in place.
        let mut single = RotatingFile::create(directory.path().join("one.log"), 4, 0).unwrap();
        single.write_all(b"abc\n").unwrap();
        single.write_all(b"xyz\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(directory.path().join("one.log")).unwrap(),
            "xyz\n"
        );

        let off = LoggingSection {
            level: "info".to_string(),
            format: LogFormat::Json,
            file: " ".to_string(),
            file_max_mib: 1,
            file_keep: 1,
        };
        assert!(RotatingFile::open(&off).unwrap().is_none());
    }
}
