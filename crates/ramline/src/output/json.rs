//! JSON report writer.

use std::{
    fs::File,
    io::{BufWriter, Write as _},
    path::Path,
};

use anyhow::{Context as _, Result};

use crate::model::Report;

pub fn write_json(report: &Report, path: &Path) -> Result<()> {
    let file = File::create(path)
        .with_context(|| format!("failed to write JSON report to `{}`", path.display()))?;
    let mut writer = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, report)
        .with_context(|| format!("failed to serialize report for `{}`", path.display()))?;
    writer
        .flush()
        .with_context(|| format!("failed to write JSON report to `{}`", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Outcome, Summary};

    #[test]
    fn writes_pretty_json_report() {
        let report = Report {
            command: vec!["true".to_owned()],
            root_pid: 42,
            processes: Vec::new(),
            totals: Vec::new(),
            outcome: Outcome::Exited { code: Some(0) },
            summary: Summary {
                peak_total_rss_bytes: 0,
                peak_total_private_bytes: 0,
                duration_ms: 12,
                job_peak_memory_bytes: None,
            },
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.json");
        write_json(&report, &path).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains("\n  \"root_pid\": 42,"));
        let parsed: Report = serde_json::from_str(&written).unwrap();
        assert_eq!(parsed, report);
    }
}
