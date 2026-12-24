// Copyright (c) 2026 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//
mod initdata;

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use slog::{info, o, warn, Drain, Logger};

use crate::initdata::{locate_device, read_initdata};
use kata_types::initdata::InitData;

const DEV_DIR: &str = "/dev";
const MEASURED_CFG_DIR: &str = "/run/measured-cfg";

#[derive(Debug)]
struct InitDataProcessor {
    dev_path: PathBuf,
    config_path: PathBuf,
    logger: Logger,
}

impl InitDataProcessor {
    pub fn new(logger: Logger) -> Self {
        Self {
            dev_path: PathBuf::from(DEV_DIR),
            config_path: PathBuf::from(MEASURED_CFG_DIR),
            logger,
        }
    }

    pub fn with_config_path(mut self, dir: impl Into<PathBuf>) -> Self {
        self.config_path = dir.into();
        self
    }

    pub fn with_dev_path(mut self, dir: impl Into<PathBuf>) -> Self {
        self.dev_path = dir.into();
        self
    }

    /// Writes configurations.
    fn write_config_files(&self, raw_initdata: &[u8], initdata: &InitData) -> Result<()> {
        info!(
            self.logger,
            "Writing configuration files to: {:?}", self.config_path
        );

        // Validate names before creating any files. The destination files
        // do not exist yet, so canonicalizing their paths would fail.
        for key in initdata.data().keys() {
            anyhow::ensure!(
                Path::new(key).file_name() == Some(std::ffi::OsStr::new(key))
                    && key != "initdata.toml",
                "invalid config key {key:?}"
            );
        }

        std::fs::create_dir_all(&self.config_path)?;
        let initdata_file = self.config_path.join("initdata.toml");

        self.write_file(&initdata_file, raw_initdata)
            .context(format!("Failed to write initdata file {:?}", initdata_file))?;

        let mut written_files = 1;

        // Write each configuration item.
        for (key, value) in initdata.data() {
            let file_path = self.config_path.join(key);

            self.write_file(&file_path, value.as_bytes())
                .context(format!("Failed to write config file for key: {}", key))?;

            written_files += 1;
        }

        info!(
            self.logger,
            "Successfully wrote {} configuration files", written_files
        );
        Ok(())
    }

    fn write_file(&self, path: &Path, content: &[u8]) -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o400)
            .open(path)
            .context(format!("Failed to open file: {:?}", path))?;

        file.write_all(content)
            .context(format!("Failed to write content to: {:?}", path))?;

        file.sync_all()
            .context(format!("Failed to sync file: {:?}", path))?;

        Ok(())
    }

    fn run_validator(&self, validator: &Path, content: &[u8]) -> Result<()> {
        match std::fs::symlink_metadata(validator) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!(self.logger, "initdata-validator missing, skipping external validation";
                    "path" => ?validator);
                return Ok(());
            }
            result => {
                result.context("inspect initdata-validator")?;
            }
        }

        let mut child = std::process::Command::new(validator)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .context("start initdata-validator")?;
        let sent = child
            .stdin
            .take()
            .context("validator stdin")?
            .write_all(content);
        let status = child.wait()?;
        anyhow::ensure!(status.success(), "initdata-validator failed: {status}");
        sent.context("send initdata to validator")?;
        info!(self.logger, "initdata-validator succeeded");
        Ok(())
    }

    /// The complete workflow for processing initdata.
    pub fn process(&self) -> Result<()> {
        info!(self.logger, "Starting initdata processing");

        // 1. Locate and parse initdata.
        let initdata_device_opt = locate_device(&self.dev_path, &self.logger)?;
        let initdata_device = match initdata_device_opt {
            Some(device) => device,
            None => {
                info!(self.logger, "No initdata device, nothing to process");
                return Ok(());
            }
        };
        info!(
            self.logger,
            "Reading initdata from device: {:?}", initdata_device
        );
        let initdata_content =
            read_initdata(&initdata_device).context("Failed to read initdata")?;

        let initdata: InitData =
            toml::from_slice(&initdata_content).context("parse initdata failed")?;

        info!(
            self.logger,
            "Successfully parsed initdata with {} entries",
            initdata.data().len()
        );

        // 2. Validate initdata structurally.
        initdata
            .validate()
            .context("structural initdata validation failed")?;

        self.run_validator(
            Path::new("/run/kata-extensions/coco/usr/local/bin/initdata-validator"),
            &initdata_content,
        )?;

        // 4. Write config files.
        self.write_config_files(&initdata_content, &initdata)?;

        info!(self.logger, "Initdata processing completed successfully");
        Ok(())
    }
}

fn create_logger() -> Logger {
    let decorator = slog_term::TermDecorator::new().build();
    let drain = slog_term::FullFormat::new(decorator).build().fuse();
    let drain = slog_async::Async::new(drain).build().fuse();
    slog::Logger::root(drain, o!())
}

fn main() -> Result<()> {
    let logger = create_logger();

    // Parse command line arguments.
    let args: Vec<String> = std::env::args().collect();
    let mut processor = InitDataProcessor::new(logger);

    // Simple command line argument parsing.
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config-path" => {
                if i + 1 < args.len() {
                    processor = processor.with_config_path(&args[i + 1]);
                    i += 2;
                } else {
                    return Err(anyhow::anyhow!("--config-path requires a path argument"));
                }
            }
            "--dev-path" => {
                if i + 1 < args.len() {
                    processor = processor.with_dev_path(&args[i + 1]);
                    i += 2;
                } else {
                    return Err(anyhow::anyhow!("--dev-path requires a path argument"));
                }
            }
            _ => return Err(anyhow::anyhow!("Unknown argument: {}", args[i])),
        }
    }

    // Execute the processing.
    processor.process().context("Initdata processing failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_missing_validator_is_optional() -> Result<()> {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir()?;
        let processor = InitDataProcessor::new(Logger::root(slog::Discard, o!()));
        let path = tmp.path().join("validator");
        processor.run_validator(&path, b"raw")?;
        std::fs::write(&path, b"not executable")?;
        assert!(processor.run_validator(&path, b"raw").is_err());
        symlink("missing", tmp.path().join("broken"))?;
        assert!(processor
            .run_validator(&tmp.path().join("broken"), b"raw")
            .is_err());
        assert!(processor
            .run_validator(Path::new("/bin/false"), b"")
            .is_err());
        Ok(())
    }

    #[test]
    fn publish_only_valid_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dest = tmp.path().join("configs");
        let processor =
            InitDataProcessor::new(Logger::root(slog::Discard, o!())).with_config_path(&dest);
        for key in ["../escape", "/outside", "initdata.toml", ".", "a/b"] {
            let mut data = InitData::new("sha384", "0.1.0");
            data.insert_data(key, "invalid");
            assert!(processor.write_config_files(b"raw", &data).is_err());
            assert!(!dest.exists());
        }
        let mut data = InitData::new("sha384", "0.1.0");
        data.insert_data("aa.toml", "value");
        processor.write_config_files(b"raw", &data)?;
        assert_eq!(std::fs::read(dest.join("aa.toml"))?, b"value");
        assert_eq!(std::fs::read(dest.join("initdata.toml"))?, b"raw");
        Ok(())
    }
}
