use std::process::Command;
use tele2drive_core::AppConfig;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tele2drive")
}

fn write_isolated_config(dir: &std::path::Path) -> std::path::PathBuf {
    let cfg = AppConfig::with_base_dir(dir);
    let path = dir.join("config.toml");
    cfg.save_to(&path).expect("save isolated config");
    path
}

#[test]
fn cli_init_and_status_use_isolated_config() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_isolated_config(dir.path());

    let init = Command::new(bin())
        .args(["--config", cfg_path.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let status = Command::new(bin())
        .args(["--config", cfg_path.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "status stderr: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(
        json["data_dir"],
        dir.path().join("data").display().to_string()
    );
    assert_eq!(json["file_count"], 0);
    assert_eq!(json["encryption_configured"], false);
    assert!(dir.path().join("data").join("metadata.db").exists());
}

#[test]
fn cli_cache_stats_and_clear() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_isolated_config(dir.path());

    let stats = Command::new(bin())
        .args(["--config", cfg_path.to_str().unwrap(), "cache", "stats"])
        .output()
        .unwrap();
    assert!(stats.status.success());
    let json: serde_json::Value = serde_json::from_slice(&stats.stdout).unwrap();
    assert_eq!(json["entries"], 0);

    let clear = Command::new(bin())
        .args(["--config", cfg_path.to_str().unwrap(), "cache", "clear"])
        .output()
        .unwrap();
    assert!(clear.status.success());
    assert!(String::from_utf8_lossy(&clear.stdout).contains("Cleared cache"));
}

#[test]
fn cli_rejects_non_loopback_api_bind_config() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_isolated_config(dir.path());
    let raw = std::fs::read_to_string(&cfg_path).unwrap();
    std::fs::write(&cfg_path, raw.replace("127.0.0.1", "0.0.0.0")).unwrap();

    let out = Command::new(bin())
        .args(["--config", cfg_path.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("loopback"), "unexpected stderr: {stderr}");
}

#[test]
fn cli_ls_without_account_returns_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = write_isolated_config(dir.path());

    let out = Command::new(bin())
        .args(["--config", cfg_path.to_str().unwrap(), "ls", "/"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("auth login") || stderr.contains("no active Telegram account"),
        "unexpected stderr: {stderr}"
    );
}
