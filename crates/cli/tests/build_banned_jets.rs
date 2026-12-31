use std::fs;
use std::process::{Command, Output};

use tempfile::TempDir;

fn project(source: &str) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("Simplex.toml"), "").unwrap();
    fs::create_dir(dir.path().join("simf")).unwrap();
    fs::write(dir.path().join("simf/contract.simf"), source).unwrap();
    dir
}

fn build(dir: &TempDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_simplex"))
        .current_dir(dir.path())
        .arg("build")
        .args(args)
        .output()
        .unwrap()
}

fn assert_rejected(dir: &TempDir, jets: &[&str]) {
    let output = build(dir, &[]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{output:?}");
    assert!(error.contains("contract.simf"), "{error}");
    assert!(error.contains("seqc lint --project ."), "{error}");
    for jet in jets {
        assert_eq!(error.matches(jet).count(), 1, "{error}");
    }
}

const LBTC: &str = "fn main() { assert!(jet::eq_256(jet::lbtc_asset(), jet::lbtc_asset())); }";

#[test]
fn rejects_lbtc_asset_before_writing_artifacts() {
    let dir = project(LBTC);
    assert_rejected(&dir, &["lbtc_asset"]);
    assert!(!dir.path().join("src/artifacts").exists());
}

#[test]
fn rejects_later_contract_before_writing_any_artifacts() {
    let dir = project("fn main() { assert!(true); }");
    let simf = dir.path().join("simf");
    fs::rename(simf.join("contract.simf"), simf.join("a_clean.simf")).unwrap();
    fs::write(simf.join("z_banned.simf"), LBTC).unwrap();

    let output = build(&dir, &[]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{output:?}");
    assert!(error.contains("z_banned.simf"), "{error}");
    assert!(error.contains("lbtc_asset"), "{error}");
    assert!(!dir.path().join("src/artifacts").exists());
}

#[test]
fn reports_each_relative_timelock_jet_once_across_branches() {
    let dir = project(
        "fn main() {
            match param::BLOCKS {
                true => jet::broken_do_not_use_check_lock_distance(jet::broken_do_not_use_tx_lock_distance()),
                false => jet::broken_do_not_use_check_lock_duration(jet::broken_do_not_use_tx_lock_duration()),
            }
        }",
    );
    assert_rejected(
        &dir,
        &[
            "broken_do_not_use_check_lock_distance",
            "broken_do_not_use_check_lock_duration",
            "broken_do_not_use_tx_lock_distance",
            "broken_do_not_use_tx_lock_duration",
        ],
    );
}

#[test]
fn rejects_jet_used_only_in_a_dependency() {
    let dir = project("use vendor::locks::wait_blocks; fn main() { wait_blocks(10); }");
    fs::write(
        dir.path().join("Simplex.toml"),
        "[dependencies]\nvendor = { path = \"vendor\" }\n",
    )
    .unwrap();
    fs::create_dir_all(dir.path().join("vendor/simf")).unwrap();
    fs::write(dir.path().join("vendor/Simplex.toml"), "").unwrap();
    fs::write(
        dir.path().join("vendor/simf/locks.simf"),
        "pub fn wait_blocks(n: u16) { jet::broken_do_not_use_check_lock_distance(n); }",
    )
    .unwrap();
    assert_rejected(&dir, &["broken_do_not_use_check_lock_distance"]);
}

#[test]
fn accepts_a_relative_lock_on_the_current_input() {
    let dir = project(
        "fn main() {
            // Avoid jet::broken_do_not_use_check_lock_distance().
            assert!(jet::le_32(2, jet::version()));
            let blocks: u16 = unwrap_left::<u16>(unwrap(jet::parse_sequence(jet::current_sequence())));
            assert!(jet::le_16(param::WAIT, blocks));
        }",
    );
    let output = build(&dir, &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(dir.path().join("src/artifacts/contract.rs").is_file());
}

#[test]
fn explicit_opt_out_only_applies_to_one_build() {
    let dir = project(LBTC);
    let output = build(&dir, &["--allow-banned-jets"]);
    assert!(output.status.success(), "{output:?}");
    assert!(dir.path().join("src/artifacts/metadata.json").is_file());
    assert_rejected(&dir, &["lbtc_asset"]);
}
