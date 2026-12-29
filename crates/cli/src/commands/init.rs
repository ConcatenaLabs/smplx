use std::{fs, fs::OpenOptions, io::Write, path::Path};

use crate::commands::error::CommandError;
use crate::commands::error::InitError;
use crate::config::INIT_CONFIG;

pub const SIMPLEX_CRATE_NAME: &str = "smplx-std";
pub const SIMPLEX_REPO_URL: &str = "https://github.com/ConcatenaLabs/smplx";
pub const SWK_REPO_URL: &str = "https://github.com/ConcatenaLabs/SWK";
pub const SWK_ELEMENTS_REV: &str = "fec7b47c2d32d422b918ea61d30a3988cf643771";

pub struct Init;

impl Init {
    /// Initializes a new Simplex project at the specified configuration path.
    ///
    /// This method generates the necessary project files and directories (including
    /// `Cargo.toml`, source files, test templates, and configuration files) in place.
    ///
    /// # Errors
    /// Returns a `CommandError` if creating directories or writing project files fails.
    pub fn run(smplx_conf_path: impl AsRef<Path>) -> Result<(), CommandError> {
        Self::generate_lib_inplace(&smplx_conf_path)?;

        Self::fill_simplex_toml(smplx_conf_path)?;

        Ok(())
    }

    fn fill_simplex_toml(config_path: impl AsRef<Path>) -> Result<(), InitError> {
        let path_to_write = config_path.as_ref();
        Self::write_to_file(path_to_write, INIT_CONFIG)?;

        println!("Config written to: '{}'", path_to_write.display());

        Ok(())
    }

    fn generate_lib_inplace(config_path: impl AsRef<Path>) -> Result<(), InitError> {
        let pwd = config_path.as_ref().parent().unwrap();
        let name = Self::get_project_name(pwd)?;

        // Create `Cargo.toml` file
        let manifest = {
            let mut manifest = toml_edit::DocumentMut::new();
            manifest["package"] = toml_edit::Item::Table(toml_edit::Table::new());
            manifest["package"]["name"] = toml_edit::value(name);
            manifest["package"]["version"] = toml_edit::value("0.1.0");
            manifest["package"]["edition"] = toml_edit::value("2024");

            let mut smplx_dep = toml_edit::InlineTable::new();
            smplx_dep.insert("git", SIMPLEX_REPO_URL.into());

            let mut dep_table = toml_edit::Table::default();
            dep_table.insert(SIMPLEX_CRATE_NAME, toml_edit::value(smplx_dep));

            manifest["dependencies"] = toml_edit::Item::Table(dep_table);

            let mut elements_patch = toml_edit::InlineTable::new();
            elements_patch.insert("git", SWK_REPO_URL.into());
            elements_patch.insert("rev", SWK_ELEMENTS_REV.into());

            let mut crates_io_patch = toml_edit::Table::new();
            crates_io_patch.insert("elements", toml_edit::value(elements_patch));

            let mut patch_table = toml_edit::Table::new();
            patch_table.set_implicit(true);
            patch_table.insert("crates-io", toml_edit::Item::Table(crates_io_patch));

            manifest["patch"] = toml_edit::Item::Table(patch_table);
            manifest
        };

        let default_lib_rs_file_content: &[u8] = { b"pub mod artifacts;" };
        let default_test_file_content: &[u8] = {
            b"\
/// For a complete working example, browse the source at:
/// <https://github.com/ConcatenaLabs/smplx/blob/master/examples/basic/tests/basic_test.rs>
#[simplex::test]
fn dummy_test(context: simplex::TestContext) {
    // your test code here
    todo!()
}"
        };
        let default_p2pk_simf_file_content: &[u8] = {
            b"\
fn main() {
    jet::bip_0340_verify((param::PUBLIC_KEY, jet::sig_all_hash()), witness::SIGNATURE)
}"
        };
        let default_gitignore_file_content: &[u8] = { b"src/artifacts" };

        let manifest_path = pwd.join("Cargo.toml");
        let lib_rs_path = pwd.join("src/lib.rs");
        let p2pk_simf_content = pwd.join("simf/p2pk.simf");
        let test_rs_path = pwd.join("tests/p2pk_test.rs");
        let gitignore_path = pwd.join(".gitignore");

        Self::write_to_file(manifest_path, manifest.to_string())?;
        Self::write_to_file(&lib_rs_path, default_lib_rs_file_content)?;
        Self::write_to_file(&test_rs_path, default_test_file_content)?;
        Self::write_to_file(&p2pk_simf_content, default_p2pk_simf_file_content)?;
        Self::write_to_file(&gitignore_path, default_gitignore_file_content)?;

        Self::execute_cargo_fmt(lib_rs_path)?;

        Ok(())
    }

    fn get_project_name(path: &Path) -> Result<String, InitError> {
        let file_name = path
            .file_name()
            .ok_or_else(|| InitError::PackageName(path.to_path_buf()))?;

        let file_name = file_name
            .to_str()
            .ok_or_else(|| InitError::NonUnicodeName(format!("{}", file_name.display())))?;

        Ok(format!("simplex_{file_name}"))
    }

    fn write_to_file(path: impl AsRef<Path>, content: impl AsRef<[u8]>) -> Result<(), InitError> {
        let path = path.as_ref();

        fs::create_dir_all(
            path.parent()
                .ok_or_else(|| InitError::ResolveParent(path.to_path_buf()))?,
        )
        .map_err(|e| InitError::CreateDirs(e, path.to_path_buf()))?;

        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|e| InitError::OpenFile(e, path.to_path_buf()))?;
        file.write_all(content.as_ref())
            .map_err(|e| InitError::WriteToFile(e, path.to_path_buf()))?;
        file.flush()
            .map_err(|e| InitError::WriteToFile(e, path.to_path_buf()))?;

        Ok(())
    }

    #[allow(clippy::unnecessary_wraps)]
    fn execute_cargo_fmt(file: impl AsRef<Path>) -> Result<(), InitError> {
        let mut cargo_test_command = std::process::Command::new("rustfmt");

        cargo_test_command
            .args(["--config", "skip_children=true"])
            .arg(file.as_ref());

        let _output = cargo_test_command.output().map_err(InitError::FmtError);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rustfmt_accepts_an_absolute_source_path() {
        let path = std::env::temp_dir().join(format!("smplx-valid-{}.rs", std::process::id()));

        fs::write(&path, "fn main(){}").unwrap();
        Init::execute_cargo_fmt(&path).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "fn main() {}\n");

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rustfmt_accepts_the_initial_unresolved_artifacts_module() {
        let path = std::env::temp_dir().join(format!("smplx-initial-lib-{}.rs", std::process::id()));

        fs::write(&path, "pub mod artifacts;").unwrap();
        Init::execute_cargo_fmt(&path).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "pub mod artifacts;\n");

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn init_writes_sequentia_manifest_and_example_link() {
        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("smplx-init-test-{pid}-{unique}"));
        fs::create_dir(&path).unwrap();
        let root = TempDir(path);
        let project = root.0.join("demo");
        fs::create_dir(&project).unwrap();

        Init::run(project.join("Simplex.toml")).unwrap();

        let manifest_raw = fs::read_to_string(project.join("Cargo.toml")).unwrap();
        let expected_manifest = format!(
            "[package]\n\
             name = \"simplex_demo\"\n\
             version = \"0.1.0\"\n\
             edition = \"2024\"\n\
             \n\
             [dependencies]\n\
             {SIMPLEX_CRATE_NAME} = {{ git = \"{SIMPLEX_REPO_URL}\" }}\n\
             \n\
             [patch.crates-io]\n\
             elements = {{ git = \"{SWK_REPO_URL}\", rev = \"{SWK_ELEMENTS_REV}\" }}\n"
        );
        assert_eq!(manifest_raw, expected_manifest);

        let manifest: toml::Value = toml::from_str(&manifest_raw).unwrap();
        assert_eq!(manifest["package"]["name"].as_str(), Some("simplex_demo"));
        assert_eq!(manifest["package"]["version"].as_str(), Some("0.1.0"));
        assert_eq!(manifest["package"]["edition"].as_str(), Some("2024"));

        let smplx_dep = manifest["dependencies"][SIMPLEX_CRATE_NAME]
            .as_table()
            .expect("smplx-std dependency must be a table");
        assert_eq!(
            smplx_dep.get("git").and_then(toml::Value::as_str),
            Some(SIMPLEX_REPO_URL)
        );
        assert!(smplx_dep.get("version").is_none());

        let elements_patch = manifest["patch"]["crates-io"]["elements"]
            .as_table()
            .expect("elements patch must be present");
        assert_eq!(
            elements_patch.get("git").and_then(toml::Value::as_str),
            Some(SWK_REPO_URL)
        );
        assert_eq!(
            elements_patch.get("rev").and_then(toml::Value::as_str),
            Some(SWK_ELEMENTS_REV)
        );

        let test_src = fs::read_to_string(project.join("tests/p2pk_test.rs")).unwrap();
        let expected_example_url = format!("{SIMPLEX_REPO_URL}/blob/master/examples/basic/tests/basic_test.rs");
        assert!(test_src.contains(&expected_example_url));
        assert!(!test_src.contains("BlockstreamResearch"));

        assert!(project.join("Simplex.toml").is_file());
        assert!(project.join("src/lib.rs").is_file());
        assert!(project.join("simf/p2pk.simf").is_file());
        assert!(project.join(".gitignore").is_file());
    }

    #[test]
    fn init_swk_patch_matches_workspace_manifest_and_docs() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert!(repo_root.join("examples/basic/tests/basic_test.rs").is_file());

        for rel in ["Cargo.toml", "examples/basic/Cargo.toml"] {
            let raw = fs::read_to_string(repo_root.join(rel)).unwrap();
            let doc: toml::Value = toml::from_str(&raw).unwrap();
            let elements = doc["patch"]["crates-io"]["elements"]
                .as_table()
                .expect("elements patch in manifest");
            assert_eq!(
                elements.get("git").and_then(toml::Value::as_str),
                Some(SWK_REPO_URL),
                "{rel} SWK git URL differs from init.rs"
            );
            assert_eq!(
                elements.get("rev").and_then(toml::Value::as_str),
                Some(SWK_ELEMENTS_REV),
                "{rel} SWK rev differs from init.rs"
            );
        }

        let docs = fs::read_to_string(repo_root.join("SEQUENTIA.md")).unwrap();
        let expected_dep = format!("{SIMPLEX_CRATE_NAME} = {{ git = \"{SIMPLEX_REPO_URL}\" }}");
        let expected_patch = format!("elements = {{ git = \"{SWK_REPO_URL}\", rev = \"{SWK_ELEMENTS_REV}\" }}");
        assert!(docs.contains(&expected_dep), "SEQUENTIA.md missing {expected_dep}");
        assert!(docs.contains(&expected_patch), "SEQUENTIA.md missing {expected_patch}");
    }
}
