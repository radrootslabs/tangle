#![forbid(unsafe_code)]

use crate::{config::canonical_store_path, portable_backup::staging_path};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    path::{Component, Path, PathBuf},
};

pub(crate) fn canonical_artifact_path(path: &Path) -> Result<PathBuf, String> {
    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(format!(
            "artifact path must not contain parent traversal: {}",
            path.display()
        ));
    }
    let absolute = std::path::absolute(path).map_err(|error| error.to_string())?;
    let name = absolute
        .file_name()
        .ok_or_else(|| "artifact path requires a file name".to_owned())?;
    let parent = absolute
        .parent()
        .ok_or_else(|| "artifact path requires a parent directory".to_owned())?;
    Ok(canonical_store_path(parent)
        .map_err(|error| error.to_string())?
        .join(name))
}

pub(crate) fn require_absent(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(format!("{label} already exists: {}", path.display())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("could not check {}: {error}", path.display())),
    }
}

pub(crate) fn create_private_file(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|error| format!("could not create {}: {error}", path.display()))
}

pub(crate) struct ArtifactStage(PathBuf);

impl ArtifactStage {
    pub(crate) fn create(output: &Path) -> Result<Self, String> {
        let parent = output
            .parent()
            .ok_or_else(|| "artifact path requires a parent directory".to_owned())?;
        fs::create_dir_all(parent)
            .map_err(|error| format!("could not create {}: {error}", parent.display()))?;
        if fs::canonicalize(parent).map_err(|error| error.to_string())? != parent {
            return Err("artifact parent changed after validation".to_owned());
        }
        let path = staging_path(output)?;
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .map_err(|error| format!("could not create {}: {error}", path.display()))?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn publish_directory(&self, output: &Path) -> Result<(), String> {
        sync_directory(&self.0)?;
        publish_no_replace(&self.0, output)?;
        sync_directory(
            output
                .parent()
                .ok_or_else(|| "artifact path has no parent".to_owned())?,
        )
    }
}

impl Drop for ArtifactStage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn publish_no_replace(source: &Path, output: &Path) -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(CWD, source, CWD, output, RenameFlags::NOREPLACE)
            .map_err(|error| format!("failed to publish {}: {error}", output.display()))
    }
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    {
        let _ = (source, output);
        Err("atomic no-replace publication is unavailable on this platform".to_owned())
    }
}

pub(crate) fn sync_directory(directory: &Path) -> Result<(), String> {
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("could not sync {}: {error}", directory.display()))
}

#[cfg(all(test, any(target_os = "linux", target_vendor = "apple")))]
mod tests {
    use super::{ArtifactStage, fs, staging_path};

    #[test]
    fn failed_directory_publication_keeps_the_existing_target_and_cleans_the_stage() {
        let root =
            staging_path(&std::env::temp_dir().join("tangle-artifact")).expect("temporary root");
        fs::create_dir(&root).expect("test root");
        let output = fs::canonicalize(&root)
            .expect("canonical root")
            .join("bundle");
        let stage = ArtifactStage::create(&output).expect("stage");
        let stage_path = stage.path().to_owned();
        fs::write(stage_path.join("payload"), b"staged").expect("staged content");
        fs::create_dir(&output).expect("another publisher claims the output after staging");
        assert!(
            stage
                .publish_directory(&output)
                .expect_err("output exists")
                .contains("failed to publish")
        );
        drop(stage);
        assert!(output.is_dir());
        assert_eq!(
            fs::read_dir(&output).expect("preserved directory").count(),
            0
        );
        assert!(!stage_path.exists());
        fs::remove_dir_all(root).expect("cleanup test root");
    }
}
