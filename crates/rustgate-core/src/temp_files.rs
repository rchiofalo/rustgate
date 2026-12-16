// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Cleanup of temporary files left behind by interrupted writes.
//!
//! Stores that write a file atomically (write a temporary file, then
//! rename it into place) remove the temporary file when the write fails,
//! but not when the process dies mid-write. [`remove_stale_files`] clears
//! what such crashes leave, typically once at startup.

use std::path::Path;
use std::time::{Duration, SystemTime};

/// Remove the regular files in `dir` whose name satisfies `is_temp` and
/// that were last modified more than `max_age` ago, and return how many
/// were removed.
///
/// Best effort: an unreadable directory, entry or timestamp skips that
/// entry, and a failed removal is not counted. Symbolic links and
/// directories are never removed, and subdirectories are not entered.
/// Choose `max_age` longer than any write takes, so that a write in
/// progress in another process is not removed. This blocks on file
/// system calls; call it from `tokio::task::spawn_blocking` in async code.
pub fn remove_stale_files(dir: &Path, is_temp: impl Fn(&str) -> bool, max_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(&is_temp)
        {
            continue;
        }
        // `DirEntry::metadata` does not follow symbolic links, so a link is
        // never a regular file here.
        let stale = entry
            .metadata()
            .ok()
            .filter(std::fs::Metadata::is_file)
            .and_then(|meta| meta.modified().ok())
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age > max_age);
        if stale && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        tracing::info!(
            removed,
            "removed temporary files left by interrupted writes"
        );
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(60 * 60);

    fn age(path: &Path, by: Duration) {
        let file = std::fs::File::options()
            .write(true)
            .open(path)
            .expect("open");
        file.set_modified(SystemTime::now() - by)
            .expect("set mtime");
    }

    #[test]
    fn removes_only_old_matching_regular_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let old_tmp = dir.path().join("a.tmp");
        let new_tmp = dir.path().join("b.tmp");
        let old_other = dir.path().join("c.data");
        let old_dir = dir.path().join("d.tmp");
        for p in [&old_tmp, &new_tmp, &old_other] {
            std::fs::write(p, b"x").expect("write");
        }
        std::fs::create_dir(&old_dir).expect("mkdir");
        age(&old_tmp, 2 * HOUR);
        age(&old_other, 2 * HOUR);

        let removed = remove_stale_files(dir.path(), |n| n.ends_with(".tmp"), HOUR);

        assert_eq!(removed, 1);
        assert!(!old_tmp.exists());
        assert!(
            new_tmp.exists(),
            "a recent temporary file may be a write in progress"
        );
        assert!(old_other.exists(), "a name the predicate rejects is kept");
        assert!(old_dir.exists(), "directories are never removed");
    }

    #[cfg(unix)]
    #[test]
    fn leaves_symbolic_links_and_their_targets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("tempdir");
        let target = outside.path().join("target.tmp");
        std::fs::write(&target, b"x").expect("write");
        age(&target, 2 * HOUR);
        let link = dir.path().join("link.tmp");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let removed = remove_stale_files(dir.path(), |n| n.ends_with(".tmp"), HOUR);

        assert_eq!(removed, 0);
        assert!(link.symlink_metadata().is_ok());
        assert!(target.exists());
    }

    #[test]
    fn a_missing_directory_removes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing");
        assert_eq!(remove_stale_files(&missing, |_| true, HOUR), 0);
    }
}
