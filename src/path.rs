//! File collection, manifest path validation, and collision-safe destination creation.

use std::{
    collections::HashSet,
    io::{self, Write},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        LazyLock, Mutex,
    },
};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::fs::{File, OpenOptions};

const MAX_FILE_NAME_BYTES: usize = 255;
const MAX_COLLISION_RETRIES: u32 = 10_000;
const MAX_PART_RETRIES: u32 = 64;

static PART_COUNTER: AtomicU64 = AtomicU64::new(0);
static PART_SEED: LazyLock<u64> = LazyLock::new(|| {
    let mut bytes = [0_u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_ok() {
        u64::from_le_bytes(bytes)
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(0);
        nanos ^ u64::from(std::process::id())
    }
});
static RENAME_FALLBACK_LOCK: Mutex<()> = Mutex::new(());

/// A validated local file ready to be transmitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendFile {
    /// Absolute or user-supplied path on the sender's filesystem.
    pub source_path: PathBuf,
    /// Normalized forward-slash path advertised in the transfer manifest.
    pub relative_path: String,
    /// File length in bytes observed during collection.
    pub size: u64,
}

/// Errors produced during file collection, path validation, or destination creation.
#[derive(Debug, thiserror::Error)]
pub enum PathError {
    /// No input paths were supplied.
    #[error("at least one file or directory is required")]
    EmptyInput,

    /// Supplied directories contained no regular files.
    #[error("selected directories contain no files")]
    EmptySelection,

    /// Failed to read metadata for an input path.
    #[error("failed to inspect {}: {source}", path.display())]
    Inspect {
        /// Path that could not be inspected.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },

    /// Failed to read directory entries.
    #[error("failed to read {}: {source}", path.display())]
    ReadDir {
        /// Directory that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },

    /// An input path was neither a regular file nor a directory.
    #[error("{} is not a regular file or directory", path.display())]
    UnsupportedEntry {
        /// Unsupported input path.
        path: PathBuf,
    },

    /// Two selected inputs mapped to the same manifest path.
    #[error("selected inputs contain duplicate path `{path}`")]
    DuplicatePath {
        /// Duplicated normalized manifest path.
        path: String,
    },

    /// A path or path component was not valid UTF-8.
    #[error("path name must be valid UTF-8")]
    InvalidUtf8,

    /// A transfer path contained non-normal components such as `..` or root prefixes.
    #[error("transfer path must contain only normal path components")]
    NonNormalComponent,

    /// A transfer path was empty.
    #[error("transfer path must not be empty")]
    EmptyPath,

    /// A manifest path exceeded the allowed length or was empty.
    #[error("transfer path must contain 1 to 4096 UTF-8 bytes")]
    InvalidManifestPathLength,

    /// A manifest path used a backslash separator instead of `/`.
    #[error("transfer path must use forward-slash separators")]
    InvalidSeparator,

    /// A manifest path contained an empty segment such as `a//b`.
    #[error("transfer path contains an empty component")]
    EmptyComponent,

    /// A file name was empty or longer than 255 UTF-8 bytes.
    #[error("file name must contain 1 to 255 UTF-8 bytes")]
    InvalidFileNameLength,

    /// A file name contained ASCII or Unicode control characters.
    #[error("file name contains control characters")]
    ControlCharacter,

    /// A file name contained a reserved character or trailing space/dot.
    #[error("file name contains a reserved character or suffix")]
    ReservedCharacterOrSuffix,

    /// A file name matches a Windows reserved device name.
    #[error("file name is reserved on Windows")]
    ReservedWindowsName,

    /// A file name contained path traversal or separators.
    #[error("file name must not contain a path")]
    PathInFileName,

    /// Destination file name extraction failed.
    #[error("invalid destination name")]
    InvalidDestinationName,

    /// Exceeded collision retry limit when creating a unique destination file.
    #[error("too many files share this name")]
    TooManyCollisions,

    /// An input path had no usable file or directory name (for example filesystem root `/`).
    #[error("input path {} does not have a usable file or directory name", path.display())]
    InvalidInputPath {
        /// Input path without a usable name.
        path: PathBuf,
    },

    /// A transfer manifest contained both a file path and a nested path beneath it.
    #[error("transfer manifest has conflicting file and directory path `{prefix}` vs `{path}`")]
    PrefixCollision {
        /// Ancestor path that also appeared as a file entry.
        prefix: String,
        /// Descendant path that conflicts with `prefix`.
        path: String,
    },

    /// A destination directory component was a symbolic link.
    #[error("destination path traverses symlink {}", path.display())]
    SymlinkEscape {
        /// Path that resolved to a symlink.
        path: PathBuf,
    },

    /// A destination parent path existed but was not a directory.
    #[error("destination parent {} is not a directory", path.display())]
    NotADirectory {
        /// Existing non-directory path.
        path: PathBuf,
    },

    /// Background directory-walk task failed to join.
    #[error("file collection task failed: {0}")]
    TaskJoin(String),

    /// Underlying filesystem I/O failure.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Collects regular files from the supplied file and directory paths.
///
/// Directories are traversed iteratively on a blocking worker thread using `std::fs::read_dir`
/// and `file_type()` (skipping symlinks and calling `metadata()` only for regular files).
///
/// # Errors
///
/// Returns [`PathError`] when no paths are given, no regular files are found, a path is not
/// valid UTF-8 or contains disallowed components, duplicate manifest paths are produced, or
/// filesystem inspection fails.
pub async fn collect_files(paths: &[PathBuf]) -> Result<Vec<SendFile>, PathError> {
    if paths.is_empty() {
        return Err(PathError::EmptyInput);
    }

    let paths = paths.to_vec();
    tokio::task::spawn_blocking(move || collect_files_blocking(&paths))
        .await
        .map_err(|error| PathError::TaskJoin(error.to_string()))?
}

fn collect_files_blocking(paths: &[PathBuf]) -> Result<Vec<SendFile>, PathError> {
    let mut files = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = Vec::new();

    for path in paths {
        let metadata = std::fs::metadata(path).map_err(|source| PathError::Inspect {
            path: path.clone(),
            source,
        })?;
        if metadata.is_file() {
            let relative_path = resolve_root_name(path)?;
            validate_file_name(&relative_path)?;
            files.push(SendFile {
                source_path: path.clone(),
                relative_path,
                size: metadata.len(),
            });
        } else if metadata.is_dir() {
            let root = resolve_root_name(path)?;
            validate_file_name(&root)?;
            stack.push((path.clone(), root));
        } else {
            return Err(PathError::UnsupportedEntry { path: path.clone() });
        }
    }

    while let Some((directory, relative_dir)) = stack.pop() {
        let entries = std::fs::read_dir(&directory).map_err(|source| PathError::ReadDir {
            path: directory.clone(),
            source,
        })?;
        for entry_result in entries {
            let entry = entry_result?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            let raw_name = entry.file_name();
            let name = raw_name.to_str().ok_or(PathError::InvalidUtf8)?;
            if file_type.is_file() {
                validate_file_name(name)?;
                let mut relative_path = String::with_capacity(relative_dir.len() + 1 + name.len());
                relative_path.push_str(&relative_dir);
                relative_path.push('/');
                relative_path.push_str(name);
                if relative_path.len() > 4_096 {
                    return Err(PathError::InvalidManifestPathLength);
                }
                let size = entry.metadata()?.len();
                files.push(SendFile {
                    source_path: entry.path(),
                    relative_path,
                    size,
                });
            } else if file_type.is_dir() {
                validate_file_name(name)?;
                let mut child_rel = String::with_capacity(relative_dir.len() + 1 + name.len());
                child_rel.push_str(&relative_dir);
                child_rel.push('/');
                child_rel.push_str(name);
                if child_rel.len() > 4_096 {
                    return Err(PathError::InvalidManifestPathLength);
                }
                stack.push((entry.path(), child_rel));
            }
        }
    }

    if files.is_empty() {
        return Err(PathError::EmptySelection);
    }

    let mut seen = HashSet::with_capacity(files.len());
    for file in &files {
        if !seen.insert(file.relative_path.as_str()) {
            return Err(PathError::DuplicatePath {
                path: file.relative_path.clone(),
            });
        }
    }
    validate_no_prefix_collisions(&seen)?;
    Ok(files)
}

fn resolve_root_name(path: &Path) -> Result<String, PathError> {
    if let Some(name) = path.file_name() {
        let name = name.to_str().ok_or(PathError::InvalidUtf8)?;
        if !name.is_empty() {
            return Ok(name.to_owned());
        }
    }

    let canonical = std::fs::canonicalize(path).map_err(|source| PathError::Inspect {
        path: path.to_path_buf(),
        source,
    })?;
    let name = canonical
        .file_name()
        .ok_or_else(|| PathError::InvalidInputPath {
            path: path.to_path_buf(),
        })?;
    let name = name.to_str().ok_or(PathError::InvalidUtf8)?;
    if name.is_empty() {
        return Err(PathError::InvalidInputPath {
            path: path.to_path_buf(),
        });
    }
    Ok(name.to_owned())
}

/// Rejects manifests containing both a file path and a nested path beneath it (e.g. `foo` and
/// `foo/bar`).
///
/// # Errors
///
/// Returns [`PathError::PrefixCollision`] when any `'/'`-delimited ancestor prefix of a path in
/// `paths` is also present in `paths`.
pub fn validate_no_prefix_collisions(paths: &HashSet<&str>) -> Result<(), PathError> {
    for &path in paths {
        for (index, byte) in path.bytes().enumerate() {
            if byte == b'/' {
                let prefix = &path[..index];
                if paths.contains(prefix) {
                    return Err(PathError::PrefixCollision {
                        prefix: prefix.to_owned(),
                        path: path.to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Converts a relative filesystem path into a validated forward-slash manifest path.
///
/// # Errors
///
/// Returns [`PathError`] if the path is empty, contains non-normal components, contains invalid
/// UTF-8, or fails [`validate_file_name`] for any component.
pub fn manifest_path(path: &Path) -> Result<String, PathError> {
    let mut parts = Vec::new();
    for component in path.components() {
        let Component::Normal(part) = component else {
            return Err(PathError::NonNormalComponent);
        };
        let part = part.to_str().ok_or(PathError::InvalidUtf8)?;
        validate_file_name(part)?;
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(PathError::EmptyPath);
    }
    Ok(parts.join("/"))
}

/// Validates a normalized forward-slash manifest path received from a peer.
///
/// # Errors
///
/// Returns [`PathError`] when the path length is out of range, uses backslashes, contains empty
/// segments, or has an invalid component name.
pub fn validate_manifest_path(path: &str) -> Result<(), PathError> {
    if path.is_empty() || path.len() > 4_096 {
        return Err(PathError::InvalidManifestPathLength);
    }
    if path.contains('\\') {
        return Err(PathError::InvalidSeparator);
    }
    if path.split('/').any(str::is_empty) {
        return Err(PathError::EmptyComponent);
    }
    for component in path.split('/') {
        validate_file_name(component)?;
    }
    Ok(())
}

/// Validates a single path component name for cross-platform safety.
///
/// # Errors
///
/// Returns [`PathError`] if the name is empty, exceeds 255 bytes, contains control or reserved
/// characters, ends with a space or dot, matches a Windows reserved device name, or contains a
/// path separator/traversal component.
pub fn validate_file_name(file_name: &str) -> Result<(), PathError> {
    if file_name.is_empty() || file_name.len() > 255 {
        return Err(PathError::InvalidFileNameLength);
    }
    if file_name.chars().any(char::is_control) {
        return Err(PathError::ControlCharacter);
    }
    if file_name.chars().any(|character| {
        matches!(
            character,
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
        )
    }) || file_name.ends_with(' ')
        || file_name.ends_with('.')
    {
        return Err(PathError::ReservedCharacterOrSuffix);
    }
    if is_reserved_windows_name(file_name) {
        return Err(PathError::ReservedWindowsName);
    }

    let mut components = Path::new(file_name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) if file_name != "." && file_name != ".." => Ok(()),
        _ => Err(PathError::PathInFileName),
    }
}

/// Returns `true` if `file_name` matches a Windows reserved device name (e.g. `CON`, `COM1`).
pub(crate) fn is_reserved_windows_name(file_name: &str) -> bool {
    let base = file_name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || base
            .strip_prefix("COM")
            .or_else(|| base.strip_prefix("LPT"))
            .is_some_and(|number| {
                matches!(number, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
            })
}

/// Ensures `root` and every `relative_parent` directory component exist as real directories,
/// rejecting symbolic links at every step.
///
/// # Errors
///
/// Returns [`PathError::SymlinkEscape`] if `root` or any traversed component is a symlink,
/// [`PathError::NotADirectory`] if a component exists as a non-directory,
/// [`PathError::NonNormalComponent`] if `relative_parent` contains `..` or root prefixes, or
/// [`PathError::Io`] on filesystem errors.
pub fn ensure_safe_directory(root: &Path, relative_parent: &Path) -> Result<PathBuf, PathError> {
    ensure_real_directory(root, true)?;

    let mut current = root.to_path_buf();
    for component in relative_parent.components() {
        match component {
            Component::Normal(segment) => {
                current.push(segment);
                ensure_real_directory(&current, false)?;
            }
            Component::CurDir => {}
            _ => return Err(PathError::NonNormalComponent),
        }
    }
    Ok(current)
}

fn ensure_real_directory(path: &Path, create_parents: bool) -> Result<(), PathError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(PathError::SymlinkEscape {
                    path: path.to_path_buf(),
                });
            }
            if !metadata.is_dir() {
                return Err(PathError::NotADirectory {
                    path: path.to_path_buf(),
                });
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let create_result = if create_parents {
                std::fs::create_dir_all(path)
            } else {
                std::fs::create_dir(path)
            };
            match create_result {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(create_err) => return Err(PathError::Io(create_err)),
            }
            let metadata = std::fs::symlink_metadata(path)?;
            if metadata.file_type().is_symlink() {
                return Err(PathError::SymlinkEscape {
                    path: path.to_path_buf(),
                });
            }
            if !metadata.is_dir() {
                return Err(PathError::NotADirectory {
                    path: path.to_path_buf(),
                });
            }
            Ok(())
        }
        Err(error) => Err(PathError::Io(error)),
    }
}

/// Temporary sibling `.part` file that cleans itself up on drop unless atomically committed.
///
/// Writers stream data and verify integrity into this hidden sibling file inside the verified
/// destination directory before calling [`StagedFile::commit`], guaranteeing partial or aborted
/// transfers never appear at the final destination path and never overwrite existing files.
pub struct StagedFile {
    file: Option<std::fs::File>,
    directory: PathBuf,
    part_path: PathBuf,
    committed: bool,
}

impl StagedFile {
    /// Creates a new uniquely named `.part` file inside `directory` using `create_new(true)`.
    ///
    /// # Errors
    ///
    /// Returns [`PathError::Io`] if creating the staging file fails.
    pub fn create(directory: &Path) -> Result<Self, PathError> {
        let seed = *PART_SEED;
        for _ in 0..MAX_PART_RETRIES {
            let counter = PART_COUNTER.fetch_add(1, Ordering::Relaxed);
            let name = format!(".gitler-{counter:x}-{seed:016x}.part");
            let part_path = directory.join(name);
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part_path)
            {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        directory: directory.to_path_buf(),
                        part_path,
                        committed: false,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(PathError::Io(error)),
            }
        }
        Err(PathError::TooManyCollisions)
    }

    /// Returns the filesystem path of the temporary `.part` file.
    #[must_use]
    pub fn part_path(&self) -> &Path {
        &self.part_path
    }

    /// Writes all bytes in `bytes` to the staging file.
    ///
    /// # Errors
    ///
    /// Returns [`PathError::Io`] if writing fails.
    pub fn write_all(&mut self, bytes: &[u8]) -> Result<(), PathError> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("staged file is already closed"))?;
        file.write_all(bytes)?;
        Ok(())
    }

    /// Flushes buffered data and atomically publishes the staged file to a non-existing
    /// collision-safe name under the staging directory without ever overwriting an existing file.
    ///
    /// Prefers `hard_link` + unlink (atomic, never overwrites on Unix or NTFS). When the
    /// filesystem does not support hard links, falls back to a process-locked existence probe
    /// followed by `rename`.
    ///
    /// # Errors
    ///
    /// Returns [`PathError::TooManyCollisions`] after 10,000 conflicting names, or
    /// [`PathError::Io`] on filesystem errors.
    pub fn commit(mut self, file_name: &str) -> Result<PathBuf, PathError> {
        if let Some(mut file) = self.file.take() {
            file.flush()?;
        }

        for index in 0..MAX_COLLISION_RETRIES {
            let candidate = self.directory.join(collision_name(file_name, index));
            match std::fs::hard_link(&self.part_path, &candidate) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&self.part_path);
                    self.committed = true;
                    return Ok(candidate);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) if is_hard_link_unsupported(&error) => {
                    let guard = RENAME_FALLBACK_LOCK
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    match std::fs::symlink_metadata(&candidate) {
                        Ok(_) => continue,
                        Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {}
                        Err(meta_err) => return Err(PathError::Io(meta_err)),
                    }
                    std::fs::rename(&self.part_path, &candidate)?;
                    drop(guard);
                    self.committed = true;
                    return Ok(candidate);
                }
                Err(error) => return Err(PathError::Io(error)),
            }
        }

        Err(PathError::TooManyCollisions)
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.file.take());
            let _ = std::fs::remove_file(&self.part_path);
        }
    }
}

fn is_hard_link_unsupported(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Unsupported
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::CrossesDevices
    )
}

/// Creates parent directories under `output` (rejecting symlinks) and atomically reserves a unique
/// destination file.
///
/// # Errors
///
/// Returns [`PathError`] if the destination name is invalid, parent directories traverse symlinks
/// or cannot be created, too many collisions exist, or opening the file fails.
pub async fn create_destination_for_path(
    output: &Path,
    relative_path: &str,
) -> Result<(File, PathBuf), PathError> {
    let relative_path = Path::new(relative_path);
    let parent = relative_path.parent().unwrap_or_else(|| Path::new(""));
    let file_name = relative_path
        .file_name()
        .and_then(|file_name| file_name.to_str())
        .ok_or(PathError::InvalidDestinationName)?
        .to_owned();
    let root = output.to_path_buf();
    let parent = parent.to_path_buf();
    let directory = tokio::task::spawn_blocking(move || ensure_safe_directory(&root, &parent))
        .await
        .map_err(|error| PathError::TaskJoin(error.to_string()))??;
    create_destination(&directory, &file_name).await
}

/// Atomically creates a new file in `output`, appending ` (n)` suffixes on name collisions.
///
/// # Errors
///
/// Returns [`PathError::TooManyCollisions`] after 10,000 conflicting names, or [`PathError::Io`]
/// on other filesystem errors.
pub async fn create_destination(
    output: &Path,
    file_name: &str,
) -> Result<(File, PathBuf), PathError> {
    for index in 0..MAX_COLLISION_RETRIES {
        let candidate = output.join(collision_name(file_name, index));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
            .await
        {
            Ok(file) => return Ok((file, candidate)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(PathError::Io(error)),
        }
    }

    Err(PathError::TooManyCollisions)
}

/// Formats a collision-avoiding file name for the given retry `index`.
///
/// Index `0` returns `file_name` unchanged. Higher indices insert ` ({index})` before the final
/// extension when present, truncating the stem on a UTF-8 character boundary so the returned name
/// never exceeds 255 UTF-8 bytes.
pub fn collision_name(file_name: &str, index: u32) -> String {
    if index == 0 {
        return file_name.to_owned();
    }

    let path = Path::new(file_name);
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or(file_name);
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .filter(|ext| !ext.is_empty());

    let suffix = match extension {
        Some(ext) => format!(" ({index}).{ext}"),
        None => format!(" ({index})"),
    };

    if stem.len() + suffix.len() <= MAX_FILE_NAME_BYTES {
        return format!("{stem}{suffix}");
    }

    if suffix.len() <= MAX_FILE_NAME_BYTES {
        let max_stem = MAX_FILE_NAME_BYTES - suffix.len();
        let trimmed_stem = truncate_utf8(stem, max_stem);
        return format!("{trimmed_stem}{suffix}");
    }

    let counter = format!(" ({index})");
    if let Some(ext) = extension {
        let avail_for_ext = MAX_FILE_NAME_BYTES.saturating_sub(counter.len() + 1);
        let trimmed_ext = truncate_utf8(ext, avail_for_ext);
        if !trimmed_ext.is_empty() {
            return format!("{counter}.{trimmed_ext}");
        }
    }
    truncate_utf8(&counter, MAX_FILE_NAME_BYTES).to_owned()
}

fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, path::PathBuf};

    use tokio::task::JoinSet;

    use super::{
        collect_files, collision_name, create_destination, validate_file_name,
        validate_manifest_path, PathError,
    };

    #[test]
    fn file_name_should_reject_parent_path() {
        assert!(validate_file_name("../secret.txt").is_err());
    }

    #[test]
    fn manifest_path_should_accept_nested_file() {
        assert!(validate_manifest_path("photos/2026/image.png").is_ok());
    }

    #[test]
    fn manifest_path_should_reject_backslash_separator() {
        assert!(validate_manifest_path("photos\\image.png").is_err());
    }

    #[tokio::test]
    async fn collect_files_should_include_directory_hierarchy(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("photos");
        tokio::fs::create_dir_all(source.join("2026")).await?;
        tokio::fs::write(source.join("2026").join("image.png"), b"image").await?;

        let files = collect_files(&[source]).await?;

        assert_eq!(files[0].relative_path, "photos/2026/image.png");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn collect_files_should_skip_symlinks() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("src");
        let outside = directory.path().join("secret.txt");
        tokio::fs::create_dir_all(&source).await?;
        tokio::fs::write(&outside, b"nope").await?;
        tokio::fs::write(source.join("real.txt"), b"ok").await?;
        std::os::unix::fs::symlink(&outside, source.join("link.txt"))?;

        let files = collect_files(&[source]).await?;

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].relative_path, "src/real.txt");
        Ok(())
    }

    #[test]
    fn file_name_should_reject_windows_alternate_stream() {
        assert!(validate_file_name("notes.txt:hidden").is_err());
    }

    #[test]
    fn collision_name_should_keep_extension() {
        assert_eq!(collision_name("archive.tar", 2), "archive (2).tar");
    }

    #[test]
    fn validate_file_name_should_reject_reserved_windows_names() {
        assert!(validate_file_name("con.txt").is_err());
    }

    #[tokio::test]
    async fn destination_should_not_overwrite_existing_file(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        tokio::fs::write(directory.path().join("notes.txt"), b"existing").await?;

        let (_file, destination) = create_destination(directory.path(), "notes.txt").await?;

        assert_eq!(destination, directory.path().join("notes (1).txt"));
        Ok(())
    }

    #[tokio::test]
    async fn create_destination_should_reserve_unique_names_concurrently(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let mut tasks = JoinSet::new();
        for _ in 0..8 {
            let output = directory.path().to_path_buf();
            tasks.spawn(async move {
                let (file, path) = create_destination(&output, "shared.txt").await?;
                drop(file);
                Ok::<PathBuf, PathError>(path)
            });
        }

        let mut paths = HashSet::new();
        while let Some(path) = tasks.join_next().await {
            paths.insert(path??);
        }

        assert_eq!(paths.len(), 8);
        Ok(())
    }

    #[test]
    fn collision_name_should_clamp_to_255_bytes_on_utf8_boundary() {
        let stem = "é".repeat(126); // 252 bytes
        let name = format!("{stem}.txt");
        let candidate = collision_name(&name, 12);
        assert!(candidate.len() <= 255);
        assert!(candidate.ends_with(" (12).txt"));
        assert!(std::str::from_utf8(candidate.as_bytes()).is_ok());
    }

    #[test]
    fn collision_name_should_clamp_long_extension_to_255_bytes() {
        let name = format!("a.{}", "x".repeat(253));
        let candidate = collision_name(&name, 1);
        assert!(candidate.len() <= 255);
    }

    #[test]
    fn prefix_collision_should_reject_file_and_nested_child() {
        let paths = HashSet::from(["foo", "foo/bar"]);
        assert!(matches!(
            super::validate_no_prefix_collisions(&paths),
            Err(PathError::PrefixCollision { .. })
        ));
    }

    #[test]
    fn prefix_collision_should_allow_disjoint_names_with_shared_substring() {
        let paths = HashSet::from(["foo", "foobar/baz"]);
        assert!(super::validate_no_prefix_collisions(&paths).is_ok());
    }

    #[test]
    fn collect_files_should_support_dot_directory() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let sub = directory.path().join("project");
        std::fs::create_dir_all(&sub)?;
        std::fs::write(sub.join("hello.txt"), b"hi")?;

        let files = super::collect_files_blocking(&[sub.join(".")])?;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].relative_path, "project/hello.txt");
        Ok(())
    }

    #[test]
    fn collect_files_should_reject_filesystem_root() {
        let err = super::collect_files_blocking(&[PathBuf::from("/")]).unwrap_err();
        assert!(matches!(err, PathError::InvalidInputPath { .. }));
    }

    #[test]
    fn collect_files_should_validate_top_level_single_file_name() {
        let directory = tempfile::tempdir().unwrap();
        let bad = directory.path().join("con.txt");
        std::fs::write(&bad, b"reserved").unwrap();
        let err = super::collect_files_blocking(&[bad]).unwrap_err();
        assert!(matches!(err, PathError::ReservedWindowsName));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_safe_directory_should_reject_intermediate_symlink(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::os::unix::fs::symlink(outside.path(), root.path().join("escape"))?;

        let err = super::ensure_safe_directory(root.path(), std::path::Path::new("escape/sub"))
            .unwrap_err();
        assert!(matches!(err, PathError::SymlinkEscape { .. }));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn ensure_safe_directory_should_reject_symlink_root() -> Result<(), Box<dyn std::error::Error>>
    {
        let real = tempfile::tempdir()?;
        let container = tempfile::tempdir()?;
        let link = container.path().join("out");
        std::os::unix::fs::symlink(real.path(), &link)?;

        let err = super::ensure_safe_directory(&link, std::path::Path::new("")).unwrap_err();
        assert!(matches!(err, PathError::SymlinkEscape { .. }));
        Ok(())
    }

    #[test]
    fn staged_file_should_cleanup_part_on_drop() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let part_path = {
            let mut staged = super::StagedFile::create(dir.path())?;
            staged.write_all(b"partial")?;
            let path = staged.part_path().to_path_buf();
            assert!(path.exists());
            path
        };
        assert!(!part_path.exists());
        Ok(())
    }

    #[test]
    fn staged_file_should_commit_atomically_without_overwriting(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("report.txt"), b"original")?;

        let mut staged = super::StagedFile::create(dir.path())?;
        staged.write_all(b"incoming")?;
        let part_path = staged.part_path().to_path_buf();
        let final_path = staged.commit("report.txt")?;

        assert!(!part_path.exists());
        assert_eq!(final_path, dir.path().join("report (1).txt"));
        assert_eq!(std::fs::read(dir.path().join("report.txt"))?, b"original");
        assert_eq!(std::fs::read(&final_path)?, b"incoming");
        Ok(())
    }
}
