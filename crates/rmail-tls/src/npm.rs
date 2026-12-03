//! Optional, local NPM certificate publication. No network or source writes.
use crate::LoadedTls;
use rmail_config::TlsFiles;
use std::{fmt, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NpmError {
    Unsupported,
    InvalidLayout,
    UnsafePath,
    SourceAlias,
    WriterBusy,
    Io,
    InvalidMaterial,
}

impl NpmError {
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            Self::Unsupported
                | Self::InvalidLayout
                | Self::UnsafePath
                | Self::SourceAlias
                | Self::WriterBusy
        )
    }
}

impl fmt::Display for NpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NPM certificate synchronization failed: {self:?}")
    }
}
impl std::error::Error for NpmError {}

#[cfg(not(target_os = "linux"))]
pub struct NpmCopier;
#[cfg(not(target_os = "linux"))]
impl NpmCopier {
    pub fn open(_source_dir: &Path, _targets: &TlsFiles) -> Result<Self, NpmError> {
        Err(NpmError::Unsupported)
    }
    pub fn refresh(&self) -> Result<LoadedTls, NpmError> {
        Err(NpmError::Unsupported)
    }
    pub fn load_current(&self) -> Result<LoadedTls, NpmError> {
        Err(NpmError::Unsupported)
    }
}

#[cfg(target_os = "linux")]
pub use linux::NpmCopier;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::{MAX_PEM_FILE_BYTES, ValidatedPem, load_npm_with_policy, validate_pem_with_policy};
    use rustix::fs::{self as rfs, FlockOperation, Mode, OFlags};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::{
        fs::{self, File, Metadata},
        io::{Read, Write},
        os::unix::{ffi::OsStrExt, fs::MetadataExt},
        path::{Component, PathBuf},
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        time::{SystemTime, UNIX_EPOCH},
    };

    const STATE: &str = ".rmail-npm";
    const ROLES: [&str; 3] = ["cert.pem", "key.pem", "chain.pem"];
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct Target {
        path: PathBuf,
        parent: File,
        name: String,
        facade: PathBuf,
    }

    #[derive(PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Manifest {
        version: u32,
        targets: Vec<PathBuf>,
        backup: String,
        // None means absent at adoption; present bytes are retained in backup.
        originals: Vec<Option<String>>,
    }

    /// Holds the exclusive writer lock for its lifetime. All reads resolve one
    /// immutable generation; no runtime reader traverses the facade paths.
    /// Old generations and interrupted staging directories are deliberately retained.
    pub struct NpmCopier {
        source: PathBuf,
        targets: Vec<Target>,
        policy: rmail_config::TlsPolicy,
        state_path: PathBuf,
        state: File,
        writer: File,
        gate: Mutex<()>,
        manifest: Manifest,
        observed_commit: AtomicBool,
    }

    impl NpmCopier {
        pub fn open(source_dir: &Path, targets: &TlsFiles) -> Result<Self, NpmError> {
            let source = absolute(source_dir)?;
            let policy = targets.policy.clone();
            let mut target_paths = vec![targets.cert_file.clone(), targets.key_file.clone()];
            if let Some(chain) = &targets.chain_file {
                target_paths.push(chain.clone());
            }
            let mut resolved = Vec::new();
            for path in target_paths {
                let path = absolute(&path)?;
                if path.components().any(|part| part.as_os_str() == STATE) {
                    return Err(NpmError::InvalidLayout);
                }
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or(NpmError::InvalidLayout)?
                    .to_owned();
                let parent_path = fs::canonicalize(path.parent().ok_or(NpmError::InvalidLayout)?)
                    .map_err(|_| NpmError::Io)?;
                let parent = open_directory(&parent_path)?;
                verify_parent(&parent)?;
                resolved.push((parent_path.join(&name), parent, name));
            }
            let state_path = resolved[0]
                .0
                .parent()
                .ok_or(NpmError::InvalidLayout)?
                .join(STATE);
            for (i, (path, _, name)) in resolved.iter().enumerate() {
                if name == STATE
                    || path.starts_with(&state_path)
                    || resolved[..i].iter().any(|(p, _, _)| p == path)
                {
                    return Err(NpmError::InvalidLayout);
                }
            }
            let targets: Vec<_> = resolved
                .into_iter()
                .enumerate()
                .map(|(i, (path, parent, name))| Target {
                    path,
                    parent,
                    name,
                    facade: state_path.join("current").join(ROLES[i]),
                })
                .collect();
            check_aliases(&source, &state_path, &targets)?;
            // No source/target file has been changed before the alias checks.
            mkdir_private(&targets[0].parent, STATE)?;
            let state = open_child_directory(&targets[0].parent, STATE)?;
            verify_private(&state, true)?;
            targets[0].parent.sync_all().map_err(|_| NpmError::Io)?;
            let writer = file_at(&state, "writer.lock", OFlags::RDWR | OFlags::CREATE)?;
            verify_private(&writer, false)?;
            rfs::flock(&writer, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
                if error == rustix::io::Errno::WOULDBLOCK {
                    NpmError::WriterBusy
                } else {
                    NpmError::Io
                }
            })?;
            let manifest = match read_optional(&state, "manifest.json")? {
                Some(bytes) => {
                    let manifest: Manifest =
                        serde_json::from_slice(&bytes).map_err(|_| NpmError::UnsafePath)?;
                    if manifest.version != 1
                        || manifest.targets
                            != targets.iter().map(|t| t.path.clone()).collect::<Vec<_>>()
                        || manifest.originals.len() != targets.len()
                        || !safe_id(&manifest.backup, "backup-")
                    {
                        return Err(NpmError::InvalidLayout);
                    }
                    manifest
                }
                None => {
                    // A committed pointer cannot precede its durable ownership
                    // manifest. Do not adopt an unexplained pre-existing state.
                    match rfs::readlinkat(&state, "current", Vec::new()) {
                        Err(error) if error == rustix::io::Errno::NOENT => {}
                        _ => return Err(NpmError::UnsafePath),
                    }
                    if read_optional(&state, "facades.ready")?.is_some() {
                        return Err(NpmError::UnsafePath);
                    }
                    create_manifest(&state, &targets)?
                }
            };
            let copier = Self {
                source,
                targets,
                policy,
                state_path,
                state,
                writer,
                gate: Mutex::new(()),
                manifest,
                observed_commit: AtomicBool::new(false),
            };
            copier.verify_anchors()?;
            if copier.current_name()?.is_some() {
                match copier.load_generation() {
                    Ok(_) => copier.ensure_facades()?,
                    // Expired or invalid old material may be replaced by a valid
                    // fresh source; it is never returned as a startup fallback.
                    Err(NpmError::InvalidMaterial) => {}
                    Err(error) => return Err(error),
                }
            } else {
                match copier.load_backup() {
                    Ok(material) => {
                        // A valid existing target is a complete fallback even with no NPM mount.
                        copier.publish(&material)?;
                        copier.ensure_facades()?;
                    }
                    Err(NpmError::InvalidMaterial) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(copier)
        }

        pub fn refresh(&self) -> Result<LoadedTls, NpmError> {
            let _guard = self.gate.lock().map_err(|_| NpmError::Io)?;
            self.verify_anchors()?;
            check_aliases(&self.source, &self.state_path, &self.targets)?;
            let material =
                load_npm_with_policy(&self.source, self.targets.len() == 3, &self.policy)
                    .map_err(|_| NpmError::InvalidMaterial)?;
            // Check again before publication: a provider may have exchanged a source link.
            check_aliases(&self.source, &self.state_path, &self.targets)?;
            self.check_target_states()?;
            let unchanged = if self.current_name()?.is_some() {
                match self.load_generation() {
                    Ok(current) => current.fingerprint() == material.fingerprint(),
                    Err(NpmError::InvalidMaterial) => false,
                    Err(error) => return Err(error),
                }
            } else {
                false
            };
            if unchanged {
                sync_commit_state(&self.state)?;
            } else {
                self.publish(&material)?;
            }
            self.ensure_facades()?;
            Ok(material.into_loaded())
        }

        pub fn load_current(&self) -> Result<LoadedTls, NpmError> {
            let _guard = self.gate.lock().map_err(|_| NpmError::Io)?;
            self.verify_anchors()?;
            check_aliases(&self.source, &self.state_path, &self.targets)?;
            let material = self.load_generation()?;
            self.ensure_facades()?;
            Ok(material.into_loaded())
        }

        fn verify_anchors(&self) -> Result<(), NpmError> {
            for target in &self.targets {
                let visible = fs::metadata(target.path.parent().ok_or(NpmError::InvalidLayout)?)
                    .map_err(io_path_error)?;
                if !same_inode(
                    &visible,
                    &target.parent.metadata().map_err(|_| NpmError::Io)?,
                ) {
                    return Err(NpmError::UnsafePath);
                }
                verify_parent(&target.parent)?;
            }
            let visible = fs::symlink_metadata(&self.state_path).map_err(io_path_error)?;
            if !visible.is_dir()
                || !same_inode(&visible, &self.state.metadata().map_err(|_| NpmError::Io)?)
            {
                return Err(NpmError::UnsafePath);
            }
            verify_private(&self.state, true)?;

            // The cached layout is not authority to recreate missing or changed
            // persistent ownership state. Check before reading the source too.
            let persisted: Manifest =
                serde_json::from_slice(&read_required(&self.state, "manifest.json")?)
                    .map_err(|_| NpmError::UnsafePath)?;
            if persisted != self.manifest {
                return Err(NpmError::UnsafePath);
            }
            let visible_writer = file_at(&self.state, "writer.lock", OFlags::RDONLY)?;
            verify_private(&visible_writer, false)?;
            verify_private(&self.writer, false)?;
            if !same_inode(
                &visible_writer.metadata().map_err(|_| NpmError::Io)?,
                &self.writer.metadata().map_err(|_| NpmError::Io)?,
            ) {
                return Err(NpmError::UnsafePath);
            }

            if self.current_name()?.is_none() {
                if read_optional(&self.state, "facades.ready")?.is_some() {
                    return Err(NpmError::UnsafePath);
                }
                for target in &self.targets {
                    if matches!(target_state(target)?, TargetState::Facade) {
                        return Err(NpmError::UnsafePath);
                    }
                }
            }
            self.check_target_states()
        }

        fn current_name(&self) -> Result<Option<String>, NpmError> {
            match rfs::readlinkat(&self.state, "current", Vec::new()) {
                Ok(name) => {
                    let name = name.to_str().map_err(|_| NpmError::UnsafePath)?.to_owned();
                    if !safe_id(&name, "gen-") {
                        return Err(NpmError::UnsafePath);
                    }
                    self.observed_commit.store(true, Ordering::Relaxed);
                    Ok(Some(name))
                }
                Err(error) if error == rustix::io::Errno::NOENT => {
                    if self.observed_commit.load(Ordering::Relaxed) {
                        Err(NpmError::UnsafePath)
                    } else {
                        Ok(None)
                    }
                }
                Err(error) => Err(path_error(error)),
            }
        }

        fn load_generation(&self) -> Result<ValidatedPem, NpmError> {
            // Pin the directory descriptor once, then read all three files relative to it.
            let name = self.current_name()?.ok_or(NpmError::InvalidMaterial)?;
            let directory = open_child_directory(&self.state, &name)?;
            verify_private(&directory, true)?;
            material_from(&directory, self.targets.len(), &self.policy)
        }

        fn load_backup(&self) -> Result<ValidatedPem, NpmError> {
            let directory = open_child_directory(&self.state, &self.manifest.backup)?;
            verify_private(&directory, true)?;
            for (i, expected) in self.manifest.originals.iter().enumerate() {
                let expected = expected.as_ref().ok_or(NpmError::InvalidMaterial)?;
                if digest(&read_required(&directory, ROLES[i])?) != *expected {
                    return Err(NpmError::UnsafePath);
                }
            }
            material_from(&directory, self.targets.len(), &self.policy)
        }

        fn publish(&self, material: &ValidatedPem) -> Result<(), NpmError> {
            self.verify_anchors()?;
            let name = unique("gen-");
            // A new generation is never reused, truncated or modified after publication.
            rfs::mkdirat(&self.state, name.as_str(), Mode::from_bits_truncate(0o700))
                .map_err(|_| NpmError::Io)?;
            let generation = open_child_directory(&self.state, &name)?;
            write_new(&generation, ROLES[0], material.cert_pem())?;
            write_new(&generation, ROLES[1], material.key_pem())?;
            if let Some(chain) = material.chain_pem() {
                write_new(&generation, ROLES[2], chain)?;
            }
            generation.sync_all().map_err(|_| NpmError::Io)?;
            self.state.sync_all().map_err(|_| NpmError::Io)?;
            let temporary = unique("pointer-");
            rfs::symlinkat(name.as_str(), &self.state, temporary.as_str())
                .map_err(|_| NpmError::Io)?;
            rfs::renameat(&self.state, temporary.as_str(), &self.state, "current")
                .map_err(|_| NpmError::Io)?;
            // Record the rename even if the subsequent durability barrier fails.
            self.observed_commit.store(true, Ordering::Relaxed);
            #[cfg(test)]
            if FAIL_AFTER_POINTER.with(|flag| flag.replace(false)) {
                return Err(NpmError::Io);
            }
            // Failure here does not imply current still points to the previous generation.
            sync_commit_state(&self.state)
        }

        fn check_target_states(&self) -> Result<(), NpmError> {
            let ready = read_optional(&self.state, "facades.ready")?.is_some();
            for (i, target) in self.targets.iter().enumerate() {
                match target_state(target)? {
                    TargetState::Facade => {}
                    TargetState::Missing if !ready && self.manifest.originals[i].is_none() => {}
                    TargetState::Regular(bytes)
                        if !ready
                            && self.manifest.originals[i].as_deref()
                                == Some(digest(&bytes).as_str()) => {}
                    _ => return Err(NpmError::UnsafePath),
                }
            }
            Ok(())
        }

        fn ensure_facades(&self) -> Result<(), NpmError> {
            self.verify_anchors()?;
            self.check_target_states()?;
            for target in &self.targets {
                if !matches!(target_state(target)?, TargetState::Facade) {
                    let temporary = unique(".rmail-facade-");
                    rfs::symlinkat(&target.facade, &target.parent, temporary.as_str())
                        .map_err(|_| NpmError::Io)?;
                    rfs::renameat(
                        &target.parent,
                        temporary.as_str(),
                        &target.parent,
                        target.name.as_str(),
                    )
                    .map_err(|_| NpmError::Io)?;
                    #[cfg(test)]
                    fail_after_facade()?;
                }
                // A visible facade may be the result of an interrupted rename
                // whose parent was never synced. Re-establish that barrier on
                // recovery before writing the durable completion marker.
                sync_facade_parent(&target.parent)?;
            }
            if read_optional(&self.state, "facades.ready")?.is_none() {
                write_new(&self.state, "facades.ready", b"1\n")?;
            }
            // Also recovers an uncertain current-pointer rename when the ready
            // marker already existed before that rotation.
            sync_commit_state(&self.state)
        }
    }

    enum TargetState {
        Missing,
        Regular(Vec<u8>),
        Facade,
    }

    fn target_state(target: &Target) -> Result<TargetState, NpmError> {
        match rfs::readlinkat(&target.parent, target.name.as_str(), Vec::new()) {
            Ok(link) => {
                if link.as_bytes() == target.facade.as_os_str().as_bytes() {
                    Ok(TargetState::Facade)
                } else {
                    Err(NpmError::UnsafePath)
                }
            }
            Err(error) if error == rustix::io::Errno::NOENT => Ok(TargetState::Missing),
            Err(error) if error == rustix::io::Errno::INVAL => {
                let file = file_at(&target.parent, &target.name, OFlags::RDONLY)?;
                let metadata = file.metadata().map_err(|_| NpmError::Io)?;
                if !metadata.is_file() {
                    return Err(NpmError::UnsafePath);
                }
                Ok(TargetState::Regular(read_bounded(file)?))
            }
            Err(error) => Err(path_error(error)),
        }
    }

    fn create_manifest(state: &File, targets: &[Target]) -> Result<Manifest, NpmError> {
        let backup = unique("backup-");
        rfs::mkdirat(state, backup.as_str(), Mode::from_bits_truncate(0o700))
            .map_err(|_| NpmError::Io)?;
        let directory = open_child_directory(state, &backup)?;
        let mut originals = Vec::new();
        for (i, target) in targets.iter().enumerate() {
            match target_state(target)? {
                TargetState::Missing => originals.push(None),
                TargetState::Regular(bytes) => {
                    write_new(&directory, ROLES[i], &bytes)?;
                    originals.push(Some(digest(&bytes)));
                }
                TargetState::Facade => return Err(NpmError::UnsafePath),
            }
        }
        directory.sync_all().map_err(|_| NpmError::Io)?;
        let manifest = Manifest {
            version: 1,
            targets: targets.iter().map(|t| t.path.clone()).collect(),
            backup,
            originals,
        };
        let bytes = serde_json::to_vec(&manifest).map_err(|_| NpmError::InvalidLayout)?;
        let temporary = unique("manifest-");
        write_new(state, &temporary, &bytes)?;
        rfs::renameat(state, temporary.as_str(), state, "manifest.json")
            .map_err(|_| NpmError::Io)?;
        state.sync_all().map_err(|_| NpmError::Io)?;
        Ok(manifest)
    }

    fn check_aliases(source: &Path, state_path: &Path, targets: &[Target]) -> Result<(), NpmError> {
        let resolved_source = fs::canonicalize(source).unwrap_or_else(|_| source.to_owned());
        if state_path.starts_with(&resolved_source) || resolved_source.starts_with(state_path) {
            return Err(NpmError::SourceAlias);
        }
        let source_metadata: Vec<_> = ["cert.pem", "privkey.pem", "fullchain.pem"]
            .iter()
            .filter_map(|name| fs::metadata(source.join(name)).ok())
            .collect();
        // Directory identities also catch bind-mounted aliases, including absent
        // target files for which a file-inode comparison is not yet possible.
        if let Ok(source_directory) = fs::metadata(source) {
            for target in targets {
                for ancestor in target
                    .path
                    .parent()
                    .ok_or(NpmError::InvalidLayout)?
                    .ancestors()
                {
                    if fs::metadata(ancestor).is_ok_and(|meta| same_inode(&source_directory, &meta))
                    {
                        return Err(NpmError::SourceAlias);
                    }
                }
            }
        }
        if let Ok(state_directory) = fs::metadata(state_path) {
            for ancestor in resolved_source.ancestors() {
                if fs::metadata(ancestor).is_ok_and(|meta| same_inode(&state_directory, &meta)) {
                    return Err(NpmError::SourceAlias);
                }
            }
        }
        let mut seen = Vec::new();
        for (index, target) in targets.iter().enumerate() {
            let parent = target.parent.metadata().map_err(|_| NpmError::Io)?;
            for previous in &targets[..index] {
                if previous.name == target.name
                    && same_inode(
                        &parent,
                        &previous.parent.metadata().map_err(|_| NpmError::Io)?,
                    )
                {
                    return Err(NpmError::InvalidLayout);
                }
            }
            if target.path.starts_with(&resolved_source) {
                return Err(NpmError::SourceAlias);
            }
            if let Ok(metadata) = fs::metadata(&target.path) {
                if source_metadata
                    .iter()
                    .any(|source| same_inode(source, &metadata))
                {
                    return Err(NpmError::SourceAlias);
                }
                if seen.iter().any(|previous| same_inode(previous, &metadata)) {
                    return Err(NpmError::InvalidLayout);
                }
                seen.push(metadata);
            }
            // Reject all foreign symlinks even if they currently point to missing files.
            if fs::symlink_metadata(&target.path).is_ok_and(|m| m.file_type().is_symlink())
                && fs::read_link(&target.path).map_err(io_path_error)? != target.facade
            {
                return Err(NpmError::UnsafePath);
            }
        }
        Ok(())
    }

    fn material_from(
        directory: &File,
        count: usize,
        policy: &rmail_config::TlsPolicy,
    ) -> Result<ValidatedPem, NpmError> {
        let cert = read_required(directory, ROLES[0])?;
        let key = read_required(directory, ROLES[1])?;
        let chain = if count == 3 {
            Some(read_required(directory, ROLES[2])?)
        } else {
            None
        };
        validate_pem_with_policy(cert, key, chain, policy).map_err(|_| NpmError::InvalidMaterial)
    }

    fn absolute(path: &Path) -> Result<PathBuf, NpmError> {
        if path.as_os_str().is_empty()
            || path.to_str().is_none()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            return Err(NpmError::InvalidLayout);
        }
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()
                .map_err(|_| NpmError::Io)?
                .join(path)
        };
        Ok(absolute.components().collect())
    }

    fn open_directory(path: &Path) -> Result<File, NpmError> {
        rfs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(path_error)
    }
    fn open_child_directory(parent: &File, name: &str) -> Result<File, NpmError> {
        rfs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(path_error)
    }
    fn mkdir_private(parent: &File, name: &str) -> Result<(), NpmError> {
        match rfs::mkdirat(parent, name, Mode::from_bits_truncate(0o700)) {
            Ok(()) => Ok(()),
            Err(error) if error == rustix::io::Errno::EXIST => Ok(()),
            Err(_) => Err(NpmError::Io),
        }
    }
    fn file_at(parent: &File, name: &str, flags: OFlags) -> Result<File, NpmError> {
        rfs::openat(
            parent,
            name,
            flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map(File::from)
        .map_err(path_error)
    }
    fn read_optional(parent: &File, name: &str) -> Result<Option<Vec<u8>>, NpmError> {
        match rfs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                verify_private(&file, false)?;
                Ok(Some(read_bounded(file)?))
            }
            Err(error) if error == rustix::io::Errno::NOENT => Ok(None),
            Err(error) => Err(path_error(error)),
        }
    }
    fn read_required(parent: &File, name: &str) -> Result<Vec<u8>, NpmError> {
        read_optional(parent, name)?.ok_or(NpmError::UnsafePath)
    }
    fn path_error(error: rustix::io::Errno) -> NpmError {
        match error {
            rustix::io::Errno::LOOP
            | rustix::io::Errno::NOTDIR
            | rustix::io::Errno::INVAL
            | rustix::io::Errno::EXIST
            | rustix::io::Errno::NOENT => NpmError::UnsafePath,
            _ => NpmError::Io,
        }
    }
    fn io_path_error(error: std::io::Error) -> NpmError {
        error
            .raw_os_error()
            .map(rustix::io::Errno::from_raw_os_error)
            .map_or(NpmError::Io, path_error)
    }
    fn read_bounded(file: File) -> Result<Vec<u8>, NpmError> {
        let metadata = file.metadata().map_err(|_| NpmError::Io)?;
        if !metadata.is_file() || metadata.len() > MAX_PEM_FILE_BYTES as u64 {
            return Err(NpmError::UnsafePath);
        }
        let mut bytes = Vec::new();
        file.take((MAX_PEM_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| NpmError::Io)?;
        if bytes.len() > MAX_PEM_FILE_BYTES {
            return Err(NpmError::UnsafePath);
        }
        Ok(bytes)
    }
    fn write_new(parent: &File, name: &str, bytes: &[u8]) -> Result<(), NpmError> {
        #[cfg(test)]
        if FAIL_NEXT_WRITE.with(|flag| flag.replace(false)) {
            return Err(NpmError::Io);
        }
        let mut file = file_at(parent, name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
        file.write_all(bytes).map_err(|_| NpmError::Io)?;
        file.sync_all().map_err(|_| NpmError::Io)
    }
    fn sync_facade_parent(parent: &File) -> Result<(), NpmError> {
        #[cfg(test)]
        if FAIL_NEXT_PARENT_SYNC.with(|flag| flag.replace(false)) {
            return Err(NpmError::Io);
        }
        parent.sync_all().map_err(|_| NpmError::Io)?;
        #[cfg(test)]
        PARENT_SYNCS.with(|count| count.set(count.get() + 1));
        Ok(())
    }
    fn sync_commit_state(state: &File) -> Result<(), NpmError> {
        #[cfg(test)]
        if FAIL_NEXT_COMMIT_SYNC.with(|flag| flag.replace(false)) {
            return Err(NpmError::Io);
        }
        state.sync_all().map_err(|_| NpmError::Io)?;
        #[cfg(test)]
        COMMIT_SYNCS.with(|count| count.set(count.get() + 1));
        Ok(())
    }
    fn verify_private(file: &File, directory: bool) -> Result<(), NpmError> {
        let meta = file.metadata().map_err(|_| NpmError::Io)?;
        let mode = if directory { 0o700 } else { 0o600 };
        if meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o7777 != mode
            || (directory && !meta.is_dir())
            || (!directory && (!meta.is_file() || meta.nlink() != 1))
        {
            return Err(NpmError::UnsafePath);
        }
        Ok(())
    }
    fn verify_parent(file: &File) -> Result<(), NpmError> {
        let meta = file.metadata().map_err(|_| NpmError::Io)?;
        if !meta.is_dir()
            || meta.mode() & 0o022 != 0
            || (meta.uid() != 0 && meta.uid() != rustix::process::geteuid().as_raw())
        {
            return Err(NpmError::UnsafePath);
        }
        Ok(())
    }
    fn same_inode(a: &Metadata, b: &Metadata) -> bool {
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    fn unique(prefix: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!(
            "{prefix}{nanos:x}-{:x}-{:x}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )
    }
    fn safe_id(value: &str, prefix: &str) -> bool {
        value.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix.len() <= 100
                && suffix.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        })
    }

    #[cfg(test)]
    thread_local! {
        static FAIL_AFTER_FACADE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static FAIL_NEXT_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static FAIL_AFTER_POINTER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static FAIL_NEXT_PARENT_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static PARENT_SYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static FAIL_NEXT_COMMIT_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static COMMIT_SYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[cfg(test)]
    fn fail_after_facade() -> Result<(), NpmError> {
        FAIL_AFTER_FACADE.with(|count| match count.get() {
            0 => Ok(()),
            1 => {
                count.set(0);
                Err(NpmError::Io)
            }
            value => {
                count.set(value - 1);
                Ok(())
            }
        })
    }

    #[cfg(test)]
    mod recovery_tests {
        use super::*;

        /// 0755 whatever the umask: target parents must not be group-writable.
        fn mkdir(path: &Path) {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o755).create(path).unwrap();
        }

        #[test]
        fn filesystem_resource_errors_keep_runtime_material_but_broken_paths_are_fatal() {
            for error in [
                rustix::io::Errno::IO,
                rustix::io::Errno::MFILE,
                rustix::io::Errno::NFILE,
                rustix::io::Errno::NOSPC,
                rustix::io::Errno::ACCESS,
            ] {
                assert_eq!(path_error(error), NpmError::Io);
                assert!(!path_error(error).is_fatal());
            }
            for error in [
                rustix::io::Errno::LOOP,
                rustix::io::Errno::NOTDIR,
                rustix::io::Errno::NOENT,
            ] {
                assert_eq!(path_error(error), NpmError::UnsafePath);
                assert!(path_error(error).is_fatal());
            }
            let temp = tempfile::tempdir().unwrap();
            let directory = open_directory(temp.path()).unwrap();
            assert_eq!(read_optional(&directory, "absent").unwrap(), None);
            assert_eq!(
                read_required(&directory, "absent"),
                Err(NpmError::UnsafePath)
            );
        }

        #[test]
        fn failed_generation_write_retains_committed_material_and_can_retry() {
            let temp = tempfile::tempdir().unwrap();
            let source = temp.path().join("source");
            let target = temp.path().join("target");
            mkdir(&source);
            mkdir(&target);
            let write_source = || {
                let generated =
                    rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                fs::write(source.join("cert.pem"), generated.cert.pem()).unwrap();
                fs::write(source.join("fullchain.pem"), generated.cert.pem()).unwrap();
                fs::write(
                    source.join("privkey.pem"),
                    generated.signing_key.serialize_pem(),
                )
                .unwrap();
            };
            write_source();
            let targets = TlsFiles {
                cert_file: target.join("server.crt"),
                key_file: target.join("server.key"),
                chain_file: None,

                policy: rmail_config::TlsPolicy::default(),
            };
            let copier = NpmCopier::open(&source, &targets).unwrap();
            let original = copier.refresh().unwrap().fingerprint;
            let original_pointer = fs::read_link(target.join(STATE).join("current")).unwrap();
            write_source();
            FAIL_NEXT_WRITE.with(|flag| flag.set(true));
            assert!(matches!(copier.refresh(), Err(NpmError::Io)));
            assert!(!NpmError::Io.is_fatal());
            assert_eq!(copier.load_current().unwrap().fingerprint, original);
            assert_eq!(
                fs::read_link(target.join(STATE).join("current")).unwrap(),
                original_pointer
            );
            assert_ne!(copier.refresh().unwrap().fingerprint, original);
        }

        #[test]
        fn post_pointer_failure_recovers_new_complete_generation_without_claiming_rollback() {
            let temp = tempfile::tempdir().unwrap();
            let source = temp.path().join("source");
            let target = temp.path().join("target");
            mkdir(&source);
            mkdir(&target);
            let write_source = || {
                let generated =
                    rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                fs::write(source.join("cert.pem"), generated.cert.pem()).unwrap();
                fs::write(source.join("fullchain.pem"), generated.cert.pem()).unwrap();
                fs::write(
                    source.join("privkey.pem"),
                    generated.signing_key.serialize_pem(),
                )
                .unwrap();
            };
            write_source();
            let targets = TlsFiles {
                cert_file: target.join("server.crt"),
                key_file: target.join("server.key"),
                chain_file: None,

                policy: rmail_config::TlsPolicy::default(),
            };
            let copier = NpmCopier::open(&source, &targets).unwrap();
            let original = copier.refresh().unwrap().fingerprint;
            write_source();
            let next = crate::load_npm(&source, false).unwrap().fingerprint();
            assert_ne!(next, original);
            FAIL_AFTER_POINTER.with(|flag| flag.set(true));
            assert!(matches!(copier.refresh(), Err(NpmError::Io)));
            FAIL_NEXT_COMMIT_SYNC.with(|flag| flag.set(true));
            assert!(matches!(copier.load_current(), Err(NpmError::Io)));
            COMMIT_SYNCS.with(|count| count.set(0));
            assert_eq!(copier.load_current().unwrap().fingerprint, next);
            assert_eq!(COMMIT_SYNCS.with(std::cell::Cell::get), 1);
            drop(copier);
            fs::rename(&source, source.with_extension("offline")).unwrap();
            let reopened = NpmCopier::open(&source, &targets).unwrap();
            assert_eq!(reopened.load_current().unwrap().fingerprint, next);
        }

        #[test]
        fn interrupted_first_takeover_recovers_each_partial_facade_prefix() {
            for stop_after in 1..=3 {
                let temp = tempfile::tempdir().unwrap();
                let source = temp.path().join("unavailable-source");
                let target_dir = temp.path().join("target");
                mkdir(&target_dir);
                let generated =
                    rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                let cert = generated.cert.pem();
                let key = generated.signing_key.serialize_pem();
                let targets = TlsFiles {
                    cert_file: target_dir.join("server.crt"),
                    key_file: target_dir.join("server.key"),
                    chain_file: Some(target_dir.join("chain.crt")),

                    policy: rmail_config::TlsPolicy::default(),
                };
                fs::write(&targets.cert_file, &cert).unwrap();
                fs::write(&targets.key_file, &key).unwrap();
                fs::write(targets.chain_file.as_ref().unwrap(), &cert).unwrap();
                let expected = crate::load(&targets).unwrap().fingerprint;
                FAIL_AFTER_FACADE.with(|count| count.set(stop_after));
                assert!(matches!(
                    NpmCopier::open(&source, &targets),
                    Err(NpmError::Io)
                ));
                assert!(!target_dir.join(STATE).join("facades.ready").exists());
                // Even an already-visible facade must pass its parent barrier.
                FAIL_NEXT_PARENT_SYNC.with(|flag| flag.set(true));
                let second = NpmCopier::open(&source, &targets);
                let left = FAIL_NEXT_PARENT_SYNC.with(std::cell::Cell::get);
                assert!(
                    matches!(second, Err(NpmError::Io)),
                    "stop_after={stop_after} flag_left={left} result_ok={} err={:?}",
                    second.is_ok(),
                    second.as_ref().err()
                );
                assert!(!target_dir.join(STATE).join("facades.ready").exists());
                PARENT_SYNCS.with(|count| count.set(0));
                let recovered = NpmCopier::open(&source, &targets).unwrap();
                assert_eq!(PARENT_SYNCS.with(std::cell::Cell::get), 3);
                assert_eq!(recovered.load_current().unwrap().fingerprint, expected);
                assert_eq!(crate::load(&targets).unwrap().fingerprint, expected);
                assert!(
                    fs::symlink_metadata(&targets.key_file)
                        .unwrap()
                        .file_type()
                        .is_symlink()
                );
            }
        }
    }
}
