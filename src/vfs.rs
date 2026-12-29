use crate::format::{
    ModifiedFileState, ResolvedChain, ResolvedDelta, SessionDirtyState, PAGE_SIZE,
};
use crate::merkle::{fetch_and_verify_span, MerkleCache};
use async_trait::async_trait;
use nfsserve::nfs::{
    fattr3, fileid3, filename3, ftype3, nfspath3, nfsstat3, nfstime3, sattr3, set_size3, specdata3,
};
use nfsserve::vfs::{DirEntry, NFSFileSystem, ReadDirResult, VFSCapabilities};
use reqwest::Client;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

const ROOT_ID: fileid3 = 1;

struct FileData {
    size: u64,
    mode: u32,
    base_page_start: Option<u64>,
    base_size: u64,
    inherited_deltas: HashMap<u64, ResolvedDelta>,
    clean_cache: HashMap<u64, Vec<u8>>,
    dirty_cow: HashMap<u64, Vec<u8>>,
}

enum InodeKind {
    Dir { children: BTreeMap<String, fileid3> },
    File(Box<FileData>),
}

struct Inode {
    id: fileid3,
    path: String,
    kind: InodeKind,
}

struct Inner {
    inodes: HashMap<fileid3, Inode>,
    path_to_id: HashMap<String, fileid3>,
    next_id: fileid3,
    initial_paths: BTreeSet<String>,
    dirty_state: SessionDirtyState,
}

impl Inner {
    fn ensure_dir(&mut self, path: &str) -> fileid3 {
        if path.is_empty() {
            return ROOT_ID;
        }
        if let Some(&id) = self.path_to_id.get(path) {
            return id;
        }
        let (parent_path, name) = match path.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", path),
        };
        let parent_id = self.ensure_dir(parent_path);
        let id = self.next_id;
        self.next_id += 1;
        self.inodes.insert(
            id,
            Inode {
                id,
                path: path.to_string(),
                kind: InodeKind::Dir {
                    children: BTreeMap::new(),
                },
            },
        );
        self.path_to_id.insert(path.to_string(), id);
        if let Some(Inode {
            kind: InodeKind::Dir { children },
            ..
        }) = self.inodes.get_mut(&parent_id)
        {
            children.insert(name.to_string(), id);
        }
        id
    }

    fn flush_dirty_state(&self, session_dir: &Path) {
        let tmp = session_dir.join("dirty_state.json.tmp");
        let dst = session_dir.join("dirty_state.json");
        if let Ok(json) = serde_json::to_vec_pretty(&self.dirty_state) {
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, &dst);
            }
        }
    }
}

pub struct ForkWebVfs {
    base_blob_url: String,
    base_merkle_url: String,
    base_blob_size: u64,
    merkle_cache: Arc<MerkleCache>,
    client: Client,
    session_dir: PathBuf,
    pages_dir: PathBuf,
    inner: Mutex<Inner>,
}

fn page_filename(path: &str, page_idx: u64) -> String {
    let h = hex::encode(Sha256::digest(path.as_bytes()));
    format!("{}_{}.page", &h[..16], page_idx)
}

fn join_rel(dir_path: &str, name: &str) -> String {
    if dir_path.is_empty() {
        name.to_string()
    } else {
        format!("{}/{}", dir_path, name)
    }
}

impl ForkWebVfs {
    pub fn new(
        chain: ResolvedChain,
        merkle_cache: Arc<MerkleCache>,
        client: Client,
        session_dir: PathBuf,
        pages_dir: PathBuf,
    ) -> Self {
        let mut inner = Inner {
            inodes: HashMap::new(),
            path_to_id: HashMap::new(),
            next_id: 2,
            initial_paths: BTreeSet::new(),
            dirty_state: SessionDirtyState::default(),
        };

        inner.inodes.insert(
            ROOT_ID,
            Inode {
                id: ROOT_ID,
                path: String::new(),
                kind: InodeKind::Dir {
                    children: BTreeMap::new(),
                },
            },
        );
        inner.path_to_id.insert(String::new(), ROOT_ID);

        for d in &chain.dirs {
            inner.ensure_dir(d);
            inner.initial_paths.insert(d.clone());
        }

        for (path, rf) in &chain.files {
            let (parent_path, name) = match path.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", path.as_str()),
            };
            let parent_id = inner.ensure_dir(parent_path);
            let id = inner.next_id;
            inner.next_id += 1;
            inner.inodes.insert(
                id,
                Inode {
                    id,
                    path: path.clone(),
                    kind: InodeKind::File(Box::new(FileData {
                        size: rf.size,
                        mode: rf.mode,
                        base_page_start: rf.base_page_start,
                        base_size: rf.base_size,
                        inherited_deltas: rf.deltas.clone(),
                        clean_cache: HashMap::new(),
                        dirty_cow: HashMap::new(),
                    })),
                },
            );
            inner.path_to_id.insert(path.clone(), id);
            if let Some(Inode {
                kind: InodeKind::Dir { children },
                ..
            }) = inner.inodes.get_mut(&parent_id)
            {
                children.insert(name.to_string(), id);
            }
            inner.initial_paths.insert(path.clone());
        }

        Self {
            base_blob_url: chain.base.blob_url,
            base_merkle_url: chain.base.merkle_url,
            base_blob_size: chain.base.blob_size,
            merkle_cache,
            client,
            session_dir,
            pages_dir,
            inner: Mutex::new(inner),
        }
    }

    fn inode_attr(&self, inode: &Inode) -> fattr3 {
        let (ftype, mode, size) = match &inode.kind {
            InodeKind::Dir { .. } => (ftype3::NF3DIR, 0o755, 0),
            InodeKind::File(f) => (ftype3::NF3REG, f.mode, f.size),
        };
        fattr3 {
            ftype,
            mode,
            nlink: 1,
            uid: 501,
            gid: 20,
            size,
            used: size,
            rdev: specdata3::default(),
            fsid: 0,
            fileid: inode.id,
            atime: nfstime3::default(),
            mtime: nfstime3::default(),
            ctime: nfstime3::default(),
        }
    }

    /// Loads any missing pages in `first_p..=last_p` for file `id` with the mutex released.
    async fn ensure_file_pages_loaded(
        &self,
        id: fileid3,
        first_p: u64,
        last_p: u64,
    ) -> Result<(), nfsstat3> {
        let (base_page_start, base_size, delta_pages, base_runs, zero_pages) = {
            let inner = self.inner.lock().await;
            let inode = inner.inodes.get(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let InodeKind::File(f) = &inode.kind else {
                return Err(nfsstat3::NFS3ERR_ISDIR);
            };

            let mut delta_pages = Vec::new();
            let mut base_runs: Vec<(u64, u64)> = Vec::new();
            let mut zero_pages = Vec::new();

            for p in first_p..=last_p {
                if f.dirty_cow.contains_key(&p) || f.clean_cache.contains_key(&p) {
                    continue;
                }
                if let Some(d) = f.inherited_deltas.get(&p) {
                    delta_pages.push((p, d.clone()));
                } else if f.base_page_start.is_some() && p * PAGE_SIZE < f.base_size {
                    match base_runs.last_mut() {
                        Some((_, end)) if *end + 1 == p => *end = p,
                        _ => base_runs.push((p, p)),
                    }
                } else {
                    zero_pages.push(p);
                }
            }

            (
                f.base_page_start,
                f.base_size,
                delta_pages,
                base_runs,
                zero_pages,
            )
        };

        if delta_pages.is_empty() && base_runs.is_empty() && zero_pages.is_empty() {
            return Ok(());
        }

        let mut fetched_pages: Vec<(u64, Vec<u8>)> =
            zero_pages.into_iter().map(|p| (p, Vec::new())).collect();

        let mut set = JoinSet::new();

        for (p, delta) in delta_pages {
            let client = self.client.clone();
            set.spawn(async move {
                if delta.length == 0 {
                    return Ok::<Vec<(u64, Vec<u8>)>, nfsstat3>(vec![(p, Vec::new())]);
                }
                let end = delta.offset + delta.length - 1;
                let bytes = client
                    .get(&delta.blob_url)
                    .header("Range", format!("bytes={}-{}", delta.offset, end))
                    .send()
                    .await
                    .map_err(|_| nfsstat3::NFS3ERR_IO)?
                    .error_for_status()
                    .map_err(|_| nfsstat3::NFS3ERR_IO)?
                    .bytes()
                    .await
                    .map_err(|_| nfsstat3::NFS3ERR_IO)?;
                let actual = hex::encode(Sha256::digest(&bytes));
                if actual != delta.sha256 {
                    eprintln!("[ForkWeb] DELTA TAMPER DETECTED on page {}", p);
                    return Err(nfsstat3::NFS3ERR_IO);
                }
                Ok(vec![(p, bytes.to_vec())])
            });
        }

        if let Some(base_start) = base_page_start {
            for (run_start, run_end) in base_runs {
                let client = self.client.clone();
                let blob_url = self.base_blob_url.clone();
                let merkle_url = self.base_merkle_url.clone();
                let blob_size = self.base_blob_size;
                let merkle_cache = self.merkle_cache.clone();
                set.spawn(async move {
                    let global_pages = fetch_and_verify_span(
                        &client,
                        &blob_url,
                        &merkle_url,
                        blob_size,
                        base_start + run_start,
                        base_start + run_end,
                        &merkle_cache,
                    )
                    .await
                    .map_err(|e| {
                        eprintln!("[ForkWeb] {}", e);
                        nfsstat3::NFS3ERR_IO
                    })?;

                    let local_pages = global_pages
                        .into_iter()
                        .map(|(gp, mut data)| {
                            let lp = gp - base_start;
                            let valid_len =
                                (base_size.saturating_sub(lp * PAGE_SIZE)).min(PAGE_SIZE) as usize;
                            if data.len() > valid_len {
                                data.truncate(valid_len);
                            }
                            (lp, data)
                        })
                        .collect();
                    Ok(local_pages)
                });
            }
        }

        while let Some(res) = set.join_next().await {
            let batch = res.map_err(|_| nfsstat3::NFS3ERR_IO)??;
            fetched_pages.extend(batch);
        }

        let mut inner = self.inner.lock().await;
        if let Some(Inode {
            kind: InodeKind::File(f),
            ..
        }) = inner.inodes.get_mut(&id)
        {
            for (p, data) in fetched_pages {
                f.clean_cache.entry(p).or_insert(data);
            }
        }
        Ok(())
    }

    fn persist_dirty_page(
        &self,
        inner: &mut Inner,
        path: &str,
        size: u64,
        mode: u32,
        page_idx: u64,
        buf: &[u8],
    ) {
        let fname = page_filename(path, page_idx);
        let _ = fs::write(self.pages_dir.join(&fname), buf);
        let entry = inner
            .dirty_state
            .modified_files
            .entry(path.to_string())
            .or_insert_with(|| ModifiedFileState {
                size,
                mode,
                dirty_pages: BTreeMap::new(),
            });
        entry.size = size;
        entry.mode = mode;
        entry.dirty_pages.insert(page_idx, fname);
    }
}

#[async_trait]
impl NFSFileSystem for ForkWebVfs {
    fn capabilities(&self) -> VFSCapabilities {
        VFSCapabilities::ReadWrite
    }

    fn root_dir(&self) -> fileid3 {
        ROOT_ID
    }

    async fn lookup(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3> {
        let name = String::from_utf8_lossy(filename.as_ref());
        let inner = self.inner.lock().await;
        let dir = inner.inodes.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let InodeKind::Dir { children } = &dir.kind else {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        };
        children
            .get(name.as_ref())
            .copied()
            .ok_or(nfsstat3::NFS3ERR_NOENT)
    }

    async fn getattr(&self, id: fileid3) -> Result<fattr3, nfsstat3> {
        let inner = self.inner.lock().await;
        let inode = inner.inodes.get(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        Ok(self.inode_attr(inode))
    }

    async fn setattr(&self, id: fileid3, attr: sattr3) -> Result<fattr3, nfsstat3> {
        if let set_size3::size(new_size) = attr.size {
            let needs_partial = {
                let inner = self.inner.lock().await;
                let inode = inner.inodes.get(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
                match &inode.kind {
                    InodeKind::File(f) => new_size < f.size && new_size % PAGE_SIZE != 0,
                    InodeKind::Dir { .. } => return Err(nfsstat3::NFS3ERR_ISDIR),
                }
            };
            if needs_partial {
                let last_p = new_size / PAGE_SIZE;
                self.ensure_file_pages_loaded(id, last_p, last_p).await?;
            }

            let mut inner = self.inner.lock().await;
            let (path, mode, truncated_tail) = {
                let inode = inner.inodes.get_mut(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
                let path = inode.path.clone();
                let InodeKind::File(f) = &mut inode.kind else {
                    return Err(nfsstat3::NFS3ERR_ISDIR);
                };
                let mut tail_write: Option<(u64, Vec<u8>)> = None;
                if new_size < f.size {
                    f.dirty_cow.retain(|&p, _| p * PAGE_SIZE < new_size);
                    f.inherited_deltas.retain(|&p, _| p * PAGE_SIZE < new_size);
                    if new_size < f.base_size {
                        f.base_size = new_size;
                    }
                    let rem = (new_size % PAGE_SIZE) as usize;
                    if rem != 0 {
                        let last_p = new_size / PAGE_SIZE;
                        if !f.dirty_cow.contains_key(&last_p) {
                            let base = f.clean_cache.get(&last_p).cloned().unwrap_or_default();
                            f.dirty_cow.insert(last_p, base);
                        }
                        let buf = f.dirty_cow.get_mut(&last_p).unwrap();
                        buf.resize(rem, 0);
                        tail_write = Some((last_p, buf.clone()));
                    }
                }
                f.size = new_size;
                (path, f.mode, tail_write)
            };

            if let Some(mfs) = inner.dirty_state.modified_files.get_mut(&path) {
                let pages_dir = &self.pages_dir;
                mfs.dirty_pages.retain(|&p, fname| {
                    if p * PAGE_SIZE < new_size {
                        true
                    } else {
                        let _ = fs::remove_file(pages_dir.join(fname));
                        false
                    }
                });
                mfs.size = new_size;
                mfs.mode = mode;
            } else {
                inner.dirty_state.modified_files.insert(
                    path.clone(),
                    ModifiedFileState {
                        size: new_size,
                        mode,
                        dirty_pages: BTreeMap::new(),
                    },
                );
            }
            if let Some((last_p, buf)) = truncated_tail {
                self.persist_dirty_page(&mut inner, &path, new_size, mode, last_p, &buf);
            }
            inner.flush_dirty_state(&self.session_dir);

            let inode = &inner.inodes[&id];
            return Ok(self.inode_attr(inode));
        }
        self.getattr(id).await
    }

    async fn create(
        &self,
        dirid: fileid3,
        filename: &filename3,
        _: sattr3,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        let name = String::from_utf8_lossy(filename.as_ref()).to_string();
        let mut inner = self.inner.lock().await;
        let dir_path = {
            let dir = inner.inodes.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let InodeKind::Dir { children } = &dir.kind else {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            };
            if let Some(&existing_id) = children.get(&name) {
                let attr = self.inode_attr(&inner.inodes[&existing_id]);
                return Ok((existing_id, attr));
            }
            dir.path.clone()
        };

        let rel_path = join_rel(&dir_path, &name);
        let id = inner.next_id;
        inner.next_id += 1;
        let inode = Inode {
            id,
            path: rel_path.clone(),
            kind: InodeKind::File(Box::new(FileData {
                size: 0,
                mode: 0o644,
                base_page_start: None,
                base_size: 0,
                inherited_deltas: HashMap::new(),
                clean_cache: HashMap::new(),
                dirty_cow: HashMap::new(),
            })),
        };
        let attr = self.inode_attr(&inode);
        inner.inodes.insert(id, inode);
        inner.path_to_id.insert(rel_path.clone(), id);
        if let Some(Inode {
            kind: InodeKind::Dir { children },
            ..
        }) = inner.inodes.get_mut(&dirid)
        {
            children.insert(name, id);
        }

        inner.dirty_state.modified_files.insert(
            rel_path,
            ModifiedFileState {
                size: 0,
                mode: 0o644,
                dirty_pages: BTreeMap::new(),
            },
        );
        inner.flush_dirty_state(&self.session_dir);
        Ok((id, attr))
    }

    async fn create_exclusive(
        &self,
        dirid: fileid3,
        filename: &filename3,
    ) -> Result<fileid3, nfsstat3> {
        Ok(self.create(dirid, filename, sattr3::default()).await?.0)
    }

    async fn mkdir(
        &self,
        dirid: fileid3,
        dirname: &filename3,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        let name = String::from_utf8_lossy(dirname.as_ref()).to_string();
        let mut inner = self.inner.lock().await;
        let dir_path = {
            let dir = inner.inodes.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let InodeKind::Dir { children } = &dir.kind else {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            };
            if children.contains_key(&name) {
                return Err(nfsstat3::NFS3ERR_EXIST);
            }
            dir.path.clone()
        };

        let rel_path = join_rel(&dir_path, &name);
        let id = inner.next_id;
        inner.next_id += 1;
        let inode = Inode {
            id,
            path: rel_path.clone(),
            kind: InodeKind::Dir {
                children: BTreeMap::new(),
            },
        };
        let attr = self.inode_attr(&inode);
        inner.inodes.insert(id, inode);
        inner.path_to_id.insert(rel_path.clone(), id);
        if let Some(Inode {
            kind: InodeKind::Dir { children },
            ..
        }) = inner.inodes.get_mut(&dirid)
        {
            children.insert(name, id);
        }

        inner.dirty_state.deleted.remove(&rel_path);
        inner.dirty_state.created_dirs.insert(rel_path);
        inner.flush_dirty_state(&self.session_dir);
        Ok((id, attr))
    }

    async fn remove(&self, dirid: fileid3, filename: &filename3) -> Result<(), nfsstat3> {
        let name = String::from_utf8_lossy(filename.as_ref()).to_string();
        let mut inner = self.inner.lock().await;
        let target_id = {
            let dir = inner.inodes.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let InodeKind::Dir { children } = &dir.kind else {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            };
            *children.get(&name).ok_or(nfsstat3::NFS3ERR_NOENT)?
        };

        if let Some(Inode {
            kind: InodeKind::Dir { children },
            ..
        }) = inner.inodes.get(&target_id)
        {
            if !children.is_empty() {
                return Err(nfsstat3::NFS3ERR_NOTEMPTY);
            }
        }

        if let Some(Inode {
            kind: InodeKind::Dir { children },
            ..
        }) = inner.inodes.get_mut(&dirid)
        {
            children.remove(&name);
        }
        let removed = inner.inodes.remove(&target_id).unwrap();
        inner.path_to_id.remove(&removed.path);

        if let Some(mfs) = inner.dirty_state.modified_files.remove(&removed.path) {
            for fname in mfs.dirty_pages.values() {
                let _ = fs::remove_file(self.pages_dir.join(fname));
            }
        }
        inner.dirty_state.created_dirs.remove(&removed.path);
        if inner.initial_paths.contains(&removed.path) {
            inner.dirty_state.deleted.insert(removed.path);
        }
        inner.flush_dirty_state(&self.session_dir);
        Ok(())
    }

    async fn rename(
        &self,
        from_dirid: fileid3,
        from_filename: &filename3,
        to_dirid: fileid3,
        to_filename: &filename3,
    ) -> Result<(), nfsstat3> {
        let from_name = String::from_utf8_lossy(from_filename.as_ref()).to_string();
        let to_name = String::from_utf8_lossy(to_filename.as_ref()).to_string();

        let (from_id, file_size) = {
            let inner = self.inner.lock().await;
            let fdir = inner
                .inodes
                .get(&from_dirid)
                .ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let InodeKind::Dir { children } = &fdir.kind else {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            };
            let from_id = *children.get(&from_name).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let inode = inner.inodes.get(&from_id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            match &inode.kind {
                InodeKind::File(f) => (from_id, f.size),
                InodeKind::Dir { .. } => return Err(nfsstat3::NFS3ERR_NOTSUPP),
            }
        };

        if file_size > 0 {
            let last_p = (file_size - 1) / PAGE_SIZE;
            self.ensure_file_pages_loaded(from_id, 0, last_p).await?;
        }

        let mut inner = self.inner.lock().await;
        let to_dir_path = {
            let tdir = inner.inodes.get(&to_dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let InodeKind::Dir { .. } = &tdir.kind else {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            };
            tdir.path.clone()
        };
        let to_path = join_rel(&to_dir_path, &to_name);

        let from_path = inner
            .inodes
            .get(&from_id)
            .ok_or(nfsstat3::NFS3ERR_NOENT)?
            .path
            .clone();
        if from_path == to_path {
            return Ok(());
        }

        // Remove any existing file at destination
        let existing_dst_id = {
            let tdir = &inner.inodes[&to_dirid];
            if let InodeKind::Dir { children } = &tdir.kind {
                children.get(&to_name).copied()
            } else {
                None
            }
        };
        if let Some(dst_id) = existing_dst_id {
            if let Some(Inode {
                kind: InodeKind::Dir { .. },
                ..
            }) = inner.inodes.get(&dst_id)
            {
                return Err(nfsstat3::NFS3ERR_ISDIR);
            }
            inner.inodes.remove(&dst_id);
            inner.path_to_id.remove(&to_path);
            if let Some(mfs) = inner.dirty_state.modified_files.remove(&to_path) {
                for fname in mfs.dirty_pages.values() {
                    let _ = fs::remove_file(self.pages_dir.join(fname));
                }
            }
            if inner.initial_paths.contains(&to_path) {
                inner.dirty_state.deleted.insert(to_path.clone());
            }
        }

        // Detach from source dir, attach to target dir
        if let Some(Inode {
            kind: InodeKind::Dir { children },
            ..
        }) = inner.inodes.get_mut(&from_dirid)
        {
            children.remove(&from_name);
        }
        if let Some(Inode {
            kind: InodeKind::Dir { children },
            ..
        }) = inner.inodes.get_mut(&to_dirid)
        {
            children.insert(to_name, from_id);
        }

        // Materialize all pages of moved file as dirty at new path
        let (size, mode, all_pages) = {
            let inode = inner.inodes.get_mut(&from_id).unwrap();
            inode.path = to_path.clone();
            let InodeKind::File(f) = &mut inode.kind else {
                unreachable!()
            };
            let mut materialized = HashMap::new();
            if f.size > 0 {
                let num_pages = f.size.div_ceil(PAGE_SIZE);
                for p in 0..num_pages {
                    let data = f
                        .dirty_cow
                        .get(&p)
                        .or_else(|| f.clean_cache.get(&p))
                        .cloned()
                        .unwrap_or_default();
                    materialized.insert(p, data);
                }
            }
            f.base_page_start = None;
            f.base_size = 0;
            f.inherited_deltas.clear();
            f.clean_cache.clear();
            f.dirty_cow = materialized.clone();
            (f.size, f.mode, materialized)
        };

        inner.path_to_id.remove(&from_path);
        inner.path_to_id.insert(to_path.clone(), from_id);

        if let Some(mfs) = inner.dirty_state.modified_files.remove(&from_path) {
            for fname in mfs.dirty_pages.values() {
                let _ = fs::remove_file(self.pages_dir.join(fname));
            }
        }
        if inner.initial_paths.contains(&from_path) {
            inner.dirty_state.deleted.insert(from_path);
        }

        inner.dirty_state.modified_files.insert(
            to_path.clone(),
            ModifiedFileState {
                size,
                mode,
                dirty_pages: BTreeMap::new(),
            },
        );
        for (p, buf) in all_pages {
            self.persist_dirty_page(&mut inner, &to_path, size, mode, p, &buf);
        }
        inner.flush_dirty_state(&self.session_dir);
        Ok(())
    }

    async fn read(
        &self,
        id: fileid3,
        offset: u64,
        count: u32,
    ) -> Result<(Vec<u8>, bool), nfsstat3> {
        let file_size = {
            let inner = self.inner.lock().await;
            let inode = inner.inodes.get(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            match &inode.kind {
                InodeKind::File(f) => f.size,
                InodeKind::Dir { .. } => return Err(nfsstat3::NFS3ERR_ISDIR),
            }
        };

        if offset >= file_size || count == 0 {
            return Ok((Vec::new(), offset >= file_size));
        }
        let end = (offset + count as u64).min(file_size);
        let first_p = offset / PAGE_SIZE;
        let last_p = (end - 1) / PAGE_SIZE;

        self.ensure_file_pages_loaded(id, first_p, last_p).await?;

        let inner = self.inner.lock().await;
        let inode = inner.inodes.get(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let InodeKind::File(f) = &inode.kind else {
            return Err(nfsstat3::NFS3ERR_ISDIR);
        };
        let end = (offset + count as u64).min(f.size);
        if offset >= end {
            return Ok((Vec::new(), true));
        }
        let last_p = (end - 1) / PAGE_SIZE;

        let mut out = Vec::with_capacity((end - offset) as usize);
        for p in first_p..=last_p {
            let page_data = f
                .dirty_cow
                .get(&p)
                .or_else(|| f.clean_cache.get(&p))
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let p_start = p * PAGE_SIZE;
            let s = offset.saturating_sub(p_start) as usize;
            let e = (end - p_start).min(PAGE_SIZE) as usize;
            if s < page_data.len() {
                let avail_end = e.min(page_data.len());
                out.extend_from_slice(&page_data[s..avail_end]);
                if e > avail_end {
                    out.resize(out.len() + (e - avail_end), 0);
                }
            } else {
                out.resize(out.len() + (e - s), 0);
            }
        }
        Ok((out, end >= f.size))
    }

    async fn write(&self, id: fileid3, offset: u64, data: &[u8]) -> Result<fattr3, nfsstat3> {
        if data.is_empty() {
            return self.getattr(id).await;
        }
        let end = offset + data.len() as u64;
        let first_p = offset / PAGE_SIZE;
        let last_p = (end - 1) / PAGE_SIZE;

        self.ensure_file_pages_loaded(id, first_p, last_p).await?;

        let mut inner = self.inner.lock().await;
        let (path, new_size, mode, written_pages) = {
            let inode = inner.inodes.get_mut(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let path = inode.path.clone();
            let InodeKind::File(f) = &mut inode.kind else {
                return Err(nfsstat3::NFS3ERR_ISDIR);
            };
            let mut written = Vec::with_capacity((last_p - first_p + 1) as usize);
            for p in first_p..=last_p {
                if !f.dirty_cow.contains_key(&p) {
                    let base = f.clean_cache.get(&p).cloned().unwrap_or_default();
                    f.dirty_cow.insert(p, base);
                }
                let p_start = p * PAGE_SIZE;
                let page_buf = f.dirty_cow.get_mut(&p).unwrap();
                let dst_s = offset.saturating_sub(p_start) as usize;
                let dst_e = (end - p_start).min(PAGE_SIZE) as usize;
                if page_buf.len() < dst_e {
                    page_buf.resize(dst_e, 0);
                }
                let src_s = (p_start + dst_s as u64 - offset) as usize;
                page_buf[dst_s..dst_e].copy_from_slice(&data[src_s..src_s + (dst_e - dst_s)]);
                written.push((p, page_buf.clone()));
            }
            if end > f.size {
                f.size = end;
            }
            (path, f.size, f.mode, written)
        };

        for (p, buf) in written_pages {
            self.persist_dirty_page(&mut inner, &path, new_size, mode, p, &buf);
        }
        inner.flush_dirty_state(&self.session_dir);

        let inode = &inner.inodes[&id];
        Ok(self.inode_attr(inode))
    }

    async fn readdir(
        &self,
        dirid: fileid3,
        start_after: fileid3,
        max_entries: usize,
    ) -> Result<ReadDirResult, nfsstat3> {
        let inner = self.inner.lock().await;
        let dir = inner.inodes.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let InodeKind::Dir { children } = &dir.kind else {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        };

        let mut entries: Vec<DirEntry> = children
            .iter()
            .filter(|(_, &cid)| cid > start_after)
            .map(|(name, &cid)| DirEntry {
                fileid: cid,
                name: name.as_bytes().into(),
                attr: self.inode_attr(&inner.inodes[&cid]),
            })
            .collect();
        entries.sort_by_key(|e| e.fileid);
        let end = entries.len() <= max_entries;
        entries.truncate(max_entries);
        Ok(ReadDirResult { entries, end })
    }

    async fn symlink(
        &self,
        _: fileid3,
        _: &filename3,
        _: &nfspath3,
        _: &sattr3,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        Err(nfsstat3::NFS3ERR_NOTSUPP)
    }

    async fn readlink(&self, _: fileid3) -> Result<nfspath3, nfsstat3> {
        Err(nfsstat3::NFS3ERR_NOTSUPP)
    }
}
