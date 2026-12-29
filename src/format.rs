use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const PAGE_SIZE: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub size: u64,
    pub mode: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_page_start: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeltaPage {
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDelta {
    pub size: u64,
    pub mode: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pages: BTreeMap<u64, DeltaPage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub page_size: u64,
    pub blob_size: u64,
    pub leaf_cap: usize,
    pub merkle_root: String,
    pub blob_url: String,
    pub merkle_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, FileEntry>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dirs: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub file_deltas: BTreeMap<String, FileDelta>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub deleted: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub created_dirs: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedDelta {
    pub blob_url: String,
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct ResolvedFile {
    pub size: u64,
    pub mode: u32,
    pub base_page_start: Option<u64>,
    pub base_size: u64,
    pub deltas: HashMap<u64, ResolvedDelta>,
}

#[derive(Debug, Clone)]
pub struct ResolvedChain {
    pub base: Manifest,
    pub depth: usize,
    pub files: BTreeMap<String, ResolvedFile>,
    pub dirs: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMeta {
    pub manifest_url: String,
    pub base_merkle_root: String,
    pub base_merkle_url: String,
    pub base_blob_size: u64,
    pub base_leaf_cap: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModifiedFileState {
    pub size: u64,
    pub mode: u32,
    pub dirty_pages: BTreeMap<u64, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionDirtyState {
    pub modified_files: BTreeMap<String, ModifiedFileState>,
    pub deleted: BTreeSet<String>,
    pub created_dirs: BTreeSet<String>,
}

pub fn add_parent_dirs(dirs: &mut BTreeSet<String>, path: &str) {
    let mut cur = path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        dirs.insert(parent.to_string());
        cur = parent;
    }
}

/// Replays a chain of manifests ordered `[tip, ..., base]` into a single resolved virtual tree.
pub fn replay_manifest_chain(chain: Vec<Manifest>) -> Result<ResolvedChain> {
    if chain.is_empty() {
        bail!("empty manifest chain");
    }
    let base = chain.last().unwrap().clone();
    let depth = chain.len();

    let mut files: BTreeMap<String, ResolvedFile> = BTreeMap::new();
    let mut dirs: BTreeSet<String> = base.dirs.clone();

    for (path, entry) in &base.files {
        add_parent_dirs(&mut dirs, path);
        files.insert(
            path.clone(),
            ResolvedFile {
                size: entry.size,
                mode: entry.mode,
                base_page_start: entry.base_page_start,
                base_size: entry.size,
                deltas: HashMap::new(),
            },
        );
    }

    for m in chain.iter().rev().skip(1) {
        for del in &m.deleted {
            let prefix = format!("{}/", del);
            files.retain(|k, _| k != del && !k.starts_with(&prefix));
            dirs.retain(|k| k != del && !k.starts_with(&prefix));
        }

        for d in &m.created_dirs {
            dirs.insert(d.clone());
            add_parent_dirs(&mut dirs, d);
        }

        for (path, fd) in &m.file_deltas {
            add_parent_dirs(&mut dirs, path);
            let rf = files.entry(path.clone()).or_insert_with(|| ResolvedFile {
                size: fd.size,
                mode: fd.mode,
                base_page_start: None,
                base_size: 0,
                deltas: HashMap::new(),
            });
            if fd.size < rf.base_size {
                rf.base_size = fd.size;
            }
            rf.size = fd.size;
            rf.mode = fd.mode;
            rf.deltas.retain(|&p, _| p * PAGE_SIZE < fd.size);

            for (&page_idx, dp) in &fd.pages {
                if page_idx * PAGE_SIZE < fd.size {
                    rf.deltas.insert(
                        page_idx,
                        ResolvedDelta {
                            blob_url: m.blob_url.clone(),
                            offset: dp.offset,
                            length: dp.length,
                            sha256: dp.sha256.clone(),
                        },
                    );
                }
            }
        }
    }

    Ok(ResolvedChain {
        base,
        depth,
        files,
        dirs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_base() -> Manifest {
        let mut files = BTreeMap::new();
        files.insert(
            "state.db".into(),
            FileEntry {
                size: 8192,
                mode: 0o644,
                base_page_start: Some(0),
            },
        );
        files.insert(
            "fixtures/old.txt".into(),
            FileEntry {
                size: 100,
                mode: 0o644,
                base_page_start: Some(2),
            },
        );
        Manifest {
            version: 2,
            page_size: PAGE_SIZE,
            blob_size: 12288,
            leaf_cap: 4,
            merkle_root: "00".repeat(32),
            blob_url: "http://x/base.fw.blob".into(),
            merkle_url: "http://x/base.fw.merkle".into(),
            parent_url: None,
            files,
            dirs: BTreeSet::from(["fixtures".to_string()]),
            file_deltas: BTreeMap::new(),
            deleted: BTreeSet::new(),
            created_dirs: BTreeSet::new(),
        }
    }

    #[test]
    fn replays_multihop_delete_create_and_override() {
        let base = dummy_base();

        let mut f1_deltas = BTreeMap::new();
        f1_deltas.insert(
            "state.db".into(),
            FileDelta {
                size: 12288,
                mode: 0o644,
                pages: BTreeMap::from([(
                    2,
                    DeltaPage {
                        offset: 0,
                        length: 4096,
                        sha256: "aaa".into(),
                    },
                )]),
            },
        );
        f1_deltas.insert(
            "notes/fix.txt".into(),
            FileDelta {
                size: 12,
                mode: 0o644,
                pages: BTreeMap::from([(
                    0,
                    DeltaPage {
                        offset: 4096,
                        length: 12,
                        sha256: "bbb".into(),
                    },
                )]),
            },
        );

        let fork1 = Manifest {
            parent_url: Some("http://x/base.fw.json".into()),
            blob_url: "http://x/fork1.fw.blob".into(),
            files: BTreeMap::new(),
            dirs: BTreeSet::new(),
            file_deltas: f1_deltas,
            deleted: BTreeSet::from(["fixtures/old.txt".to_string()]),
            created_dirs: BTreeSet::from(["notes".to_string()]),
            ..base.clone()
        };

        let mut f2_deltas = BTreeMap::new();
        f2_deltas.insert(
            "state.db".into(),
            FileDelta {
                size: 12288,
                mode: 0o644,
                pages: BTreeMap::from([(
                    2,
                    DeltaPage {
                        offset: 0,
                        length: 4096,
                        sha256: "ccc".into(),
                    },
                )]),
            },
        );
        let fork2 = Manifest {
            parent_url: Some("http://x/fork1.fw.json".into()),
            blob_url: "http://x/fork2.fw.blob".into(),
            files: BTreeMap::new(),
            dirs: BTreeSet::new(),
            file_deltas: f2_deltas,
            deleted: BTreeSet::new(),
            created_dirs: BTreeSet::new(),
            ..base.clone()
        };

        let resolved = replay_manifest_chain(vec![fork2, fork1, base]).unwrap();
        assert_eq!(resolved.depth, 3);
        assert!(!resolved.files.contains_key("fixtures/old.txt"));
        assert!(resolved.files.contains_key("notes/fix.txt"));
        assert!(resolved.dirs.contains("notes"));
        let db = &resolved.files["state.db"];
        assert_eq!(db.size, 12288);
        assert_eq!(db.deltas[&2].sha256, "ccc");
        assert_eq!(db.deltas[&2].blob_url, "http://x/fork2.fw.blob");
    }
}
