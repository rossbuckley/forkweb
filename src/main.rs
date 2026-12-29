mod format;
mod merkle;
mod storage;
mod vfs;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use format::{
    replay_manifest_chain, DeltaPage, FileDelta, FileEntry, Manifest, ResolvedChain,
    SessionDirtyState, SessionMeta, PAGE_SIZE,
};
use merkle::MerkleCache;
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use reqwest::Client;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use storage::{ObjectReader, StorageTarget};
use vfs::ForkWebVfs;

#[derive(Parser)]
#[command(name = "forkweb", about = "URL-addressable live compute state")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a command; on failure, pack a file or directory into a .fw static object
    Wrap {
        /// File or directory to snapshot on failure
        #[arg(long)]
        state: PathBuf,
        /// Destination: local directory, http(s):// PUT base, or s3://bucket/prefix
        #[arg(long, alias = "out-dir")]
        out: String,
        /// Public base URL written into the manifest (optional for http(s):// and s3://)
        #[arg(long)]
        base_url: Option<String>,
        /// Optional manifest filename prefix (default: base)
        #[arg(long, default_value = "base")]
        name: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Mount a .fw URL over zero-sudo NFSv3 and run a shell or --exec command
    Open {
        url: String,
        #[arg(long, default_value = "/tmp/fw-mount")]
        mount: PathBuf,
        /// Optional non-interactive command to execute inside the mount via `sh -c`
        #[arg(long)]
        exec: Option<String>,
    },
    /// Push local CoW changes as a tiny child .fw fork
    Push {
        /// Destination: local directory, http(s):// PUT base, or s3://bucket/prefix
        #[arg(long, alias = "out-dir")]
        out: String,
        /// Public base URL written into the manifest (optional for http(s):// and s3://)
        #[arg(long)]
        base_url: Option<String>,
        /// Optional fork filename prefix (defaults to content-addressed fork-<hash>)
        #[arg(long)]
        name: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Wrap {
            state,
            out,
            base_url,
            name,
            command,
        } => cmd_wrap(&state, &out, base_url.as_deref(), &name, &command).await,
        Cmd::Open { url, mount, exec } => cmd_open(&url, &mount, exec.as_deref()).await,
        Cmd::Push {
            out,
            base_url,
            name,
        } => cmd_push(&out, base_url.as_deref(), name.as_deref()).await,
    }
}

async fn resolve_chain(reader: &ObjectReader, url: &str) -> Result<ResolvedChain> {
    let mut chain: Vec<Manifest> = Vec::new();
    let mut visited = HashSet::new();
    let mut cur_url = url.to_string();

    loop {
        if !visited.insert(cur_url.clone()) {
            bail!("Cycle detected in parent_url chain at {}", cur_url);
        }
        if chain.len() >= 64 {
            bail!("Fork chain depth exceeded limit (64)");
        }
        let m: Manifest = reader
            .get_json(&cur_url)
            .await
            .with_context(|| format!("failed to fetch manifest {}", cur_url))?;
        let next = m.parent_url.clone();
        chain.push(m);
        match next {
            Some(p) => cur_url = p,
            None => break,
        }
    }

    replay_manifest_chain(chain)
}

fn is_os_junk(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name == ".DS_Store" || name.starts_with("._")
}

fn collect_tree(
    root: &Path,
    cur: &Path,
    dirs: &mut BTreeSet<String>,
    files: &mut Vec<(String, PathBuf, u32)>,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(cur)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git" || is_os_junk(&name_str) {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            dirs.insert(rel);
            collect_tree(root, &path, dirs, files)?;
        } else if meta.is_file() {
            let mode = meta.permissions().mode() & 0o777;
            files.push((rel, path, if mode == 0 { 0o644 } else { mode }));
        }
    }
    Ok(())
}

fn pack_state(
    state: &Path,
    blob_out: &Path,
) -> Result<(BTreeMap<String, FileEntry>, BTreeSet<String>)> {
    let mut dirs = BTreeSet::new();
    let mut raw_files = Vec::new();

    if state.is_dir() {
        collect_tree(state, state, &mut dirs, &mut raw_files)?;
    } else if state.is_file() {
        let name = state
            .file_name()
            .context("invalid state path")?
            .to_string_lossy()
            .to_string();
        let mode = fs::metadata(state)?.permissions().mode() & 0o777;
        raw_files.push((
            name,
            state.to_path_buf(),
            if mode == 0 { 0o644 } else { mode },
        ));
    } else {
        bail!("state path does not exist: {}", state.display());
    }

    let mut blob = File::create(blob_out)?;
    let mut entries = BTreeMap::new();
    let mut page_cursor = 0u64;
    let zero_pad = [0u8; PAGE_SIZE as usize];

    for (rel, path, mode) in raw_files {
        let size = fs::metadata(&path)?.len();
        let base_page_start = if size > 0 {
            let mut src = File::open(&path)?;
            std::io::copy(&mut src, &mut blob)?;
            let rem = (size % PAGE_SIZE) as usize;
            if rem != 0 {
                blob.write_all(&zero_pad[..PAGE_SIZE as usize - rem])?;
            }
            let start = page_cursor;
            page_cursor += size.div_ceil(PAGE_SIZE);
            Some(start)
        } else {
            None
        };
        entries.insert(
            rel,
            FileEntry {
                size,
                mode,
                base_page_start,
            },
        );
    }
    blob.flush()?;
    Ok((entries, dirs))
}

async fn cmd_wrap(
    state: &Path,
    out: &str,
    base_url: Option<&str>,
    name: &str,
    command: &[String],
) -> Result<()> {
    let status = Command::new(&command[0]).args(&command[1..]).status()?;
    if status.success() {
        return Ok(());
    }

    let target = StorageTarget::parse(out, base_url)?;
    let staging = PathBuf::from(format!("/tmp/fw-wrap-{}", std::process::id()));
    fs::create_dir_all(&staging)?;

    let blob_name = format!("{}.fw.blob", name);
    let merkle_name = format!("{}.fw.merkle", name);
    let manifest_name = format!("{}.fw.json", name);

    let blob_path = staging.join(&blob_name);
    let merkle_path = staging.join(&merkle_name);

    let (files, dirs) = pack_state(state, &blob_path)?;
    let (blob_size, leaf_cap, merkle_root) = merkle::build_merkle(&blob_path, &merkle_path)?;

    let manifest = Manifest {
        version: 2,
        page_size: PAGE_SIZE,
        blob_size,
        leaf_cap,
        merkle_root: merkle_root.clone(),
        blob_url: target.public_url(&blob_name),
        merkle_url: target.public_url(&merkle_name),
        parent_url: None,
        files,
        dirs,
        file_deltas: BTreeMap::new(),
        deleted: BTreeSet::new(),
        created_dirs: BTreeSet::new(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

    let client = Client::builder().build()?;
    target
        .put_file(&client, &blob_name, &blob_path, "application/octet-stream")
        .await?;
    target
        .put_file(
            &client,
            &merkle_name,
            &merkle_path,
            "application/octet-stream",
        )
        .await?;
    target
        .put_bytes(&client, &manifest_name, manifest_bytes, "application/json")
        .await?;
    let _ = fs::remove_dir_all(&staging);

    let manifest_url = target.public_url(&manifest_name);
    eprintln!(
        "\n[ForkWeb] Command failed (exit {:?}). Captured {} files ({:.2} MB).",
        status.code(),
        manifest.files.len(),
        blob_size as f64 / 1e6
    );
    eprintln!("[ForkWeb] Merkle root: {}...", &merkle_root[..16]);
    eprintln!(
        "[ForkWeb] Mount exact state:\n  forkweb open {}",
        manifest_url
    );
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(target_os = "macos")]
fn mount_local_nfs(port: u16, mount: &Path) -> Result<()> {
    let opts = format!(
        "locallocks,vers=3,tcp,rsize=65536,wsize=65536,readahead=0,actimeo=120,port={},mountport={}",
        port, port
    );
    let status = Command::new("mount_nfs")
        .args(["-o", &opts, "127.0.0.1:/"])
        .arg(mount)
        .status()?;
    if !status.success() {
        bail!("mount_nfs failed");
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn unmount_local_nfs(_mount: &Path) {}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn mount_local_nfs(port: u16, mount: &Path) -> Result<()> {
    let opts = format!(
        "nolock,vers=3,tcp,rsize=65536,wsize=65536,actimeo=120,port={},mountport={}",
        port, port
    );
    let status = if is_root() {
        Command::new("mount")
            .args(["-t", "nfs", "-o", &opts, "127.0.0.1:/"])
            .arg(mount)
            .status()?
    } else {
        Command::new("sudo")
            .args(["mount", "-t", "nfs", "-o", &opts, "127.0.0.1:/"])
            .arg(mount)
            .status()?
    };
    if !status.success() {
        bail!("Linux NFS mount failed (ensure nfs-common is installed)");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn unmount_local_nfs(mount: &Path) {
    let run_umount = |flag: Option<&str>| -> bool {
        let mut cmd = if is_root() {
            Command::new("umount")
        } else {
            let mut c = Command::new("sudo");
            c.arg("umount");
            c
        };
        if let Some(f) = flag {
            cmd.arg(f);
        }
        cmd.arg(mount)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    for attempt in 0..5 {
        if run_umount(None) {
            break;
        }
        if attempt == 4 {
            let _ = run_umount(Some("-l"));
        } else {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn mount_local_nfs(_port: u16, _mount: &Path) -> Result<()> {
    bail!("forkweb open is only supported on macOS and Linux");
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn unmount_local_nfs(_mount: &Path) {}

async fn cmd_open(url: &str, mount: &Path, exec: Option<&str>) -> Result<()> {
    let client = Client::builder().build()?;
    let reader = ObjectReader::new(client);
    let chain = resolve_chain(&reader, url).await?;
    let merkle_cache = Arc::new(MerkleCache::new(
        chain.base.leaf_cap,
        &chain.base.merkle_root,
    )?);
    merkle_cache
        .warm_top_levels(&reader, &chain.base.merkle_url)
        .await?;

    let session_dir = PathBuf::from(format!("/tmp/fw-session-{}", std::process::id()));
    let pages_dir = session_dir.join("pages");
    fs::create_dir_all(&pages_dir)?;
    fs::write(
        session_dir.join("session.json"),
        serde_json::to_string_pretty(&SessionMeta {
            manifest_url: url.to_string(),
            base_merkle_root: chain.base.merkle_root.clone(),
            base_merkle_url: chain.base.merkle_url.clone(),
            base_blob_size: chain.base.blob_size,
            base_leaf_cap: chain.base.leaf_cap,
        })?,
    )?;

    fs::create_dir_all(mount)?;
    let _ = Command::new("umount").args(["-f"]).arg(mount).output();

    let file_count = chain.files.len();
    let total_bytes: u64 = chain.files.values().map(|f| f.size).sum();
    let depth = chain.depth;
    let inherited_pages: usize = chain.files.values().map(|f| f.deltas.len()).sum();
    let root_short = chain.base.merkle_root[..12].to_string();

    let vfs = ForkWebVfs::new(chain, merkle_cache, reader, session_dir.clone(), pages_dir);
    let listener = NFSTcpListener::bind("127.0.0.1:0", vfs).await?;
    let port = listener.get_listen_port();
    let server_handle = tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });

    mount_local_nfs(port, mount)?;

    eprintln!(
        "[ForkWeb] Mounted {} files ({:.1} MB, chain depth {}, {} inherited delta pages, root {}...) at {}",
        file_count,
        total_bytes as f64 / 1e6,
        depth,
        inherited_pages,
        root_short,
        mount.display()
    );

    let child_status = if let Some(cmd_str) = exec {
        Command::new("/bin/sh")
            .args(["-c", cmd_str])
            .current_dir(mount)
            .env("FORKWEB_SESSION_DIR", &session_dir)
            .status()?
    } else {
        eprintln!(
            "[ForkWeb] Dropping into shell. Run `forkweb push` to publish your CoW fork, or `exit` to unmount."
        );
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".to_string());
        Command::new(shell)
            .current_dir(mount)
            .env("FORKWEB_SESSION_DIR", &session_dir)
            .status()?
    };

    for attempt in 0..5 {
        if Command::new("umount")
            .arg(mount)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            break;
        }
        if attempt == 4 {
            let _ = Command::new("umount").args(["-f"]).arg(mount).output();
        } else {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    server_handle.abort();
    let _ = fs::remove_dir_all(&session_dir);
    eprintln!("[ForkWeb] Unmounted cleanly.");

    if exec.is_some() && !child_status.success() {
        std::process::exit(child_status.code().unwrap_or(1));
    }
    Ok(())
}

async fn cmd_push(out: &str, base_url: Option<&str>, name: Option<&str>) -> Result<()> {
    let session_dir = PathBuf::from(
        std::env::var("FORKWEB_SESSION_DIR").context("Not inside a `forkweb open` shell")?,
    );
    let meta: SessionMeta =
        serde_json::from_str(&fs::read_to_string(session_dir.join("session.json"))?)?;
    let dirty_state_path = session_dir.join("dirty_state.json");
    let dirty_state: SessionDirtyState = if dirty_state_path.exists() {
        serde_json::from_str(&fs::read_to_string(&dirty_state_path)?)?
    } else {
        SessionDirtyState::default()
    };

    let target = StorageTarget::parse(out, base_url)?;
    let pages_dir = session_dir.join("pages");

    let mut blob_buf = Vec::new();
    let mut file_deltas = BTreeMap::new();
    let mut total_pages = 0usize;
    let mut id_hasher = Sha256::new();
    id_hasher.update(meta.manifest_url.as_bytes());

    for (path, mfs) in &dirty_state.modified_files {
        if is_os_junk(path) {
            continue;
        }
        id_hasher.update(path.as_bytes());
        id_hasher.update(mfs.size.to_le_bytes());
        let mut pages = BTreeMap::new();
        for (&page_idx, fname) in &mfs.dirty_pages {
            let mut bytes = fs::read(pages_dir.join(fname))?;
            let max_valid = (mfs.size.saturating_sub(page_idx * PAGE_SIZE)).min(PAGE_SIZE) as usize;
            if bytes.len() > max_valid {
                bytes.truncate(max_valid);
            }
            let offset = blob_buf.len() as u64;
            let length = bytes.len() as u64;
            let sha256 = hex::encode(Sha256::digest(&bytes));
            blob_buf.extend_from_slice(&bytes);
            id_hasher.update(page_idx.to_le_bytes());
            id_hasher.update(sha256.as_bytes());
            pages.insert(
                page_idx,
                DeltaPage {
                    offset,
                    length,
                    sha256,
                },
            );
            total_pages += 1;
        }
        file_deltas.insert(
            path.clone(),
            FileDelta {
                size: mfs.size,
                mode: mfs.mode,
                pages,
            },
        );
    }
    let deleted: BTreeSet<String> = dirty_state
        .deleted
        .into_iter()
        .filter(|p| !is_os_junk(p))
        .collect();
    for del in &deleted {
        id_hasher.update(b"DEL:");
        id_hasher.update(del.as_bytes());
    }
    for dir in &dirty_state.created_dirs {
        id_hasher.update(b"DIR:");
        id_hasher.update(dir.as_bytes());
    }

    let prefix = match name {
        Some(n) => n.to_string(),
        None => format!("fork-{}", &hex::encode(id_hasher.finalize())[..8]),
    };
    let blob_name = format!("{}.fw.blob", prefix);
    let manifest_name = format!("{}.fw.json", prefix);

    let child = Manifest {
        version: 2,
        page_size: PAGE_SIZE,
        blob_size: meta.base_blob_size,
        leaf_cap: meta.base_leaf_cap,
        merkle_root: meta.base_merkle_root,
        blob_url: target.public_url(&blob_name),
        merkle_url: meta.base_merkle_url,
        parent_url: Some(meta.manifest_url),
        files: BTreeMap::new(),
        dirs: BTreeSet::new(),
        file_deltas,
        deleted,
        created_dirs: dirty_state.created_dirs,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&child)?;
    let delta_kb = blob_buf.len() as f64 / 1024.0;

    let client = Client::builder().build()?;
    target
        .put_bytes(&client, &blob_name, blob_buf, "application/octet-stream")
        .await?;
    target
        .put_bytes(&client, &manifest_name, manifest_bytes, "application/json")
        .await?;

    let manifest_url = target.public_url(&manifest_name);
    println!(
        "[ForkWeb] Pushed {} dirty pages across {} files ({} deleted, {:.1} KB delta) -> {}",
        total_pages,
        child.file_deltas.len(),
        child.deleted.len(),
        delta_kb,
        manifest_url
    );
    Ok(())
}
