# ForkWeb

Mount failing CI databases and multi-file test states from any URL (`s3://` or `https://`) in under a second over zero-`sudo` NFSv3, verify every 4 KB page against a 32-byte Merkle root, and push back tiny Copy-on-Write (CoW) delta forks.

## Why

When a CI job fails on a 100 MB+ SQLite database and fixture tree, debugging usually means downloading a giant artifact tarball, wiring paths manually, and repeating the loop if you want to share a repaired state. ForkWeb wraps failing state into a static 3-object bundle (`.fw.json`, `.fw.blob`, `.fw.merkle`) stored on S3, Cloudflare R2, or any HTTP Range server:

- **Lazy 1-RTT hydration:** Pre-warms the top 10 Merkle levels (64 KB) in 1 RTT, then faults only touched 64 KB spans with parallel subtree verification.
- **Unmodified local tools:** Plain `sqlite3`, `python3`, `pytest`, `mv`, `mkdir`, and `rm` work directly against the mount (`locallocks` on macOS—no FUSE, no SIP changes, no `sudo`).
- **Cryptographic tamper rejection:** Holds a single 32-byte `merkle_root` in RAM; a 1-bit flip in either the base blob or any child delta aborts with `disk I/O error`.
- **Zero-SDK S3 / R2 auth:** Native AWS SigV4 `GET Range`, streaming `PUT`, and constant-RAM S3 Multipart Upload (`CreateMultipartUpload` / `UploadPart` / `CompleteMultipartUpload` / `AbortMultipartUpload`).

## Measured Benchmarks (Apple Silicon macOS)

| Scenario | Result |
|---|---|
| 114.1 MB multi-file DB, 30 ms simulated WAN RTT (`open` + 500-row EOF `INSERT` + `mkdir`/`mv`/`rm` + `push` + `umount`) | **851 ms** |
| Private S3 (RustFS) cold `open` + SQLite `UPDATE` + `mkdir` + `push` (8.0 KB delta) | **210 ms** |
| Private S3 (RustFS) child fork `open` + 2-layer query verify | **100 ms** |
| Delta size for single-row SQLite fix on 114.1 MB DB | **8.0 KB** (0.007% of parent) |
| Planted 1-bit tamper on base blob or child delta | Deterministic `disk I/O error` |

## Install

### Build from source
```bash
cargo install --path .
```

### Homebrew (macOS Apple Silicon)
```bash
brew install rossbuckley/tap/forkweb
```

## Quickstart

### 1. Capture failing state (`forkweb wrap`)
```bash
forkweb wrap \
  --state ./test-state \
  --out s3://my-private-bucket/runs \
  --name pr-42 \
  -- pytest -q
```
If the command exits non-zero, ForkWeb packs `./test-state` into `pr-42.fw.blob`, `pr-42.fw.merkle`, and `pr-42.fw.json`, uploads them, and prints the exact mount command:
```text
forkweb open s3://my-private-bucket/runs/pr-42.fw.json
```

### 2. Mount, inspect, and push a CoW fork (`forkweb open` + `forkweb push`)
```bash
forkweb open s3://my-private-bucket/runs/pr-42.fw.json
```
Inside the mounted shell (or non-interactively via `--exec '...'`):
```bash
sqlite3 state.db "UPDATE events SET payload = 'fixed' WHERE id = 499999;"
forkweb push --out s3://my-private-bucket/runs
exit
```
Only dirty 4 KB pages, new files, and deletion tombstones are uploaded into a content-addressed `fork-<hash>.fw.json` pointing back to its `parent_url`. Fork chains can be arbitrarily deep (up to 64 hops).

## GitHub Actions (PR Failure Capture)

Drop [`examples/github-actions-pr-failure.yml`](examples/github-actions-pr-failure.yml) into any repository to automatically capture failing test state to S3 or Cloudflare R2 and post a sticky `forkweb open` command on the PR.

Configure these in **Settings → Secrets and variables → Actions**.

**Repository secrets** (under *Secrets*):

| Secret | Example |
|---|---|
| `FORKWEB_S3_ACCESS_KEY_ID` | R2 or IAM access key ID |
| `FORKWEB_S3_SECRET_ACCESS_KEY` | R2 or IAM secret access key |
| `FORKWEB_S3_ENDPOINT_URL` | `https://<account-id>.r2.cloudflarestorage.com` (omit for AWS S3) |

**Repository variables** (under *Variables*):

| Variable | Example |
|---|---|
| `FORKWEB_S3_BUCKET` | `my-ci-forkweb-bucket` |
| `FORKWEB_S3_REGION` | Optional; defaults to `auto` |

`FORKWEB_S3_BUCKET` must be a **variable**, not a secret: GitHub Actions redacts secret values from `$GITHUB_OUTPUT` and job summaries, which would silently drop the `forkweb open s3://...` mount command from PR comments and job summaries.

## Storage & Environment Variables

`--out` accepts:
- `s3://<bucket>/<prefix>` — Private S3 or Cloudflare R2 (emits `s3://` URLs unless `--base-url` or `FORKWEB_PUBLIC_BASE_URL` is set)
- `http(s)://<host>/<prefix>` — Plain HTTP `PUT` + `GET Range`
- `<local-dir>` — Local filesystem (requires `--base-url`)

| Variable | Purpose |
|---|---|
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | Required for `s3://` read/write |
| `AWS_SESSION_TOKEN` | Optional STS / GitHub OIDC session token |
| `AWS_ENDPOINT_URL` | Custom S3 endpoint (e.g. `https://<account>.r2.cloudflarestorage.com`) |
| `AWS_REGION` | Bucket region (defaults to `auto` when `AWS_ENDPOINT_URL` is set, else `us-east-1`) |
| `FORKWEB_PUBLIC_BASE_URL` | Optional public HTTPS base URL for generated manifests |
| `FORKWEB_PART_SIZE_BYTES` | Optional S3 multipart part size override (default `8388608` = 8 MiB) |

Empty or whitespace-only values are treated as unset, so optional variables can be passed through from CI (e.g. GitHub Actions omits unset secrets as `""`).

## `.fw` v2 Wire Format

- **`<name>.fw.json`** — Manifest with `merkle_root`, `blob_size`, `leaf_cap`, `files` (4 KB-aligned page offsets + modes), `dirs`, `parent_url`, `file_deltas`, `deleted`, and `created_dirs`.
- **`<name>.fw.blob`** — Packed 4 KB-aligned file contents (base) or packed dirty 4 KB pages (fork).
- **`<name>.fw.merkle`** — Complete binary SHA-256 Merkle tree (32 bytes/node, 1-indexed) verified on demand via HTTP `Range`.

## Development & Adversarial Verification

```bash
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
./scripts/adversarial_test.sh
```
For the full 114 MB stress run: `FW_ROWS=500000 ./scripts/adversarial_test.sh`.
