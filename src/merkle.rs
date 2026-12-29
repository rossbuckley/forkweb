use crate::format::PAGE_SIZE;
use anyhow::{anyhow, bail, Context, Result};
use reqwest::Client;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use tokio::sync::RwLock;
use tokio::task::JoinSet;

pub fn hash_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// Builds a binary Merkle tree file for a packed blob and returns `(blob_size, leaf_cap, root_hex)`.
pub fn build_merkle(blob_path: &Path, merkle_out: &Path) -> Result<(u64, usize, String)> {
    let mut f = File::open(blob_path)?;
    let blob_size = f.metadata()?.len();
    let total_pages = blob_size.div_ceil(PAGE_SIZE).max(1) as usize;
    let leaf_cap = total_pages.next_power_of_two();

    let mut tree = vec![[0u8; 32]; 2 * leaf_cap];
    let mut buf = vec![0u8; PAGE_SIZE as usize];
    if blob_size == 0 {
        tree[leaf_cap] = Sha256::digest([]).into();
    } else {
        for i in 0..total_pages {
            let n = f.read(&mut buf)?;
            tree[leaf_cap + i] = Sha256::digest(&buf[..n]).into();
        }
    }
    for i in (1..leaf_cap).rev() {
        tree[i] = hash_pair(&tree[2 * i], &tree[2 * i + 1]);
    }

    let mut out = File::create(merkle_out)?;
    for node in &tree {
        out.write_all(node)?;
    }
    Ok((blob_size, leaf_cap, hex::encode(tree[1])))
}

pub struct MerkleCache {
    leaf_cap: usize,
    verified: RwLock<HashMap<usize, [u8; 32]>>,
}

impl MerkleCache {
    pub fn new(leaf_cap: usize, root_hex: &str) -> Result<Self> {
        let root_vec = hex::decode(root_hex).context("invalid merkle_root hex")?;
        let root: [u8; 32] = root_vec
            .try_into()
            .map_err(|_| anyhow!("merkle_root must be 32 bytes"))?;
        let mut map = HashMap::new();
        map.insert(1, root);
        Ok(Self {
            leaf_cap,
            verified: RwLock::new(map),
        })
    }

    /// Fetches up to the top 10 levels (nodes 1..2048, max 64 KB) in 1 RTT
    /// and verifies every internal node bottom-up against `merkle_root`.
    pub async fn warm_top_levels(&self, client: &Client, merkle_url: &str) -> Result<usize> {
        let top_cap = (2 * self.leaf_cap).min(2048);
        if top_cap <= 2 {
            return Ok(1);
        }
        let start = 32u64;
        let end = (top_cap * 32 - 1) as u64;
        let bytes = client
            .get(merkle_url)
            .header("Range", format!("bytes={}-{}", start, end))
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;

        let expected_len = (top_cap - 1) * 32;
        if bytes.len() != expected_len {
            bail!(
                "merkle prefix length mismatch: got {}, expected {}",
                bytes.len(),
                expected_len
            );
        }

        let node = |i: usize| -> [u8; 32] {
            let off = (i - 1) * 32;
            bytes[off..off + 32].try_into().unwrap()
        };

        let expected_root = *self.verified.read().await.get(&1).unwrap();
        if node(1) != expected_root {
            bail!("MERKLE TAMPER DETECTED in top-level root");
        }
        for i in 1..(top_cap / 2) {
            if hash_pair(&node(2 * i), &node(2 * i + 1)) != node(i) {
                bail!("MERKLE TAMPER DETECTED at internal node {}", i);
            }
        }

        let mut verified = self.verified.write().await;
        for i in 1..top_cap {
            verified.insert(i, node(i));
        }
        Ok(top_cap - 1)
    }

    /// Computes only the external boundary sibling indices needed to verify `start_page..=end_page`.
    pub async fn plan_span(&self, start_page: u64, end_page: u64) -> Vec<usize> {
        let verified = self.verified.read().await;
        let mut missing = Vec::new();
        let mut lo = self.leaf_cap + start_page as usize;
        let mut hi = self.leaf_cap + end_page as usize;

        loop {
            if (lo..=hi).all(|i| verified.contains_key(&i)) {
                break;
            }
            if lo % 2 == 1 && !verified.contains_key(&(lo - 1)) {
                missing.push(lo - 1);
            }
            if hi.is_multiple_of(2) && !verified.contains_key(&(hi + 1)) {
                missing.push(hi + 1);
            }
            lo /= 2;
            hi /= 2;
        }
        missing
    }

    /// Verifies a contiguous span of pages bottom-up against already-verified anchors
    /// and commits every newly proven node in the subtree to the cache.
    pub async fn verify_and_commit_span(
        &self,
        start_page: u64,
        end_page: u64,
        pages: &[(u64, Vec<u8>)],
        fetched: &HashMap<usize, [u8; 32]>,
    ) -> Result<()> {
        let mut computed: HashMap<usize, [u8; 32]> = HashMap::new();
        for (p, data) in pages {
            let leaf_idx = self.leaf_cap + *p as usize;
            computed.insert(leaf_idx, Sha256::digest(data).into());
        }

        let mut lo = self.leaf_cap + start_page as usize;
        let mut hi = self.leaf_cap + end_page as usize;

        {
            let verified_read = self.verified.read().await;
            loop {
                if (lo..=hi).all(|i| verified_read.contains_key(&i)) {
                    for i in lo..=hi {
                        if computed[&i] != verified_read[&i] {
                            bail!(
                                "MERKLE TAMPER DETECTED in pages {}..={}",
                                start_page,
                                end_page
                            );
                        }
                    }
                    break;
                }

                let pair_lo = lo & !1;
                let pair_hi = hi | 1;

                if pair_lo < lo {
                    let h = verified_read
                        .get(&pair_lo)
                        .or_else(|| fetched.get(&pair_lo))
                        .copied()
                        .ok_or_else(|| anyhow!("missing left sibling node {}", pair_lo))?;
                    computed.insert(pair_lo, h);
                }
                if pair_hi > hi {
                    let h = verified_read
                        .get(&pair_hi)
                        .or_else(|| fetched.get(&pair_hi))
                        .copied()
                        .ok_or_else(|| anyhow!("missing right sibling node {}", pair_hi))?;
                    computed.insert(pair_hi, h);
                }

                let mut left = pair_lo;
                while left <= pair_hi {
                    let parent_hash = hash_pair(&computed[&left], &computed[&(left + 1)]);
                    computed.insert(left / 2, parent_hash);
                    left += 2;
                }

                lo /= 2;
                hi /= 2;
            }
        }

        let mut verified_write = self.verified.write().await;
        verified_write.extend(computed);
        Ok(())
    }
}

async fn fetch_siblings(
    client: &Client,
    merkle_url: &str,
    missing: &[usize],
) -> Result<HashMap<usize, [u8; 32]>> {
    let mut set = JoinSet::new();
    for &sib_idx in missing {
        let client = client.clone();
        let url = merkle_url.to_string();
        set.spawn(async move {
            let start = (sib_idx * 32) as u64;
            let end = start + 31;
            let bytes = client
                .get(&url)
                .header("Range", format!("bytes={}-{}", start, end))
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?;
            let hash: [u8; 32] = bytes
                .as_ref()
                .try_into()
                .map_err(|_| anyhow!("invalid merkle node length for {}", sib_idx))?;
            Ok::<(usize, [u8; 32]), anyhow::Error>((sib_idx, hash))
        });
    }

    let mut out = HashMap::with_capacity(missing.len());
    while let Some(res) = set.join_next().await {
        let (idx, hash) = res??;
        out.insert(idx, hash);
    }
    Ok(out)
}

/// Fetches a contiguous span of pages in 1 HTTP Range request concurrently with only
/// the boundary Merkle siblings needed to verify the entire subtree in 1 RTT.
pub async fn fetch_and_verify_span(
    client: &Client,
    blob_url: &str,
    merkle_url: &str,
    blob_size: u64,
    start_page: u64,
    end_page: u64,
    cache: &MerkleCache,
) -> Result<Vec<(u64, Vec<u8>)>> {
    if start_page > end_page {
        return Ok(Vec::new());
    }
    let missing_siblings = cache.plan_span(start_page, end_page).await;

    let start_byte = start_page * PAGE_SIZE;
    let end_byte = ((end_page + 1) * PAGE_SIZE - 1).min(blob_size - 1);
    let expected_len = (end_byte - start_byte + 1) as usize;

    let span_fut = async {
        let bytes = client
            .get(blob_url)
            .header("Range", format!("bytes={}-{}", start_byte, end_byte))
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        if bytes.len() != expected_len {
            bail!(
                "short read on blob range {}-{}: got {} bytes, expected {}",
                start_byte,
                end_byte,
                bytes.len(),
                expected_len
            );
        }
        Ok::<Vec<u8>, anyhow::Error>(bytes.to_vec())
    };

    let sib_fut = async {
        if missing_siblings.is_empty() {
            Ok(HashMap::new())
        } else {
            fetch_siblings(client, merkle_url, &missing_siblings).await
        }
    };

    let (blob_bytes, fetched_sibs) = tokio::try_join!(span_fut, sib_fut)?;

    let mut pages = Vec::with_capacity((end_page - start_page + 1) as usize);
    for p in start_page..=end_page {
        let rel_start = ((p - start_page) * PAGE_SIZE) as usize;
        let rel_end = (rel_start + PAGE_SIZE as usize).min(blob_bytes.len());
        pages.push((p, blob_bytes[rel_start..rel_end].to_vec()));
    }

    cache
        .verify_and_commit_span(start_page, end_page, &pages, &fetched_sibs)
        .await?;
    Ok(pages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn span_verification_accepts_valid_and_rejects_bitflip() {
        let dir = std::env::temp_dir().join(format!("fw-merkle-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let blob_path = dir.join("test.blob");
        let merkle_path = dir.join("test.merkle");

        let mut raw = vec![0u8; (PAGE_SIZE * 5) as usize];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        std::fs::write(&blob_path, &raw).unwrap();

        let (_, leaf_cap, root_hex) = build_merkle(&blob_path, &merkle_path).unwrap();
        let tree_bytes = std::fs::read(&merkle_path).unwrap();
        let read_node =
            |idx: usize| -> [u8; 32] { tree_bytes[idx * 32..(idx + 1) * 32].try_into().unwrap() };

        let cache = MerkleCache::new(leaf_cap, &root_hex).unwrap();
        let missing = cache.plan_span(1, 3).await;
        let fetched: HashMap<usize, [u8; 32]> =
            missing.into_iter().map(|i| (i, read_node(i))).collect();

        let mut pages = vec![
            (1, raw[4096..8192].to_vec()),
            (2, raw[8192..12288].to_vec()),
            (3, raw[12288..16384].to_vec()),
        ];

        cache
            .verify_and_commit_span(1, 3, &pages, &fetched)
            .await
            .unwrap();

        // Subsequent lookup on an already-verified page needs zero siblings
        assert!(cache.plan_span(2, 2).await.is_empty());

        // Plant a 1-bit flip on page 2 and verify deterministic rejection
        pages[1].1[77] ^= 0x01;
        let err = cache.verify_and_commit_span(1, 3, &pages, &fetched).await;
        assert!(err.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
