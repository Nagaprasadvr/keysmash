use sha2::{Digest, Sha256};

const WORDS: &[&str] = &[
    "", "password", "123456", "12345678", "secret", "seed", "test", "hello", "hello world", "key",
    "private key", "bitcoin", "satoshi", "satoshi nakamoto", "abc", "qwerty", "letmein", "admin",
    "correct horse battery staple", "the quick brown fox jumps over the lazy dog",
];

/// Low-entropy 32-byte seeds: repeated bytes, counters, brainwallet hashes, then integers 1..ints
/// (big- and little-endian). Lazy, so a deep `--depth` never materialises the list.
pub fn seeds(ints: u64) -> impl Iterator<Item = [u8; 32]> {
    let repeated = (0..=255u8).map(|b| [b; 32]);
    let counters = [std::array::from_fn(|i| i as u8), std::array::from_fn(|i| i as u8 + 1)];
    let words = WORDS.iter().map(|w| -> [u8; 32] { Sha256::digest(w.as_bytes()).into() });
    let ints = (1..ints).flat_map(|n| {
        let (mut be, mut le) = ([0u8; 32], [0u8; 32]);
        be[24..].copy_from_slice(&n.to_be_bytes());
        le[..8].copy_from_slice(&n.to_le_bytes());
        [be, le]
    });
    repeated.chain(counters).chain(words).chain(ints)
}

/// Linear seed searches cost one keygen per candidate, so `--depth` is capped here (2^25 keygens).
pub const MAX_SEED_BITS: u32 = 24;

/// Integer-seed bits for a scheme: its default, or `--depth` capped at `MAX_SEED_BITS`.
pub fn seed_bits(depth: Option<u32>, default: u32) -> u32 {
    depth.map_or(default, |d| d.min(MAX_SEED_BITS))
}

/// Number of items `seeds(ints)` yields.
pub fn seed_count(ints: u64) -> u64 {
    258 + WORDS.len() as u64 + 2 * ints.saturating_sub(1)
}

/// Seed-search progress for the spinner, refreshed every 4096 candidates.
pub fn tick(i: usize, total: u64) {
    if i.is_multiple_of(4096) {
        crate::spinner::status(format!("weak seeds {}%", i as u64 * 100 / total.max(1)));
    }
}

/// Random bytes almost never have fewer than len/4 distinct values (capped: only 256 exist).
pub fn low_entropy(b: &[u8]) -> bool {
    let mut seen = [false; 256];
    b.iter().for_each(|&x| seen[x as usize] = true);
    seen.iter().filter(|&&s| s).count() < (b.len() / 4).clamp(2, 128)
}
