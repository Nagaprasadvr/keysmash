use super::{repeated_randomness, verified};
use crate::{Findings, Input, Sev, weak};
use fn_dsa::{DomainContext, HASH_ID_RAW, VerifyingKey, VerifyingKeyStandard};

const Q: u32 = 12289;

/// Round-3 key: header 0x0n, then 2^logn coefficients packed as 14-bit big-endian values, each < q.
fn round3_key_ok(pk: &[u8], logn: u8) -> bool {
    if pk.first() != Some(&logn) || pk.len() != 1 + (14usize << logn) / 8 {
        return false;
    }
    let (mut acc, mut bits) = (0u32, 0);
    for &b in &pk[1..] {
        acc = (acc << 8 | b as u32) & 0x3fffff;
        bits += 8;
        if bits >= 14 {
            bits -= 14;
            if (acc >> bits) & 0x3fff >= Q {
                return false;
            }
        }
    }
    true
}

/// Round-3 Falcon (liboqs / PQClean), compressed or padded signatures.
fn round3_verify(inp: &Input, logn: u8, msg: &[u8], sig: &[u8]) -> bool {
    use pqcrypto_falcon::{falcon512, falcon1024, falconpadded512, falconpadded1024};
    use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
    macro_rules! v {
        ($m:ident) => {
            match ($m::PublicKey::from_bytes(&inp.pk), $m::DetachedSignature::from_bytes(sig)) {
                (Ok(pk), Ok(s)) => $m::verify_detached_signature(&s, msg, &pk).is_ok(),
                _ => false,
            }
        };
    }
    if logn == 9 { v!(falcon512) || v!(falconpadded512) } else { v!(falcon1024) || v!(falconpadded1024) }
}

/// Falcon round 3 (`fips206 = false`) or FN-DSA, FIPS 206 draft (`true`). Their key encodings
/// differ, but both put a 40-byte salt after the signature's header byte.
pub fn run(inp: &Input, logn: u8, f: &mut Findings, fips206: bool) {
    let vk = VerifyingKeyStandard::decode(&inp.pk).filter(|_| inp.pk.first() == Some(&logn));
    if if fips206 { vk.is_none() } else { !round3_key_ok(&inp.pk, logn) } {
        return f.add(Sev::High, "public key", format!("bad header, length or coefficient ≥ q (want logn = {logn})"));
    }
    f.add(Sev::Ok, "public key", "well-formed, coefficients < q");
    if weak::low_entropy(&inp.pk[1..]) {
        f.add(Sev::High, "public key", "h is low-entropy: not a real NTRU public key");
    }
    for (i, (msg, sig)) in inp.items.iter().enumerate() {
        let ok = match &vk {
            Some(vk) if fips206 => vk.verify(sig, &DomainContext(&inp.ctx), &HASH_ID_RAW, msg),
            _ => round3_verify(inp, logn, msg, sig),
        };
        verified(f, i, ok);
    }
    repeated_randomness(inp, f, "salt reuse", |s| s.get(1..41),
        (Sev::High, "same (salt, message) signed twice: the difference is a short NTRU-lattice vector, which Falcon's security proof forbids"),
        (Sev::Warn, "same 40-byte salt for different messages: signing RNG is broken"));
}
