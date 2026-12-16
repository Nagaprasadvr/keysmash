use crate::nonce::{DEFAULT_BITS, Lin, attack};
use crate::{Findings, Input, Sev, weak};
use curve25519_dalek::{EdwardsPoint, Scalar, edwards::CompressedEdwardsY};
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha512};

/// Canonical, small-order and mixed-order checks shared by A and R.
fn point(f: &mut Findings, what: &str, b: &[u8]) -> Option<EdwardsPoint> {
    let arr: [u8; 32] = b.try_into().ok()?;
    let Some(p) = CompressedEdwardsY(arr).decompress() else {
        f.add(Sev::High, what, "does not decode to a curve point");
        return None;
    };
    if p.compress().0 != arr {
        f.add(Sev::High, what, "non-canonical encoding (y ≥ p); verifiers disagree on it");
    }
    if p.is_small_order() {
        f.add(Sev::Critical, what, "small-order point: signatures are forgeable under cofactored verifiers");
    } else if !p.is_torsion_free() {
        f.add(Sev::High, what, "mixed-order point (has torsion component); verifier-dependent results");
    }
    Some(p)
}

pub fn run(inp: &Input, f: &mut Findings) {
    let Some(pk) = point(f, "public key", &inp.pk) else {
        return f.add(Sev::High, "public key", "must be 32 bytes and decode to a point");
    };
    let pk_bytes: [u8; 32] = inp.pk.as_slice().try_into().unwrap();
    let vk = VerifyingKey::from_bytes(&pk_bytes).ok();

    let mut lins = vec![];
    for (i, (msg, raw)) in inp.items.iter().enumerate() {
        let Ok(arr) = <[u8; 64]>::try_from(raw.as_slice()) else {
            f.add(Sev::High, "signature encoding", format!("sig #{i}: must be 64 bytes"));
            continue;
        };
        let r = point(f, &format!("sig #{i} R"), &arr[..32]);
        let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(arr[32..].try_into().unwrap())) else {
            f.add(Sev::High, "malleability", format!("sig #{i}: S ≥ ℓ (non-canonical, malleable)"));
            continue;
        };
        let sig = Signature::from_bytes(&arr);
        match vk.as_ref().map(|vk| (vk.verify(msg, &sig).is_ok(), vk.verify_strict(msg, &sig).is_ok())) {
            Some((true, true)) => f.add(Sev::Ok, "verify", format!("sig #{i} valid (strict)")),
            Some((true, false)) => f.add(Sev::Warn, "verify", format!("sig #{i} passes only lax (non-strict) verification")),
            _ => f.add(Sev::High, "verify", format!("sig #{i} does NOT verify")),
        }
        let h = Scalar::from_hash(Sha512::new().chain_update(&arr[..32]).chain_update(pk_bytes).chain_update(msg));
        lins.push(Lin { a: s, b: -h, r, guess: None });
    }
    attack(pk, &lins, inp.depth.unwrap_or(DEFAULT_BITS), f);
    // Seeds last: a linear search, so the fast BSGS result above is never stuck behind it.
    let ints = 1u64 << weak::seed_bits(inp.depth, 16);
    let hit = weak::seeds(ints).enumerate().find(|(i, s)| {
        weak::tick(*i, weak::seed_count(ints));
        SigningKey::from_bytes(s).verifying_key().to_bytes() == pk_bytes
    });
    if let Some((i, s)) = hit {
        f.add(Sev::Critical, "weak seed", format!("seed is low-entropy candidate #{i}: {}", hex::encode(s)));
    }
}
