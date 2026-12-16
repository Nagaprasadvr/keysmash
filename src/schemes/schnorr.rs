use crate::nonce::{DEFAULT_BITS, Lin, attack};
use crate::{Findings, Input, Sev, weak};
use k256::elliptic_curve::{PrimeField, ops::Reduce, point::DecompressPoint, subtle::Choice};
use k256::schnorr::{Signature, VerifyingKey};
use k256::{AffinePoint, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256};

/// BIP340 tagged hash.
fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let t = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new().chain_update(t).chain_update(t);
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// BIP340 Schnorr over secp256k1; messages are signed raw, as in the BIP.
pub fn run(inp: &Input, f: &mut Findings) {
    let Ok(vk) = VerifyingKey::from_bytes(&inp.pk) else {
        return f.add(Sev::High, "public key", "x-only key is not on secp256k1 (or wrong length)");
    };
    f.add(Sev::Ok, "public key", "valid x-only point");
    let pk = ProjectivePoint::from(*vk.as_affine());

    for (i, s) in weak::seeds(0).enumerate() {
        let d = <Scalar as Reduce<U256>>::reduce_bytes(&s.into());
        if ProjectivePoint::GENERATOR * d == pk || ProjectivePoint::GENERATOR * -d == pk {
            f.add(Sev::Critical, "weak private key", format!("d is low-entropy candidate #{i}: {}", hex::encode(d.to_repr())));
        }
    }

    let mut lins = vec![];
    for (i, (msg, raw)) in inp.items.iter().enumerate() {
        // k256's TryFrom panics on inputs shorter than 32 bytes, so check the length first.
        let Some(Ok(sig)) = (raw.len() == 64).then(|| Signature::try_from(raw.as_slice())) else {
            f.add(Sev::High, "signature encoding", format!("sig #{i}: not 64 bytes, R.x ≥ p, R.x = 0 or s ∉ [1, n)"));
            continue;
        };
        match vk.verify_raw(msg, &sig) {
            Ok(()) => f.add(Sev::Ok, "verify", format!("sig #{i} valid")),
            Err(_) => f.add(Sev::High, "verify", format!("sig #{i} does NOT verify")),
        }
        let e = <Scalar as Reduce<U256>>::reduce_bytes(&tagged("BIP0340/challenge", &[&raw[..32], &inp.pk, msg]).into());
        let half = |r: std::ops::Range<usize>| -> k256::FieldBytes { <[u8; 32]>::try_from(&raw[r]).unwrap().into() };
        let s = Scalar::from_repr(half(32..64)).unwrap();
        let rp = Option::<AffinePoint>::from(AffinePoint::decompress(&half(0..32), Choice::from(0)));
        lins.push(Lin { a: s, b: -e, r: rp.map(ProjectivePoint::from), guess: None });
    }
    attack(pk, &lins, inp.depth.unwrap_or(DEFAULT_BITS), f);
}
