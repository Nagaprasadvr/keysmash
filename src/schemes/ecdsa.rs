use crate::nonce::{DEFAULT_BITS, Lin, attack};
use crate::{Findings, Input, Sev, weak};
use sha2::{Digest, Sha256, Sha384};

macro_rules! ecdsa_impl {
    ($name:ident, $c:ident, $uint:ident, $hash:ty) => {
        pub fn $name(inp: &Input, f: &mut Findings) {
            use ::$c::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
            use ::$c::elliptic_curve::{ops::Reduce, point::DecompressPoint, scalar::IsHigh, subtle::Choice, PrimeField};
            use ::$c::{$uint, AffinePoint, FieldBytes, ProjectivePoint, Scalar};

            let Ok(vk) = VerifyingKey::from_sec1_bytes(&inp.pk) else {
                return f.add(Sev::High, "public key", "not a valid SEC1 point on the curve (bad encoding, identity or off-curve)");
            };
            f.add(Sev::Ok, "public key", "valid point on the curve, not the identity");
            let pk = ProjectivePoint::from(*vk.as_affine());

            for (i, s) in weak::seeds(0).enumerate() {
                let mut fb = FieldBytes::default();
                let l = fb.len();
                fb[l - 32..].copy_from_slice(&s);
                let d = <Scalar as Reduce<$uint>>::reduce_bytes(&fb);
                if ProjectivePoint::GENERATOR * d == pk {
                    f.add(Sev::Critical, "weak private key", format!("d is low-entropy candidate #{i}: {}", hex::encode(d.to_repr())));
                }
            }

            let mut lins = vec![];
            for (i, (msg, raw)) in inp.items.iter().enumerate() {
                let sig = if raw.len() == 2 * FieldBytes::default().len() { Signature::from_slice(raw) } else { Signature::from_der(raw) };
                let Ok(sig) = sig else {
                    f.add(Sev::High, "signature encoding", format!("sig #{i}: bad encoding or r/s is 0 or ≥ n (psychic-signature style, CVE-2022-21449)"));
                    continue;
                };
                let h = <$hash>::digest(msg);
                let low = sig.normalize_s().unwrap_or(sig);
                if bool::from(sig.s().is_high()) {
                    f.add(Sev::Warn, "malleability", format!("sig #{i} has high S; (r, n-s) is also valid (rejected by Bitcoin/Ethereum)"));
                }
                match vk.verify_prehash(&h, &low) {
                    Ok(()) => f.add(Sev::Ok, "verify", format!("sig #{i} valid")),
                    Err(_) => f.add(Sev::High, "verify", format!("sig #{i} does NOT verify")),
                }
                let z = <Scalar as Reduce<$uint>>::reduce_bytes(&h);
                let (r, s) = (*sig.r(), *sig.s());
                let si = s.invert().unwrap();
                let rp = Option::<AffinePoint>::from(AffinePoint::decompress(&r.to_repr(), Choice::from(0)));
                lins.push(Lin { a: z * si, b: r * si, r: rp.map(ProjectivePoint::from), guess: Some(z) });
            }
            attack(pk, &lins, inp.depth.unwrap_or(DEFAULT_BITS), f);
        }
    };
}

ecdsa_impl!(secp256k1, k256, U256, Sha256);
ecdsa_impl!(p256, p256, U256, Sha256);
ecdsa_impl!(p384, p384, U384, Sha384);
