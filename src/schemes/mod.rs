mod ecdsa;
mod ed25519;
mod falcon;
mod ml_dsa;
mod rsa;
mod schnorr;
mod slh_dsa;

use crate::{Findings, Input, Sev};

pub type Check = fn(&Input, &mut Findings);

/// Every supported scheme, by CLI name, with the function that audits it.
pub const SCHEMES: &[(&str, Check)] = &[
    // Classical
    ("ed25519", ed25519::run),
    ("ecdsa-secp256k1", ecdsa::secp256k1),
    ("ecdsa-p256", ecdsa::p256),
    ("ecdsa-p384", ecdsa::p384),
    ("schnorr-secp256k1", schnorr::run),
    ("rsa-pkcs1-sha256", |i, f| rsa::run(i, false, f)),
    ("rsa-pss-sha256", |i, f| rsa::run(i, true, f)),
    // Post-quantum
    ("ml-dsa-44", ml_dsa::ml_dsa_44),
    ("ml-dsa-65", ml_dsa::ml_dsa_65),
    ("ml-dsa-87", ml_dsa::ml_dsa_87),
    ("falcon-512", |i, f| falcon::run(i, 9, f, false)),
    ("falcon-1024", |i, f| falcon::run(i, 10, f, false)),
    ("fn-dsa-512", |i, f| falcon::run(i, 9, f, true)),
    ("fn-dsa-1024", |i, f| falcon::run(i, 10, f, true)),
    ("slh-dsa-sha2-128s", slh_dsa::slh_dsa_sha2_128s),
    ("slh-dsa-sha2-128f", slh_dsa::slh_dsa_sha2_128f),
    ("slh-dsa-sha2-192s", slh_dsa::slh_dsa_sha2_192s),
    ("slh-dsa-sha2-192f", slh_dsa::slh_dsa_sha2_192f),
    ("slh-dsa-sha2-256s", slh_dsa::slh_dsa_sha2_256s),
    ("slh-dsa-sha2-256f", slh_dsa::slh_dsa_sha2_256f),
    ("slh-dsa-shake-128s", slh_dsa::slh_dsa_shake_128s),
    ("slh-dsa-shake-128f", slh_dsa::slh_dsa_shake_128f),
    ("slh-dsa-shake-192s", slh_dsa::slh_dsa_shake_192s),
    ("slh-dsa-shake-192f", slh_dsa::slh_dsa_shake_192f),
    ("slh-dsa-shake-256s", slh_dsa::slh_dsa_shake_256s),
    ("slh-dsa-shake-256f", slh_dsa::slh_dsa_shake_256f),
];

fn verified(f: &mut Findings, i: usize, ok: bool) {
    match ok {
        true => f.add(Sev::Ok, "verify", format!("sig #{i} valid")),
        false => f.add(Sev::High, "verify", format!("sig #{i} does NOT verify")),
    }
}

/// Flags pairs of signatures whose per-signature randomness (`rand(sig)`) repeats.
fn repeated_randomness(
    inp: &Input,
    f: &mut Findings,
    name: &str,
    rand: impl Fn(&[u8]) -> Option<&[u8]>,
    same_msg: (Sev, &str),
    diff_msg: (Sev, &str),
) {
    // Trailing zeros are padding (Falcon padded vs compressed), not a different signature.
    let trim = |s: &[u8]| s.len() - s.iter().rev().take_while(|&&b| b == 0).count();
    for (i, (mi, si)) in inp.items.iter().enumerate() {
        for (j, (mj, sj)) in inp.items.iter().enumerate().skip(i + 1) {
            if si[..trim(si)] == sj[..trim(sj)] || rand(si).is_none() || rand(si) != rand(sj) {
                continue;
            }
            let (sev, why) = if mi == mj { same_msg } else { diff_msg };
            f.add(sev, name, format!("sig #{i} and #{j}: {why}"));
        }
    }
}
