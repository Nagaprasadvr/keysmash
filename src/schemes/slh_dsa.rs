use super::{repeated_randomness, verified};
use crate::{Findings, Input, Sev, weak};

macro_rules! slh_dsa {
    ($($m:ident),*) => {$(
        pub fn $m(inp: &Input, f: &mut Findings) {
            use fips205::{$m, traits::{KeyGen, SerDes, Verifier}};
            const N: usize = $m::PK_LEN / 2;
            let Ok(arr) = <[u8; $m::PK_LEN]>::try_from(inp.pk.as_slice()) else {
                return f.add(Sev::High, "public key", format!("must be {} bytes", $m::PK_LEN));
            };
            let pk = $m::PublicKey::try_from_bytes(&arr).unwrap();
            f.add(Sev::Ok, "public key", "well-formed");
            if weak::low_entropy(&arr[..N]) {
                f.add(Sev::Warn, "public key", "PK.seed is low-entropy: keygen RNG is suspect");
            }
            // PK.root depends only on SK.seed and PK.seed, so SK.prf can be anything here.
            let pk_seed: [u8; N] = arr[..N].try_into().unwrap();
            // SLH-DSA keygen is slow, so integer seeds only when --depth asks for them.
            let ints = inp.depth.map_or(0, |b| 1u64 << b);
            for (i, s) in weak::seeds(ints).enumerate() {
                weak::tick(i, weak::seed_count(ints));
                let sk_seed: [u8; N] = s[..N].try_into().unwrap();
                if $m::KG::keygen_with_seeds(&sk_seed, &sk_seed, &pk_seed).0.into_bytes() == arr {
                    f.add(Sev::Critical, "weak seed", format!("SK.seed is low-entropy candidate #{i}: {}", hex::encode(sk_seed)));
                }
            }
            for (i, (msg, sig)) in inp.items.iter().enumerate() {
                match <[u8; $m::SIG_LEN]>::try_from(sig.as_slice()) {
                    Ok(sig) => verified(f, i, pk.verify(msg, &sig, &inp.ctx)),
                    Err(_) => f.add(Sev::High, "signature encoding", format!("sig #{i}: must be {} bytes", $m::SIG_LEN)),
                }
            }
            repeated_randomness(inp, f, "randomizer R", |s| s.get(..N),
                (Sev::Info, "same R for the same message: deterministic (non-hedged) signing"),
                (Sev::High, "same R for different messages: PRF_msg / SK.prf is broken"));
        }
    )*};
}

slh_dsa!(
    slh_dsa_sha2_128s, slh_dsa_sha2_128f, slh_dsa_sha2_192s, slh_dsa_sha2_192f, slh_dsa_sha2_256s, slh_dsa_sha2_256f,
    slh_dsa_shake_128s, slh_dsa_shake_128f, slh_dsa_shake_192s, slh_dsa_shake_192f, slh_dsa_shake_256s, slh_dsa_shake_256f
);
