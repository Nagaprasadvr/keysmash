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
            for (i, (msg, sig)) in inp.items.iter().enumerate() {
                match <[u8; $m::SIG_LEN]>::try_from(sig.as_slice()) {
                    Ok(sig) => verified(f, i, pk.verify(msg, &sig, &inp.ctx)),
                    Err(_) => f.add(Sev::High, "signature encoding", format!("sig #{i}: must be {} bytes", $m::SIG_LEN)),
                }
            }
            // SLH-DSA keygen is slow, so integer seeds only when --depth asks for them.
            let ints = 1u64 << weak::seed_bits(inp.depth, 0);
            // N < 32: keep the bytes that hold the value (tail for big-endian integers, else head).
            let fit = |s: &[u8; 32]| -> [u8; N] {
                let tail = s[..32 - N].iter().all(|&b| b == 0);
                if tail { &s[32 - N..] } else { &s[..N] }.try_into().unwrap()
            };
            let hit = weak::seeds(ints).map(|s| fit(&s)).enumerate().find(|(i, sk_seed)| {
                weak::tick(*i, weak::seed_count(ints));
                $m::KG::keygen_with_seeds(sk_seed, sk_seed, &pk_seed).0.into_bytes() == arr
            });
            if let Some((i, sk_seed)) = hit {
                f.add(Sev::Critical, "weak seed", format!("SK.seed is low-entropy candidate #{i}: {}", hex::encode(sk_seed)));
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
