use super::verified;
use crate::{Findings, Input, Sev, weak};

macro_rules! ml_dsa {
    ($($m:ident),*) => {$(
        pub fn $m(inp: &Input, f: &mut Findings) {
            use fips204::{$m, traits::{KeyGen, SerDes, Verifier}};
            let Ok(arr) = <[u8; $m::PK_LEN]>::try_from(inp.pk.as_slice()) else {
                return f.add(Sev::High, "public key", format!("must be {} bytes", $m::PK_LEN));
            };
            let Ok(pk) = $m::PublicKey::try_from_bytes(arr) else {
                return f.add(Sev::High, "public key", "malformed t1 encoding");
            };
            f.add(Sev::Ok, "public key", "well-formed");
            if weak::low_entropy(&arr[..32]) {
                f.add(Sev::High, "public key", "rho (matrix seed) is low-entropy: keygen RNG is broken");
            }
            for (i, (msg, sig)) in inp.items.iter().enumerate() {
                match <[u8; $m::SIG_LEN]>::try_from(sig.as_slice()) {
                    Ok(sig) => verified(f, i, pk.verify(msg, &sig, &inp.ctx)),
                    Err(_) => f.add(Sev::High, "signature encoding", format!("sig #{i}: must be {} bytes", $m::SIG_LEN)),
                }
            }
            let ints = 1u64 << weak::seed_bits(inp.depth, 12);
            let hit = weak::seeds(ints).enumerate().find(|(i, s)| {
                weak::tick(*i, weak::seed_count(ints));
                $m::KG::keygen_from_seed(s).0.into_bytes() == arr
            });
            if let Some((i, s)) = hit {
                f.add(Sev::Critical, "weak seed", format!("key derives from low-entropy seed #{i}: {}", hex::encode(s)));
            }
        }
    )*};
}

ml_dsa!(ml_dsa_44, ml_dsa_65, ml_dsa_87);
