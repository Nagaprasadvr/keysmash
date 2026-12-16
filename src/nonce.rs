use crate::{Findings, Sev, spinner};
use k256::elliptic_curve::{
    ff::{Field, PrimeField},
    group::{Group, GroupEncoding},
};
use std::collections::HashMap;

/// One signature as the linear relation k = a + b·d (ECDSA: a=z/s, b=r/s; Schnorr/EdDSA: a=s, b=-e).
pub struct Lin<G: Group> {
    pub a: G::Scalar,
    pub b: G::Scalar,
    /// Nonce point R (or -R), if it can be reconstructed from the signature.
    pub r: Option<G>,
    /// Likely nonce value to test, e.g. the message hash.
    pub guess: Option<G::Scalar>,
}

/// Default bit bound for the tiny private key and tiny nonce search; `--depth` overrides it.
pub const DEFAULT_BITS: u32 = 20;
const RELATED: u64 = 1 << 10;

fn inv<F: Field>(x: F) -> Option<F> {
    x.invert().into()
}

/// Baby-step giant-step: for each target T, the d in [1, 2^bits) with d·G = T, in ~2^(bits/2)
/// steps and a 2^(bits/2)-entry table. Table keys are 8 encoding bytes; hits are re-checked, so a
/// key collision (~2^-17 at depth 48) can only cause a miss, never a false hit.
fn bsgs<G: Group + GroupEncoding>(targets: &[G], bits: u32) -> Vec<Option<u64>> {
    let m = 1u64 << bits.div_ceil(2);
    let key = |p: &G| {
        let r = p.to_bytes();
        let b = r.as_ref();
        u64::from_le_bytes(b[b.len() - 8..].try_into().unwrap())
    };
    let mut table = HashMap::with_capacity(m as usize);
    let mut p = G::identity();
    for j in 0..m {
        table.entry(key(&p)).or_insert(j);
        p += G::generator();
        if j.is_multiple_of(1 << 16) {
            spinner::status(format!("tiny keys: table {}%", j * 100 / m));
        }
    }
    let (giant, giants) = (-p, ((1u64 << bits) - 1) / m);
    let n = targets.len();
    targets
        .iter()
        .enumerate()
        .map(|(t, &target)| {
            let mut q = target;
            for i in 0..=giants {
                if i.is_multiple_of(1 << 16) {
                    spinner::status(format!("tiny keys: target {}/{n} {}%", t + 1, i * 100 / (giants + 1)));
                }
                if let Some(&j) = table.get(&key(&q)) {
                    let d = i * m + j;
                    if d > 0 && d < 1 << bits && G::generator() * G::Scalar::from(d) == target {
                        return Some(d);
                    }
                }
                q += giant;
            }
            None
        })
        .collect()
}

/// Nonce reuse, related nonces (k2 = k1 ± c), k = d, k = H(m), and private key or nonces below 2^bits.
pub fn attack<G: Group + GroupEncoding>(pk: G, sigs: &[Lin<G>], bits: u32, f: &mut Findings)
where
    G::Scalar: PrimeField,
{
    let g = G::generator();
    let hit = std::cell::Cell::new(false);
    let found = |f: &mut Findings, what: String, d: G::Scalar| {
        let ok = g * d == pk;
        if ok {
            f.add(
                Sev::Critical,
                "private key recovered",
                format!("{what}: d = {}", hex::encode(d.to_repr())),
            );
            hit.set(true);
        }
        ok
    };

    // Low-S normalisation negates the effective nonce, so k = ±d and k = ±H(m).
    for (i, s) in sigs.iter().enumerate() {
        for (sign, one) in [("", G::Scalar::ONE), ("-", -G::Scalar::ONE)] {
            if let Some(x) = inv(one - s.b) {
                found(f, format!("sig #{i} nonce = {sign}private key"), s.a * x);
            }
        }
        let Some(bi) = inv(s.b) else { continue };
        found(f, format!("sig #{i} nonce = 0"), -s.a * bi);
        if let Some(k) = s.guess {
            for (sign, k) in [("", k), ("-", -k)] {
                found(f, format!("sig #{i} nonce = {sign}message hash"), (k - s.a) * bi);
            }
        }
    }

    for i in 0..sigs.len() {
        for j in i + 1..sigs.len() {
            let p = &sigs[i];
            // Low-S normalisation (ECDSA s vs n-s) negates the effective nonce, so try ±k_j.
            for (neg, qa, qb) in [("", sigs[j].a, sigs[j].b), ("-", -sigs[j].a, -sigs[j].b)] {
                let Some(step_s) = inv(qb - p.b) else {
                    continue;
                };
                // k_j = k_i + c  =>  d = (a_i - a_j + c)·step_s; walk c both ways with point additions.
                let d0 = (p.a - qa) * step_s;
                let step = g * step_s;
                let (mut up, mut down) = (g * d0, g * d0);
                for c in 0..=RELATED {
                    let what = |c: i64| match c {
                        0 => format!("nonce reuse between sig #{i} and #{j}"),
                        _ => format!("related nonces {neg}k#{j} = k#{i} {c:+}"),
                    };
                    let cs = G::Scalar::from(c) * step_s;
                    if up == pk && found(f, what(c as i64), d0 + cs)
                        || c > 0 && down == pk && found(f, what(-(c as i64)), d0 - cs)
                    {
                        break;
                    }
                    up += step;
                    down -= step;
                }
            }
        }
    }

    // Targets: ±pk (BIP340 lifts to even y, negating d), then ±R per signature (ECDSA keeps only R's x).
    // Since R's sign is unknown, each hit tries both k and -k. Skipped once the key is already known.
    let with_r: Vec<_> = sigs.iter().enumerate().filter_map(|(i, s)| s.r.map(|r| (i, s, r))).collect();
    let targets: Vec<G> = [pk, -pk].into_iter().chain(with_r.iter().flat_map(|&(_, _, r)| [r, -r])).collect();
    let hits = if hit.get() { vec![None; targets.len()] } else { bsgs(&targets, bits) };
    spinner::status(String::new());
    for (sign, h) in [(G::Scalar::ONE, hits[0]), (-G::Scalar::ONE, hits[1])] {
        if let Some(d) = h {
            found(f, format!("private key is tiny ({d})"), sign * G::Scalar::from(d));
        }
    }
    for (n, &(i, s, _)) in with_r.iter().enumerate() {
        let Some(bi) = inv(s.b) else { continue };
        for d in [hits[2 + 2 * n], hits[3 + 2 * n]].into_iter().flatten() {
            let k = G::Scalar::from(d);
            for k in [k, -k] {
                found(f, format!("sig #{i} nonce is tiny ({d})"), (k - s.a) * bi);
            }
        }
    }

    if !hit.get() {
        f.add(
            Sev::Ok,
            "nonce / small-key attacks",
            format!("no reuse, related (±{RELATED}), tiny key or nonce (<2^{bits}), k=d or k=H(m) nonce"),
        );
    }
}
