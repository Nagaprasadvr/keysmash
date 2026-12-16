use crate::{Input, Sev, run};
use sha2::{Digest, Sha256, Sha512};

type Items = Vec<(Vec<u8>, Vec<u8>)>;

/// One input for keysmash: checked here in memory and written to fixtures/ for the CLI.
struct Case {
    name: String,
    scheme: &'static str,
    pk: Vec<u8>,
    items: Items,
    /// Substring a HIGH/CRITICAL finding must contain; `None` means no HIGH or CRITICAL at all.
    expect: Option<String>,
    depth: Option<u32>,
}

fn case(name: &str, scheme: &'static str, pk: Vec<u8>, items: Items, expect: Option<String>) -> Case {
    Case { name: name.into(), scheme, pk, items, expect, depth: None }
}

/// "check: detail" lines of every finding at or above `min`.
fn report(c: &Case, min: Sev) -> String {
    let inp = Input { pk: c.pk.clone(), items: c.items.clone(), ctx: vec![], peers: vec![], depth: c.depth };
    let f = run(c.scheme, &inp).unwrap().0;
    f.into_iter().filter(|x| x.0 >= min).map(|x| format!("{}: {}", x.1, x.2)).collect::<Vec<_>>().join("\n")
}

fn check(c: Case) {
    let out = report(&c, Sev::High);
    match &c.expect {
        Some(want) => assert!(out.contains(want.as_str()), "{}: want '{want}' in:\n{out}", c.name),
        None => assert!(out.is_empty(), "{}: expected no HIGH findings, got:\n{out}", c.name),
    }
}

/// PKCS#1 DER for any (n, e), bypassing the rsa crate's sanity limits so weak keys can be built.
fn rsa_der(n: &rsa::BigUint, e: &rsa::BigUint) -> Vec<u8> {
    use rsa::pkcs1::der::{Encode, asn1::UintRef};
    let (nb, eb) = (n.to_bytes_be(), e.to_bytes_be());
    let key = rsa::pkcs1::RsaPublicKey { modulus: UintRef::new(&nb).unwrap(), public_exponent: UintRef::new(&eb).unwrap() };
    key.to_der().unwrap()
}

const MSGS: [&[u8]; 2] = [b"first message", b"second message"];

/// Two (message, signature) pairs from `sign`.
fn two(sign: &dyn Fn(&[u8]) -> Vec<u8>) -> Items {
    MSGS.iter().map(|m| (m.to_vec(), sign(m))).collect()
}

// ---- weak cases ----

fn ecdsa_nonce_reuse() -> Case {
    use k256::elliptic_curve::{PrimeField, ops::Reduce, point::AffineCoordinates, sec1::ToEncodedPoint};
    use k256::{ProjectivePoint as P, Scalar, U256};
    let d = <Scalar as Reduce<U256>>::reduce_bytes(&Sha256::digest(b"victim key"));
    let k = <Scalar as Reduce<U256>>::reduce_bytes(&Sha256::digest(b"reused nonce"));
    let r = <Scalar as Reduce<U256>>::reduce_bytes(&(P::GENERATOR * k).to_affine().x());
    // The second signature uses n - s, as low-S normalisation would: its effective nonce is -k.
    let sign = |m: &[u8], neg: bool| {
        let z = <Scalar as Reduce<U256>>::reduce_bytes(&Sha256::digest(m));
        let s = k.invert().unwrap() * (z + r * d);
        let s = if neg { -s } else { s };
        (m.to_vec(), [r.to_repr(), s.to_repr()].concat())
    };
    let pk = (P::GENERATOR * d).to_affine().to_encoded_point(true).as_bytes().to_vec();
    let expect = format!("nonce reuse between sig #0 and #1: d = {}", hex::encode(d.to_repr()));
    case("ecdsa-nonce-reuse", "ecdsa-secp256k1", pk, vec![sign(MSGS[0], false), sign(MSGS[1], true)], Some(expect))
}

fn schnorr_nonce_reuse() -> Case {
    use k256::elliptic_curve::{PrimeField, ops::Reduce, point::AffineCoordinates};
    use k256::{ProjectivePoint as P, Scalar, U256};
    // BIP340 uses the secret and nonce whose points have even y; negate otherwise.
    let even = |x: Scalar| if bool::from((P::GENERATOR * x).to_affine().y_is_odd()) { -x } else { x };
    let d = even(<Scalar as Reduce<U256>>::reduce_bytes(&Sha256::digest(b"victim key")));
    let k = even(<Scalar as Reduce<U256>>::reduce_bytes(&Sha256::digest(b"reused nonce")));
    let (px, rx) = ((P::GENERATOR * d).to_affine().x(), (P::GENERATOR * k).to_affine().x());
    let tag = Sha256::digest(b"BIP0340/challenge");
    let sign = |m: &[u8]| {
        let h = Sha256::new().chain_update(tag).chain_update(tag).chain_update(rx).chain_update(px).chain_update(m).finalize();
        let s = k + <Scalar as Reduce<U256>>::reduce_bytes(&h) * d;
        [rx.to_vec(), s.to_repr().to_vec()].concat()
    };
    let expect = format!("nonce reuse between sig #0 and #1: d = {}", hex::encode(d.to_repr()));
    case("schnorr-nonce-reuse", "schnorr-secp256k1", px.to_vec(), two(&sign), Some(expect))
}

fn ed25519_related_nonces() -> Case {
    use curve25519_dalek::{Scalar, constants::ED25519_BASEPOINT_POINT as B};
    let a = Scalar::from_bytes_mod_order(Sha256::digest(b"victim key").into());
    let pk = (B * a).compress().to_bytes();
    let r1 = Scalar::from_bytes_mod_order(Sha256::digest(b"nonce").into());
    let sign = |r: Scalar, m: &[u8]| {
        let rb = (B * r).compress().to_bytes();
        let h = Scalar::from_hash(Sha512::new().chain_update(rb).chain_update(pk).chain_update(m));
        (m.to_vec(), [rb, (r + h * a).to_bytes()].concat())
    };
    let items = vec![sign(r1, MSGS[0]), sign(r1 + Scalar::from(5u64), MSGS[1])];
    let expect = format!("related nonces k#1 = k#0 +5: d = {}", hex::encode(a.to_bytes()));
    case("ed25519-related-nonces", "ed25519", pk.to_vec(), items, Some(expect))
}

/// A published Solana address from https://www.keys.zone/solana/1: row n has seed n-1 (32-byte big-endian).
fn keys_zone(row: u32, address: &str) -> Case {
    let mut seed = [0u8; 32];
    seed[28..].copy_from_slice(&(row - 1).to_be_bytes());
    let pk = bs58::decode(address).into_vec().unwrap();
    case(&format!("ed25519-keys-zone-row-{row}"), "ed25519", pk, vec![], Some(hex::encode(seed)))
}

/// eMudhra (Oct 2026): eight intermediate CA certificates had tiny P-384 private keys.
const EMUDHRA_KEYS: [u64; 8] = [4, 56, 66, 115, 155, 156, 230, 237];

/// The P-384 public key d·G for an eMudhra private key d, as SEC1 compressed bytes.
fn emudhra_p384(d: u64) -> Case {
    use p384::elliptic_curve::sec1::ToEncodedPoint;
    let pk = (p384::ProjectivePoint::GENERATOR * p384::Scalar::from(d)).to_affine().to_encoded_point(true);
    let name = format!("ecdsa-p384-emudhra-key-{d}");
    case(&name, "ecdsa-p384", pk.as_bytes().to_vec(), vec![], Some(format!("private key is tiny ({d})")))
}

fn ed25519_small_order() -> Case {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    case("ed25519-small-order", "ed25519", identity.to_vec(), vec![], Some("small-order".into()))
}

fn rsa_bellcore_fault() -> Case {
    use rsa::{BigUint, Pkcs1v15Sign, RsaPrivateKey, pkcs1::EncodeRsaPublicKey, traits::{PrivateKeyParts, PublicKeyParts}};
    let key = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
    let msg = b"pay 10".to_vec();
    let good = key.sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&msg)).unwrap();
    // Correct mod p, wrong mod q: what a fault in one CRT half produces.
    let (n, p) = (key.n().clone(), key.primes()[0].clone());
    let bad = ((BigUint::from_bytes_be(&good) + &p) % &n).to_bytes_be();
    let pk = key.to_public_key().to_pkcs1_der().unwrap().as_bytes().to_vec();
    case("rsa-bellcore-fault", "rsa-pkcs1-sha256", pk, vec![(msg, bad)], Some(format!("{p:x}")))
}

fn rsa_fermat() -> Case {
    use num_bigint_dig::{RandPrime, prime::next_prime};
    let p: rsa::BigUint = rand::thread_rng().gen_prime(512);
    let q = next_prime(&(&p + 1u32));
    case("rsa-fermat", "rsa-pkcs1-sha256", rsa_der(&(&p * &q), &65537u32.into()), vec![], Some("Fermat".into()))
}

fn rsa_wiener() -> Case {
    use num_bigint_dig::{ModInverse, RandPrime};
    let mut rng = rand::thread_rng();
    let (p, q): (rsa::BigUint, rsa::BigUint) = (rng.gen_prime(512), rng.gen_prime(512));
    let phi = (&p - 1u32) * (&q - 1u32);
    let d: rsa::BigUint = rng.gen_prime(128);
    let e = d.clone().mod_inverse(&phi).unwrap().to_biguint().unwrap();
    case("rsa-wiener", "rsa-pkcs1-sha256", rsa_der(&(&p * &q), &e), vec![], Some(format!("Wiener small-d attack: d = {d:x}")))
}

fn rsa_pollard() -> Case {
    use num_bigint_dig::{RandPrime, prime::probably_prime};
    use rand::seq::SliceRandom;
    let small: Vec<u32> = (3..2000u32).filter(|n| (2..*n).take_while(|d| d * d <= *n).all(|d| n % d != 0)).collect();
    let mut rng = rand::thread_rng();
    // p = 2·(distinct primes < 2000) + 1: p-1 is 2^16-powersmooth (a repeated prime could exceed the bound).
    let p = loop {
        let mut m = rsa::BigUint::from(2u32);
        for &s in small.choose_multiple(&mut rng, small.len()) {
            if m.bits() >= 256 {
                break;
            }
            m *= s;
        }
        let p = m + 1u32;
        if probably_prime(&p, 20) {
            break p;
        }
    };
    let q: rsa::BigUint = rng.gen_prime(768);
    case("rsa-pollard-p-1", "rsa-pkcs1-sha256", rsa_der(&(&p * &q), &65537u32.into()), vec![], Some("Pollard p-1".into()))
}

fn rsa_roca() -> Case {
    use num_bigint_dig::RandBigInt;
    // Infineon moduli are 65537^a mod M plus a multiple of M, M the product of these primes.
    let primes = [
        3u32, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107,
        109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167,
    ];
    let m = primes.iter().fold(rsa::BigUint::from(1u32), |acc, &p| acc * p);
    let g = rsa::BigUint::from(65537u32).modpow(&rsa::BigUint::from(1234u32), &m);
    let n = g + &m * rand::thread_rng().gen_biguint(800);
    case("rsa-roca", "rsa-pkcs1-sha256", rsa_der(&n, &65537u32.into()), vec![], Some("ROCA".into()))
}

fn ml_dsa_weak_seed() -> Case {
    use fips204::{ml_dsa_44, traits::{KeyGen, SerDes}};
    let pk = ml_dsa_44::KG::keygen_from_seed(&[7u8; 32]).0.into_bytes().to_vec();
    case("ml-dsa-weak-seed", "ml-dsa-44", pk, vec![], Some(hex::encode([7u8; 32])))
}

fn slh_dsa_weak_seed() -> Case {
    use fips205::{slh_dsa_sha2_128f, traits::{KeyGen, SerDes}};
    let pk_seed: [u8; 16] = rand::random();
    let pk = slh_dsa_sha2_128f::KG::keygen_with_seeds(&[7u8; 16], &[9u8; 16], &pk_seed).0.into_bytes().to_vec();
    case("slh-dsa-weak-seed", "slh-dsa-sha2-128f", pk, vec![], Some(hex::encode([7u8; 16])))
}

fn fn_dsa_keypair(logn: u32) -> (Vec<u8>, impl Fn(&[u8]) -> Vec<u8>) {
    use fn_dsa::{
        DOMAIN_NONE, HASH_ID_RAW, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey, SigningKeyStandard,
        sign_key_size, signature_size, vrfy_key_size,
    };
    let (mut sk, mut vk) = (vec![0u8; sign_key_size(logn)], vec![0u8; vrfy_key_size(logn)]);
    KeyPairGeneratorStandard::default().keygen(logn, &mut rand::thread_rng(), &mut sk, &mut vk);
    let sign = move |m: &[u8]| {
        let mut sig = vec![0u8; signature_size(logn)];
        let mut key = SigningKeyStandard::decode(&sk).unwrap();
        key.sign(&mut rand::thread_rng(), &DOMAIN_NONE, &HASH_ID_RAW, m, &mut sig).unwrap();
        sig
    };
    (vk, sign)
}

fn fn_dsa_salt_reuse() -> Case {
    let (vk, sign) = fn_dsa_keypair(fn_dsa::FN_DSA_LOGN_512);
    let msg = b"pay 10".to_vec();
    let sig = sign(&msg);
    // #1: same salt (bytes 1..41), different body. #2: #0 plus zero padding, i.e. the same signature.
    let mut other = sig.clone();
    other[100] ^= 1;
    let padded = [sig.clone(), vec![0; 8]].concat();
    let items = vec![(msg.clone(), sig), (msg.clone(), other), (msg, padded)];
    case("fn-dsa-salt-reuse", "fn-dsa-512", vk, items, Some("salt reuse: sig #0 and #1".into()))
}

// ---- genuine keys: two valid signatures each, nothing HIGH expected ----

fn clean_cases() -> Vec<Case> {
    use k256::ecdsa::signature::Signer;
    let mut rng = rand::thread_rng();
    let mut cases = vec![];

    let ed = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    cases.push(case("clean-ed25519", "ed25519", ed.verifying_key().to_bytes().to_vec(), two(&|m| ed.sign(m).to_bytes().to_vec()), None));

    let ec = k256::ecdsa::SigningKey::random(&mut rng);
    let ec_pk = ec.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let ec_sign = |m: &[u8]| Signer::<k256::ecdsa::Signature>::sign(&ec, m).to_bytes().to_vec();
    cases.push(case("clean-ecdsa-secp256k1", "ecdsa-secp256k1", ec_pk, two(&ec_sign), None));

    let sc = k256::schnorr::SigningKey::random(&mut rng);
    let sc_sign = |m: &[u8]| sc.sign_raw(m, &rand::random()).unwrap().to_bytes().to_vec();
    cases.push(case("clean-schnorr", "schnorr-secp256k1", sc.verifying_key().to_bytes().to_vec(), two(&sc_sign), None));

    let rsa_key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let rsa_pk = rsa::pkcs1::EncodeRsaPublicKey::to_pkcs1_der(&rsa_key.to_public_key()).unwrap().as_bytes().to_vec();
    let rsa_sign = |m: &[u8]| rsa_key.sign(rsa::Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(m)).unwrap();
    cases.push(case("clean-rsa-pkcs1", "rsa-pkcs1-sha256", rsa_pk, two(&rsa_sign), None));

    {
        use fips204::{ml_dsa_44, traits::{KeyGen, SerDes, Signer}};
        let (pk, sk) = ml_dsa_44::KG::try_keygen().unwrap();
        cases.push(case("clean-ml-dsa-44", "ml-dsa-44", pk.into_bytes().to_vec(), two(&|m| sk.try_sign(m, &[]).unwrap().to_vec()), None));
    }
    {
        use pqcrypto_falcon::{falcon512, falcon1024};
        use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
        let (pk, sk) = falcon512::keypair();
        cases.push(case("clean-falcon-512", "falcon-512", pk.as_bytes().to_vec(), two(&|m| falcon512::detached_sign(m, &sk).as_bytes().to_vec()), None));
        let (pk, sk) = falcon1024::keypair();
        cases.push(case("clean-falcon-1024", "falcon-1024", pk.as_bytes().to_vec(), two(&|m| falcon1024::detached_sign(m, &sk).as_bytes().to_vec()), None));
    }
    let (vk, sign) = fn_dsa_keypair(fn_dsa::FN_DSA_LOGN_1024);
    cases.push(case("clean-fn-dsa-1024", "fn-dsa-1024", vk, two(&sign), None));
    cases
}

// ---- tests ----

#[test]
fn ecdsa_nonce_reuse_recovers_key() {
    check(ecdsa_nonce_reuse());
}

#[test]
fn schnorr_nonce_reuse_recovers_key() {
    let c = schnorr_nonce_reuse();
    // k256's own verifier must accept them, so the attack runs on genuine BIP340 signatures.
    assert!(!report(&c, Sev::High).contains("does NOT verify"));
    check(c);
}

#[test]
fn ed25519_related_nonces_recover_key() {
    check(ed25519_related_nonces());
}

#[test]
fn keys_zone_solana_addresses_flagged_as_weak_seeds() {
    check(keys_zone(1, "4zvwRjXUKGfvwnParsHAS3HuSVzV5cA4McphgmoCtajS"));
    check(keys_zone(2, "6ASf5EcmmEHTgDJ4X4ZT5vT6iHVJBXPg5AN5YoTCpGWt"));
    check(keys_zone(3, "8pM1DN3RiT8vbom5u1sNryaNT1nyL8CTTW3b5PwWXRBH"));
    check(keys_zone(10, "FucziRiZGfB6iZCUxBxrRn8Mh5PyxjKZApKu8HtyQnRg"));
}

#[test]
fn deep_tiny_key_found_with_depth() {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let d = (1u64 << 29) + 12345; // past the default 2^20, inside --depth 30
    let pk = (k256::ProjectivePoint::GENERATOR * k256::Scalar::from(d)).to_affine().to_encoded_point(true);
    let mut c = case("deep", "ecdsa-secp256k1", pk.as_bytes().to_vec(), vec![], Some(format!("private key is tiny ({d})")));
    c.depth = Some(30);
    check(c);
}

#[test]
fn schnorr_odd_y_tiny_key_found() {
    use k256::elliptic_curve::point::AffineCoordinates;
    // 6·G has odd y, so the BIP340 x-only key lifts to -6·G.
    let pk = (k256::ProjectivePoint::GENERATOR * k256::Scalar::from(6u64)).to_affine();
    assert!(bool::from(pk.y_is_odd()));
    check(case("odd-y", "schnorr-secp256k1", pk.x().to_vec(), vec![], Some("private key is tiny (6)".into())));
}

#[test]
fn ecdsa_tiny_nonce_recovers_key() {
    use k256::elliptic_curve::{PrimeField, ops::Reduce, point::AffineCoordinates, sec1::ToEncodedPoint};
    use k256::{ProjectivePoint as P, Scalar, U256};
    let d = <Scalar as Reduce<U256>>::reduce_bytes(&Sha256::digest(b"victim key"));
    let k = Scalar::from(777_777u64);
    let r = <Scalar as Reduce<U256>>::reduce_bytes(&(P::GENERATOR * k).to_affine().x());
    let z = <Scalar as Reduce<U256>>::reduce_bytes(&Sha256::digest(MSGS[0]));
    let s = k.invert().unwrap() * (z + r * d);
    let pk = (P::GENERATOR * d).to_affine().to_encoded_point(true).as_bytes().to_vec();
    let expect = format!("sig #0 nonce is tiny (777777): d = {}", hex::encode(d.to_repr()));
    check(case("tiny-nonce", "ecdsa-secp256k1", pk, vec![(MSGS[0].to_vec(), [r.to_repr(), s.to_repr()].concat())], Some(expect)));
}

#[test]
fn emudhra_ca_keys_recovered() {
    EMUDHRA_KEYS.into_iter().map(emudhra_p384).for_each(check);
}

#[test]
fn ed25519_small_order_key_flagged() {
    check(ed25519_small_order());
}

#[test]
fn rsa_faulty_crt_signature_factors_modulus() {
    check(rsa_bellcore_fault());
}

#[test]
fn rsa_close_primes_factored_by_fermat() {
    check(rsa_fermat());
}

#[test]
fn rsa_small_private_exponent_found_by_wiener() {
    check(rsa_wiener());
}

#[test]
fn rsa_smooth_p_minus_1_factored_by_pollard() {
    check(rsa_pollard());
}

#[test]
fn rsa_roca_fingerprint_flagged() {
    check(rsa_roca());
}

#[test]
fn ml_dsa_weak_seed_detected() {
    check(ml_dsa_weak_seed());
}

#[test]
fn slh_dsa_weak_seed_detected() {
    check(slh_dsa_weak_seed());
}

#[test]
fn fn_dsa_salt_reuse_flagged_but_padding_ignored() {
    let c = fn_dsa_salt_reuse();
    let all = report(&c, Sev::Ok);
    assert!(all.contains("sig #0 valid") && !all.contains("sig #0 and #2"), "{all}");
    check(c);
}

#[test]
fn genuine_keys_have_no_high_findings() {
    clean_cases().into_iter().for_each(check);
}

/// Writes every case to fixtures/<name>/ for scripts/fixtures.sh. Keys are random, so each run differs.
#[test]
#[ignore = "writes fixtures/; run: cargo test -- --ignored write_fixtures"]
fn write_fixtures() {
    let mut cases = vec![
        ecdsa_nonce_reuse(), schnorr_nonce_reuse(), ed25519_related_nonces(),
        keys_zone(2, "6ASf5EcmmEHTgDJ4X4ZT5vT6iHVJBXPg5AN5YoTCpGWt"), ed25519_small_order(), emudhra_p384(4),
        rsa_bellcore_fault(), rsa_fermat(), rsa_wiener(), rsa_pollard(), rsa_roca(),
        ml_dsa_weak_seed(), slh_dsa_weak_seed(), fn_dsa_salt_reuse(),
    ];
    cases.extend(clean_cases());
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    cases.iter().for_each(|c| write_case(c, &root.join(&c.name)));
}

/// The directory layout `--fixture` reads.
fn write_case(c: &Case, dir: &std::path::Path) {
    std::fs::create_dir_all(dir).unwrap();
    let expect = if c.expect.is_some() { "compromised\n" } else { "clean\n" };
    std::fs::write(dir.join("scheme"), format!("{}\n", c.scheme)).unwrap();
    std::fs::write(dir.join("expect"), expect).unwrap();
    std::fs::write(dir.join("pk"), &c.pk).unwrap();
    for (i, (msg, sig)) in c.items.iter().enumerate() {
        std::fs::write(dir.join(format!("msg{i}")), msg).unwrap();
        std::fs::write(dir.join(format!("sig{i}")), sig).unwrap();
    }
}

#[test]
fn fixture_input_runs_the_same_attacks() {
    let c = ecdsa_nonce_reuse();
    let dir = std::env::temp_dir().join(format!("keysmash-dir-test-{}", std::process::id()));
    write_case(&c, &dir);
    let args = crate::expand_fixtures(&["--fixture".into(), dir.display().to_string()]).unwrap();
    let (scheme, inp) = crate::parse(&args).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let out: Vec<_> = run(&scheme, &inp).unwrap().0.into_iter().map(|x| x.2).collect();
    assert!(out.iter().any(|d| d.contains(c.expect.as_deref().unwrap())), "{out:?}");
}
