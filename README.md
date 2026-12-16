# keysmash

Audits a public key and its signatures for known, offline-exploitable weaknesses, classical and
post-quantum. Give it a scheme, a public key and any (message, signature) pairs. It verifies them,
then tries to break the key with every attack below that applies.

## Run

```sh
scripts/cli.sh <scheme> --pk <v> [--msg <v> --sig <v>]... [--ctx <v>] [--peer <v>]...   # from anywhere, release build
cargo install --locked --path .                                                          # or install the `keysmash` binary
```

| Option | Meaning |
|---|---|
| `--fixture <path>` | Read inputs from a directory: `scheme`, `pk`, `msg0`/`sig0`, `msg1`/`sig1`…, `ctx`, `peer0`…; missing files are skipped. Its `scheme` file is used when `<scheme>` is omitted. Combines with the flags below. |
| `--pk <v>` | Required unless a `--fixture` has one. Public key: SEC1 (ECDSA), 32-byte x-only (BIP340), 32 bytes (Ed25519), PKCS#1 or SPKI DER/PEM (RSA), raw encoding (PQC). |
| `--sig <v>` | Signature; repeatable. Nonce-reuse attacks need two or more. ECDSA takes `r‖s` or DER. |
| `--msg <v>` | Message for the `--sig` at the same position, or one `--msg` shared by all. |
| `--ctx <v>` | Context string for ML-DSA, SLH-DSA and FN-DSA (default empty). |
| `--peer <v>` | Other RSA public keys, repeatable, checked for shared primes (batch GCD). |
| `--depth <bits>` | Search tiny private keys, tiny nonces and integer seeds below 2^bits (8–48). EC/Ed25519/Schnorr tiny keys and nonces use baby-step giant-step (default 20): 2^(bits/2) steps and about 32·2^(bits/2) bytes of RAM, so `--depth 40` runs in seconds. Integer-seed searches (Ed25519 16, ML-DSA 12, SLH-DSA off by default) are linear and capped at 24 bits. RSA and Falcon ignore it. |

`<v>` is hex (an optional `0x` is fine) or `@file` for raw bytes. With no `--sig`, only the key is checked.

```sh
# Two ECDSA signatures that may share a nonce
keysmash ecdsa-secp256k1 --pk 02a1… --msg 6f6e65 --sig 3045… --msg 74776f --sig 3044…

# RSA key, PEM file, plus a signature
keysmash rsa-pkcs1-sha256 --pk @key.pem --msg @msg.bin --sig @sig.bin

# Falcon-512 key only
keysmash falcon-512 --pk @falcon.pk
```

Output is one line per check (`OK`, `INFO`, `WARN`, `HIGH`, `CRITICAL`), then a verdict. A recovered
private key or factorisation is printed in the `CRITICAL` line. Colors follow the quantumraft palette
and switch off for pipes, `NO_COLOR` and `TERM=dumb`; `CLICOLOR_FORCE=1` keeps them on in a pipe. On a terminal a spinner shows during long runs.

| Exit code | Meaning |
|---|---|
| `0` | No `HIGH` or `CRITICAL` finding |
| `1` | Key or signature is broken, invalid or recoverable |
| `2` | Usage error |

## Schemes

| Family | `<scheme>` | Library |
|---|---|---|
| Ed25519 | `ed25519` | ed25519-dalek, curve25519-dalek |
| ECDSA (SHA-256 / SHA-384) | `ecdsa-secp256k1`, `ecdsa-p256`, `ecdsa-p384` | k256, p256, p384 |
| Schnorr (BIP340) | `schnorr-secp256k1` | k256 |
| RSA (SHA-256) | `rsa-pkcs1-sha256`, `rsa-pss-sha256` | rsa, num-bigint |
| ML-DSA (FIPS 204) | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | fips204 |
| SLH-DSA (FIPS 205) | `slh-dsa-{sha2,shake}-{128,192,256}{s,f}` | fips205 |
| Falcon (round 3, compressed or padded) | `falcon-512`, `falcon-1024` | pqcrypto-falcon |
| FN-DSA (FIPS 206 draft) | `fn-dsa-512`, `fn-dsa-1024` | fn-dsa |

The full list lives in `src/schemes.rs`.

## Attacks

| Family | Recovers the key or forges | Validity checks |
|---|---|---|
| ECDSA, BIP340 | nonce reuse · related nonces (k₂ = k₁ ± 1024) · nonce = private key · nonce = message hash (ECDSA) · tiny nonce or key (< 2^depth, baby-step giant-step) · low-entropy / brainwallet key | point on curve · r, s range (CVE-2022-21449) · high-S malleability · verify |
| Ed25519 | nonce reuse · related nonces · nonce = key · tiny nonce or scalar · weak seed | non-canonical, small-order and mixed-order A and R · S ≥ ℓ · strict vs lax verify |
| RSA | small factors · Fermat · Pollard p−1 · Wiener · ROCA · shared primes with `--peer` · Bellcore CRT fault · Bleichenbacher'06 forgery · e = 1 | key size · e · signature range · verify |
| ML-DSA | weak ξ seed | encoding · low-entropy ρ · verify |
| SLH-DSA | weak SK.seed · randomizer reused across messages | length · low-entropy PK.seed · verify |
| Falcon, FN-DSA | salt reuse on one message (leaks a lattice vector) · salt reuse across messages | header and coefficients · low-entropy h · verify |

Every key-recovery result is confirmed by recomputing the public key, so a `CRITICAL` "private key
recovered" line is never a guess.

**Not covered:** lattice (HNP) attacks on biased or partly leaked ECDSA nonces, the Debian OpenSSL
weak-key blocklist, the Ed25519 double-public-key oracle, side-channel and fault attacks on PQC
signers, and Falcon weak seeds (key generation from a seed is not standardised).

## Fixtures

`fixtures/<case>/` holds ready-made inputs: `scheme`, `expect` (`compromised` or `clean`), and raw
`pk`, `msg0`/`sig0`, `msg1`/`sig1`… bytes. They cover every attack family plus genuine keys for each
scheme, which must come out clean.

```sh
scripts/fixtures.sh                        # run all, PASS/FAIL against `expect`
scripts/fixtures.sh -v ecdsa-nonce-reuse   # one case, full report
scripts/cli.sh --fixture fixtures/ecdsa-nonce-reuse   # the CLI directly; works on any directory in this layout
cargo test -- --ignored write_fixtures     # regenerate (new random keys each time)
```

## Test

```sh
scripts/test.sh            # clippy (warnings are errors), then the test suite
scripts/test.sh ecdsa      # only tests whose name matches
```
