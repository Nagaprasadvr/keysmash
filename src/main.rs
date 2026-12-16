mod nonce;
mod schemes;
mod spinner;
mod style;
#[cfg(test)]
mod tests;
mod weak;

use schemes::SCHEMES;
use spinner::Spinner;
use std::io::IsTerminal;
use std::process::ExitCode;
use style::Palette;

#[derive(PartialEq, PartialOrd, Clone, Copy, Debug)]
pub enum Sev {
    Ok,
    Info,
    Warn,
    High,
    Critical,
}

#[derive(Default)]
pub struct Findings(pub Vec<(Sev, String, String)>);

impl Findings {
    pub fn add(&mut self, sev: Sev, check: &str, detail: impl Into<String>) {
        self.0.push((sev, check.into(), detail.into()));
    }
}

/// Parsed CLI input; `items` are (message, signature) pairs.
pub struct Input {
    pub pk: Vec<u8>,
    pub items: Vec<(Vec<u8>, Vec<u8>)>,
    pub ctx: Vec<u8>,
    pub peers: Vec<Vec<u8>>,
    /// `--depth`: bit bound for tiny-key, tiny-nonce and integer-seed searches; `None` = per-scheme default.
    pub depth: Option<u32>,
}

/// Bounds for `--depth`: below 8 is pointless, above 48 the BSGS table alone needs gigabytes.
const DEPTH_RANGE: std::ops::RangeInclusive<u32> = 8..=48;

pub fn run(scheme: &str, inp: &Input) -> Option<Findings> {
    let (_, check) = SCHEMES.iter().find(|s| s.0 == scheme)?;
    let mut f = Findings::default();
    check(inp, &mut f);
    Some(f)
}

/// Family of a scheme name: its first word, or two words for `*-dsa` (ml-dsa, slh-dsa, fn-dsa).
fn family(name: &str) -> &str {
    let first = name.split('-').next().unwrap_or(name);
    match name.split('-').nth(1) {
        Some("dsa") => &name[..first.len() + 4],
        _ => first,
    }
}

fn help(p: Palette) -> String {
    let (h, l, r) = (p.scheme(), p.label(), p.reset());
    let mut schemes = String::new();
    for group in SCHEMES.chunk_by(|a, b| family(a.0) == family(b.0)) {
        for (i, line) in group.chunks(3).enumerate() {
            let fam = if i == 0 { family(group[0].0) } else { "" };
            let names: Vec<_> = line.iter().map(|s| format!("{:<20}", s.0)).collect();
            schemes += &format!("  {l}{fam:<10}{r} {}\n", names.concat().trim_end());
        }
    }
    format!(
        "keysmash: audit a signing key and its signatures for known attacks

{h}USAGE{r}
  keysmash <scheme> --pk <v> [--msg <v> --sig <v>]... [options]
  keysmash [<scheme>] --fixture <path> [options]

{h}OPTIONS{r}
  --fixture <path>  read inputs from a directory: scheme, pk, msg0/sig0, msg1/sig1…, ctx, peer0…
                    {l}(missing files are skipped; its scheme file is used if <scheme> is omitted){r}
  --pk <v>          public key {l}(required unless a --fixture has one){r}
  --msg <v>         message for the --sig at the same position; a single --msg is shared by all
  --sig <v>         signature, repeatable; nonce-reuse attacks need two or more
  --ctx <v>         context string for ML-DSA, SLH-DSA and FN-DSA {l}(at most 255 bytes){r}
  --peer <v>        another RSA public key to test for shared primes, repeatable
  --depth <bits>    search tiny keys, tiny nonces and integer seeds below 2^bits {l}(8–48){r}
                    {l}defaults: EC 20, Ed25519 seeds 16, ML-DSA seeds 12, SLH-DSA none.{r}
                    {l}EC uses baby-step giant-step (2^(bits/2) steps, ~16·2^(bits/2) bytes RAM);{r}
                    {l}seed searches are linear, so above ~24 they take hours{r}
  -h, --help        show this help

  {l}<v> is hex (0x optional) or @path to read raw bytes from a file{r}

{h}SCHEMES{r}
{schemes}
{h}EXAMPLES{r}
  keysmash ecdsa-secp256k1 --pk 02a1… --msg @one.bin --sig @one.sig --msg @two.bin --sig @two.sig
  keysmash rsa-pkcs1-sha256 --pk @key.pem --msg @msg.bin --sig @sig.bin
  keysmash falcon-512 --pk @falcon.pk
  keysmash --fixture fixtures/ecdsa-nonce-reuse

{h}EXIT CODES{r}
  0  no HIGH or CRITICAL finding
  1  key or signature is broken, invalid or recoverable
  2  usage error
"
    )
}

/// Replaces each `--fixture <path>` with the flags its files stand for (scheme, pk, msgN/sigN, ctx,
/// peerN); its `scheme` file is used only when no scheme is given on the command line.
fn expand_fixtures(args: &[String]) -> Result<Vec<String>, String> {
    let (mut out, mut scheme) = (vec![], None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a != "--fixture" {
            out.push(a.clone());
            continue;
        }
        let dir = std::path::Path::new(it.next().ok_or("--fixture needs a value")?);
        if !dir.is_dir() {
            return Err(format!("{}: not a directory", dir.display()));
        }
        let at = |name: &str| dir.join(name).exists().then(|| format!("@{}", dir.join(name).display()));
        if let Ok(s) = std::fs::read_to_string(dir.join("scheme")) {
            scheme = Some(s.trim().to_string());
        }
        for (flag, name) in [("--pk", "pk"), ("--ctx", "ctx")] {
            out.extend(at(name).map(|v| [flag.to_string(), v]).into_iter().flatten());
        }
        for i in 0.. {
            let Some(sig) = at(&format!("sig{i}")) else { break };
            let msg = at(&format!("msg{i}")).ok_or(format!("{}: sig{i} has no msg{i}", dir.display()))?;
            out.extend(["--msg".into(), msg, "--sig".into(), sig]);
        }
        for i in 0.. {
            let Some(peer) = at(&format!("peer{i}")) else { break };
            out.extend(["--peer".into(), peer]);
        }
    }
    if let Some(s) = scheme
        && out.first().is_none_or(|a| a.starts_with('-'))
    {
        out.insert(0, s);
    }
    Ok(out)
}

/// `@path` reads raw file bytes, anything else is hex (optional 0x prefix).
fn value(v: &str) -> Result<Vec<u8>, String> {
    match v.strip_prefix('@') {
        Some(path) => std::fs::read(path).map_err(|e| format!("{path}: {e}")),
        None => hex::decode(v.trim_start_matches("0x")).map_err(|e| format!("bad hex '{v}': {e}")),
    }
}

fn parse(args: &[String]) -> Result<(String, Input), String> {
    let scheme = args.first().ok_or("missing <scheme>")?.clone();
    if !SCHEMES.iter().any(|s| s.0 == scheme) {
        return Err(format!("unknown scheme '{scheme}'"));
    }
    let (mut pk, mut sigs, mut msgs, mut ctx, mut peers, mut depth) = (None, vec![], vec![], vec![], vec![], None);
    let mut it = args[1..].iter();
    while let Some(flag) = it.next() {
        let raw = it.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--depth" => match raw.parse() {
                Ok(d) if DEPTH_RANGE.contains(&d) => depth = Some(d),
                _ => return Err(format!("--depth must be a number of bits in {DEPTH_RANGE:?}")),
            },
            "--pk" => pk = Some(value(raw)?),
            "--sig" => sigs.push(value(raw)?),
            "--msg" => msgs.push(value(raw)?),
            "--ctx" => ctx = value(raw)?,
            "--peer" => peers.push(value(raw)?),
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    if ctx.len() > 255 {
        return Err("--ctx is at most 255 bytes".into());
    }
    if msgs.len() != sigs.len() && !(msgs.len() == 1 && !sigs.is_empty()) {
        return Err("give one --msg per --sig, or a single --msg shared by all".into());
    }
    let items = sigs
        .into_iter()
        .enumerate()
        .map(|(i, s)| (msgs[i.min(msgs.len() - 1)].clone(), s))
        .collect();
    Ok((
        scheme,
        Input {
            pk: pk.ok_or("missing --pk")?,
            items,
            ctx,
            peers,
            depth,
        },
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", help(Palette::for_stream(std::io::stdout().is_terminal())));
        return ExitCode::SUCCESS;
    }
    let (scheme, inp) = match expand_fixtures(&args).and_then(|a| parse(&a)) {
        Ok(x) => x,
        Err(e) => {
            let p = Palette::for_stream(std::io::stderr().is_terminal());
            eprintln!("{}error:{} {e}", p.error(), p.reset());
            eprintln!("{}run `keysmash --help` for usage and the list of schemes{}", p.label(), p.reset());
            return ExitCode::from(2);
        }
    };
    let spinner = Spinner::start(format!("running {scheme} attacks"));
    let found = run(&scheme, &inp);
    drop(spinner);
    let f = found.expect("parse() only accepts registered schemes");
    let p = Palette::for_stream(std::io::stdout().is_terminal());
    let r = p.reset();
    println!("{}scheme:{r} {}{scheme}{r}\n", p.label(), p.scheme());
    for (sev, check, detail) in &f.0 {
        let sev_name = format!("{sev:?}").to_uppercase();
        println!(
            "{}{sev_name:<9}{r} {}{check:<28}{r} {detail}",
            p.sev(*sev),
            p.label()
        );
    }
    let worst =
        f.0.iter()
            .map(|x| x.0)
            .fold(Sev::Ok, |a, b| if b > a { b } else { a });
    let verdict = if worst >= Sev::High {
        "NOT LEGIT / COMPROMISED"
    } else {
        "no exploitable weakness found"
    };
    println!("\n{}verdict:{r} {}{verdict}{r}", p.label(), p.sev(worst));
    if worst >= Sev::High {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
