//! `signet`: keys, signing, checking and inspecting signet envelopes.
//!
//! Run `signet help` for the commands. Exit codes: 0 success, 1 rejected or
//! failed, 2 usage error.

#![forbid(unsafe_code)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use signet::envelope::Envelope;
use signet::scheme::SecretKey;
use signet::sign::{add_signature, add_signature_unchecked, statement_for};
use signet::statement::{POLICY_SUBJECT, POLICY_TYPE, Statement};
use signet::wire::hex;
use signet::{Expect, Name, Policy, keyfile};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
signet: hybrid Ed25519 + ML-DSA-65 signatures under a k-of-n policy

  signet keygen --out KEY --pub PUB [--plain]
      New key. KEY is passphrase-encrypted unless --plain (only for loading
      into systemd-creds). PUB gets the public key line for the policy.
  signet pubkey --key KEY
      Print the public key (base64) for a key file.
  signet policy check POLICY
      Check a policy file and print its summary and the pin line.
  signet sign --policy POLICY --key KEY --signer ID --payload FILE
              --type TYPE --subject NAME [--generation N] [--expires UNIX]
              [--envelope FILE.signet] [--yes]
      Add your signature. If the envelope exists, its statement is used and
      checked against the payload; otherwise --generation is required and a
      new envelope is started. You confirm by typing the first 8 characters
      of the payload hash. --yes is accepted only with a key read from
      /run/credentials/.
  signet sign-policy --current CUR.toml --new NEW.toml --key KEY --signer ID
              [--envelope NEW.toml.signet] [--yes]
      Sign a policy update. The signer may be in the current or new policy.
  signet verify --policy POLICY --payload FILE --envelope FILE.signet
              --namespace NS --type TYPE --subject NAME [--now UNIX]
      Check without state (no rollback check, nothing written).
  signet inspect FILE.signet
      Print what an envelope says and who signed it (no verification).
  signet state init DIR
      Create an empty state (install time, as the verifying user).
  signet state reset DIR NAMESPACE
      Drop a namespace's records (recovery; see docs/ceremony.md).
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Usage(m)) => {
            eprintln!("usage error: {m}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Run(m)) => {
            eprintln!("signet: {m}");
            ExitCode::from(1)
        }
    }
}

enum Fail {
    Usage(String),
    Run(String),
}

impl From<signet::Error> for Fail {
    fn from(e: signet::Error) -> Self {
        Fail::Run(e.to_string())
    }
}

type R<T> = Result<T, Fail>;

fn usage<T>(m: impl Into<String>) -> R<T> {
    Err(Fail::Usage(m.into()))
}

fn fail<T>(m: impl Into<String>) -> R<T> {
    Err(Fail::Run(m.into()))
}

/// `--flag value` pairs and bare `--switch`es.
struct Opts {
    vals: BTreeMap<String, String>,
    switches: Vec<String>,
}

fn opts(args: &[String], switch_names: &[&str], allowed: &[&str]) -> R<Opts> {
    let mut vals = BTreeMap::new();
    let mut switches = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let Some(name) = a.strip_prefix("--") else {
            return usage(format!("unexpected argument {a:?}"));
        };
        if switch_names.contains(&name) {
            switches.push(name.to_string());
        } else if allowed.contains(&name) {
            let Some(v) = it.next() else {
                return usage(format!("--{name} needs a value"));
            };
            if vals.insert(name.to_string(), v.clone()).is_some() {
                return usage(format!("--{name} given twice"));
            }
        } else {
            return usage(format!("unknown option --{name}"));
        }
    }
    Ok(Opts { vals, switches })
}

impl Opts {
    fn req(&self, k: &str) -> R<&str> {
        self.vals
            .get(k)
            .map(String::as_str)
            .ok_or_else(|| Fail::Usage(format!("--{k} is required")))
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.vals.get(k).map(String::as_str)
    }
    fn has(&self, k: &str) -> bool {
        self.switches.iter().any(|s| s == k)
    }
    fn num(&self, k: &str) -> R<Option<u64>> {
        match self.get(k) {
            None => Ok(None),
            Some(v) if !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) => v
                .parse()
                .map(Some)
                .map_err(|_| Fail::Usage(format!("--{k} is too large"))),
            Some(_) => usage(format!("--{k} must be a whole number (digits only)")),
        }
    }
}

fn read(path: &str, max: u64) -> R<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| Fail::Run(format!("{path}: {e}")))?;
    let mut b = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut b)
        .map_err(|e| Fail::Run(format!("{path}: {e}")))?;
    if b.len() as u64 > max {
        return fail(format!("{path} is larger than {max} bytes"));
    }
    Ok(b)
}

/// Write a new file that must not already exist, mode 0600.
fn write_new(path: &str, bytes: &[u8]) -> R<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Fail::Run(format!("{path}: {e}")))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| Fail::Run(format!("{path}: {e}")))
}

/// Replace a file atomically (for envelopes, which gain signatures).
fn write_replace(path: &str, bytes: &[u8]) -> R<()> {
    let tmp = format!("{path}.tmp-signet");
    let _ = std::fs::remove_file(&tmp);
    write_new(&tmp, bytes)?;
    std::fs::rename(&tmp, path).map_err(|e| Fail::Run(format!("{path}: {e}")))
}

const MAX_PAYLOAD: u64 = 64 * 1024 * 1024;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn run(args: &[String]) -> R<()> {
    let Some((cmd, rest)) = args.split_first() else {
        return usage("no command");
    };
    match cmd.as_str() {
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(())
        }
        "keygen" => keygen(rest),
        "pubkey" => pubkey(rest),
        "policy" => match rest {
            [sub, p] if sub == "check" => policy_check(p),
            _ => usage("policy check POLICY"),
        },
        "sign" => sign(rest),
        "sign-policy" => sign_policy(rest),
        "verify" => verify(rest),
        "inspect" => match rest {
            [f] => inspect(f),
            _ => usage("inspect FILE.signet"),
        },
        "state" => match rest {
            [sub, dir] if sub == "init" => {
                signet::init_state(Path::new(dir))?;
                println!("created an empty state in {dir}");
                Ok(())
            }
            [sub, dir, ns] if sub == "reset" => {
                signet::reset_namespace(Path::new(dir), &Name::new(ns)?)?;
                println!("dropped every record for {ns} in {dir}");
                Ok(())
            }
            _ => usage("state init DIR | state reset DIR NAMESPACE"),
        },
        other => usage(format!("unknown command {other:?}")),
    }
}

fn passphrase(confirm: bool) -> R<zeroize::Zeroizing<String>> {
    let read = |prompt: &str| -> R<zeroize::Zeroizing<String>> {
        rpassword::prompt_password(prompt)
            .map(zeroize::Zeroizing::new)
            .map_err(|e| Fail::Run(format!("reading passphrase: {e}")))
    };
    let p = read("passphrase: ")?;
    if confirm && *p != *read("again: ")? {
        return fail("the passphrases differ");
    }
    Ok(p)
}

fn keygen(args: &[String]) -> R<()> {
    let o = opts(args, &["plain"], &["out", "pub"])?;
    let (out, pubf) = (o.req("out")?, o.req("pub")?);
    let sk = SecretKey::generate()?;
    let pk = sk.public_key()?;
    let file = zeroize::Zeroizing::new(if o.has("plain") {
        eprintln!(
            "writing an UNENCRYPTED key: load it with `systemd-creds encrypt`, then delete this file"
        );
        keyfile::plain(&sk)
    } else {
        let p = passphrase(true)?;
        keyfile::seal(
            &sk,
            p.as_bytes(),
            keyfile::DEFAULT_M_COST,
            keyfile::DEFAULT_T_COST,
            keyfile::DEFAULT_P_COST,
        )?
    });
    write_new(out, &file)?;
    let line = format!(
        "signet-pub-v1 mldsa65-ed25519-sha512 {}\n",
        B64.encode(pk.as_bytes())
    );
    write_new(pubf, line.as_bytes())?;
    println!("key written to {out}; public key to {pubf}");
    println!(
        "public key fingerprint (SHA-256): {}",
        hex(&pk.fingerprint())
    );
    Ok(())
}

/// Load a key file: encrypted ones ask for the passphrase; plain ones only
/// from /run/credentials/. Returns the key and whether it came from there.
fn load_key(path: &str) -> R<(SecretKey, bool)> {
    let file = zeroize::Zeroizing::new(read(path, 4096)?);
    if keyfile::is_encrypted(&file) {
        let p = passphrase(false)?;
        return Ok((keyfile::open_sealed(&file, p.as_bytes())?, false));
    }
    let canon = std::fs::canonicalize(path).map_err(|e| Fail::Run(format!("{path}: {e}")))?;
    if !canon.starts_with("/run/credentials/") {
        return fail(
            "an unencrypted key file is only read from /run/credentials/ (a systemd credential)",
        );
    }
    Ok((keyfile::open_plain(&file)?, true))
}

fn pubkey(args: &[String]) -> R<()> {
    let o = opts(args, &[], &["key"])?;
    let (sk, _) = load_key(o.req("key")?)?;
    println!("{}", B64.encode(sk.public_key()?.as_bytes()));
    Ok(())
}

fn policy_check(path: &str) -> R<()> {
    let bytes = read(path, signet::policy::MAX_FILE as u64)?;
    let p = Policy::parse(&bytes)?;
    print!("{}", p.describe());
    print!("pin line: {}", signet::render_pin(p.version, &p.id));
    Ok(())
}

fn summarise(st: &Statement, policy: Option<&Policy>, env: &Envelope) -> String {
    let mut s = String::new();
    s.push_str(&format!("  namespace     {}\n", st.namespace));
    s.push_str(&format!("  payload type  {}\n", st.payload_type));
    s.push_str(&format!("  subject       {}\n", st.subject));
    s.push_str(&format!("  payload size  {} bytes\n", st.payload_len));
    s.push_str(&format!(
        "  payload hash  SHA-512 {}\n",
        hex(&st.payload_sha512)
    ));
    s.push_str(&format!("  generation    {}\n", st.generation));
    s.push_str(&format!("  policy id     {}", hex(&st.policy_id)));
    if let Some(p) = policy {
        s.push_str(&format!(
            " (version {}{})",
            p.version,
            if p.id == st.policy_id {
                ""
            } else {
                ", DOES NOT MATCH"
            }
        ));
    }
    s.push('\n');
    let exp = st
        .expiry
        .map_or_else(|| "never".to_string(), |t| format!("{t} (Unix seconds)"));
    s.push_str(&format!("  expires       {exp}\n"));
    let who: Vec<&str> = env.entries.iter().map(|e| e.signer.as_str()).collect();
    s.push_str(&format!(
        "  signed so far {}\n",
        if who.is_empty() {
            "nobody".into()
        } else {
            who.join(", ")
        }
    ));
    s
}

/// The operator types the first 8 hex characters of the payload hash.
fn confirm(st: &Statement, yes_allowed: bool, yes: bool) -> R<()> {
    if yes {
        if !yes_allowed {
            return usage(
                "--yes needs a key from /run/credentials/ (a human signer confirms by typing)",
            );
        }
        return Ok(());
    }
    let full = hex(&st.payload_sha512);
    let want = full.get(..8).unwrap_or_default();
    eprint!(
        "Check the hash above against one computed on this machine (sha512sum). Type its first 8 characters to sign: "
    );
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| Fail::Run(e.to_string()))?;
    if line.trim() != want {
        return fail("confirmation didn't match; nothing signed");
    }
    Ok(())
}

fn sign(args: &[String]) -> R<()> {
    let o = opts(
        args,
        &["yes"],
        &[
            "policy",
            "key",
            "signer",
            "payload",
            "type",
            "subject",
            "generation",
            "expires",
            "envelope",
        ],
    )?;
    let policy = Policy::parse(&read(o.req("policy")?, signet::policy::MAX_FILE as u64)?)?;
    let payload_path = o.req("payload")?;
    let payload = read(payload_path, MAX_PAYLOAD)?;
    let payload_type = Name::new(o.req("type")?)?;
    let subject = Name::new(o.req("subject")?)?;
    let signer = Name::new(o.req("signer")?)?;
    if policy.payload_rule(&payload_type).is_none() {
        return fail(format!(
            "payload type {payload_type} isn't declared in the policy"
        ));
    }
    let env_path = o
        .get("envelope")
        .map_or_else(|| format!("{payload_path}.signet"), String::from);

    let mut env = if Path::new(&env_path).exists() {
        let env = Envelope::decode(&read(&env_path, signet::envelope::MAX_FILE as u64)?)?;
        let st = &env.statement;
        if st.namespace != policy.namespace
            || st.payload_type != payload_type
            || st.subject != subject
        {
            return fail("the existing envelope is for a different namespace, type or subject");
        }
        if st.policy_id != policy.id {
            return fail("the existing envelope names a different policy than --policy");
        }
        let g = o.num("generation")?.unwrap_or(st.generation);
        let expiry = if o.get("expires").is_some() {
            o.num("expires")?
        } else {
            st.expiry
        };
        // The statement must be exactly the one this command would write, so
        // a planted envelope can't smuggle in other fields.
        let want = statement_for(&policy, &payload_type, &subject, &payload, g, expiry)?;
        if want.encode() != env.statement_bytes {
            return fail(
                "the existing envelope's statement differs from this payload, generation or expiry",
            );
        }
        env
    } else {
        let Some(g) = o.num("generation")? else {
            return usage("--generation is required for a new envelope");
        };
        let expiry = o.num("expires")?;
        if let Some(t) = expiry
            && t <= now()
        {
            return fail("--expires is in the past");
        }
        Envelope::new(statement_for(
            &policy,
            &payload_type,
            &subject,
            &payload,
            g,
            expiry,
        )?)
    };
    signet::verify::check_existing_signatures(&env, &[&policy])?;
    let role = policy
        .signer(&signer)
        .map_or("not in this policy", |s| s.role.as_str());
    eprintln!(
        "About to sign as {signer} ({role}):\n{}",
        summarise(&env.statement, Some(&policy), &env)
    );
    let (sk, from_creds) = load_key(o.req("key")?)?;
    confirm(&env.statement, from_creds, o.has("yes"))?;
    add_signature(&mut env, &policy, &signer, &sk)?;
    write_replace(&env_path, &env.encode()?)?;
    println!("signed; {} signature(s) in {env_path}", env.entries.len());
    Ok(())
}

fn sign_policy(args: &[String]) -> R<()> {
    let o = opts(
        args,
        &["yes"],
        &["current", "new", "key", "signer", "envelope"],
    )?;
    let cur = Policy::parse(&read(o.req("current")?, signet::policy::MAX_FILE as u64)?)?;
    let new_path = o.req("new")?;
    let new_bytes = read(new_path, signet::policy::MAX_FILE as u64)?;
    let new = Policy::parse(&new_bytes)?;
    let signer = Name::new(o.req("signer")?)?;
    if new.namespace != cur.namespace || Some(new.version) != cur.version.checked_add(1) {
        return fail(format!(
            "the new policy must be {} version {}",
            cur.namespace,
            cur.version.saturating_add(1)
        ));
    }
    let env_path = o
        .get("envelope")
        .map_or_else(|| format!("{new_path}.signet"), String::from);
    let want = Statement {
        namespace: cur.namespace.clone(),
        payload_type: Name::new(POLICY_TYPE)?,
        subject: Name::new(POLICY_SUBJECT)?,
        payload_len: new_bytes.len() as u64,
        payload_sha512: signet::verify::sha512(&new_bytes),
        generation: new.version,
        policy_id: cur.id,
        expiry: None,
    };
    let mut env = if Path::new(&env_path).exists() {
        let env = Envelope::decode(&read(&env_path, signet::envelope::MAX_FILE as u64)?)?;
        // Byte-for-byte the statement a policy update must have; anything
        // else (another payload type, an expiry) is refused.
        if env.statement_bytes != want.encode() {
            return fail(
                "the existing envelope isn't a policy update for exactly these two policies",
            );
        }
        env
    } else {
        Envelope::new(want)
    };
    signet::verify::check_existing_signatures(&env, &[&cur, &new])?;
    let key_of = cur
        .signer(&signer)
        .or_else(|| new.signer(&signer))
        .ok_or_else(|| Fail::Run(format!("{signer} is in neither policy")))?;
    eprintln!(
        "Current policy:\n{}\nNew policy:\n{}",
        cur.describe(),
        new.describe()
    );
    eprintln!(
        "About to sign the update as {signer}:\n{}",
        summarise(&env.statement, Some(&cur), &env)
    );
    let (sk, from_creds) = load_key(o.req("key")?)?;
    if sk.public_key()? != key_of.key {
        return fail(format!("this key isn't {signer}'s key"));
    }
    confirm(&env.statement, from_creds, o.has("yes"))?;
    add_signature_unchecked(&mut env, &signer, &sk)?;
    write_replace(&env_path, &env.encode()?)?;
    println!("signed; {} signature(s) in {env_path}", env.entries.len());
    Ok(())
}

fn verify(args: &[String]) -> R<()> {
    let o = opts(
        args,
        &[],
        &[
            "policy",
            "payload",
            "envelope",
            "namespace",
            "type",
            "subject",
            "now",
        ],
    )?;
    let policy = Policy::parse(&read(o.req("policy")?, signet::policy::MAX_FILE as u64)?)?;
    let payload = read(o.req("payload")?, MAX_PAYLOAD)?;
    let env = read(o.req("envelope")?, signet::envelope::MAX_FILE as u64)?;
    let expect = Expect::new(o.req("namespace")?, o.req("type")?, o.req("subject")?)?;
    let c = signet::check(&policy, &expect, &payload, &env, o.num("now")?)?;
    let who: Vec<&str> = c.signers.iter().map(Name::as_str).collect();
    println!(
        "valid: generation {}, signed by {} ({} counted); no rollback check was done",
        c.statement.generation,
        who.join(", "),
        c.counted
    );
    Ok(())
}

fn inspect(path: &str) -> R<()> {
    let env = Envelope::decode(&read(path, signet::envelope::MAX_FILE as u64)?)?;
    println!(
        "{path} (not verified):\n{}",
        summarise(&env.statement, None, &env)
    );
    Ok(())
}
