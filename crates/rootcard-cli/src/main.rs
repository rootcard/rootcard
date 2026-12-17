//! The `rootcard` key tool (SPEC §18.2): the only program besides `keytool.html` that takes a recovery key ([PWR-6]).
//! It works offline with account files and recovery cards, and talks to a host only when given one, and to linked
//! services and a DNS-over-HTTPS resolver only for `rootcard link` ([KT-1]).

#![forbid(unsafe_code)]

use rootcard::account::InstanceMode;
use rootcard::crypto::sha256;
use rootcard::encoding::{base64url_encode, hex_decode, hex_encode};
use rootcard::file::{account_file_name, card_text, import_account, read_card};
use rootcard::json::{Value, canonical, parse_json, parse_limited};
use rootcard::links::{Link, link_token};
use rootcard::log::{LogState, VerifyOptions, verify_log};
use rootcard::proof::{ProofBy, prove, statement_challenge, verify_proof};
use rootcard::vault::{Kdf, NewSlot, Secret, check_password, unlock_vault};
use rootcard_cli::{
    DEFAULT_DNS_RESOLVER, Env, Identity, LinkCheck, NewAt, R, Sources, Transport, add_password, check_links,
    check_one_link, check_resolver, code, current, current_vault, editable_links, gather, home_url, new_identity,
    publish_links, resolve_host, retire, rotate, sign_in, sign_out, submit_instance,
};
use std::process::ExitCode;
use zeroize::Zeroizing;

const USAGE_TEMPLATE: &str = "rootcard - the key tool for rootcard identities

USAGE:
    rootcard <COMMAND> [OPTIONS]

COMMANDS (high power: they ask for the recovery card):
    new --realm R --username U [--host URL] [--label L] [--dir D]
                        Create an identity: a recovery key, the inception, and with --host a
                        registration with one password. Writes the card and the account file.
    restore --card F --host URL [--account F] [--label L]
                        A new instance at a host, carrying the data and the passwords over
    fresh --card F --host URL [--account F] [--label L]
                        A new instance with an empty vault and one new password
    reset-password --card F [--account F] [--label L]
                        A forgotten password: a new instance at the primary host with one new password
    add-password --card F [--account F] --label L
                        Add a password slot
    revoke-password --card F [--account F] --slot ID
                        Remove a password slot (a new instance at the primary host)
    rotate-recovery --card F [--account F] [--dir D]
                        Replace the recovery key; writes the new card
    retire --card F [--account F] --yes
                        Close the identity forever

    Every high-power command gathers the newest log from the card, --account F and every
    --from URL host, and stops on a fork ([KT-2]).

    A host URL without a path (https://example.com) is looked up at
    /.well-known/rootcard, which may name the host's base URL on that domain ([HST-23]).

COMMANDS (no recovery key):
    card --card F [--json]          Print the recovery card (text, or the QR payload)
    inspect F                       Verify an account file, a card or a log and show it
    prove --account F --challenge HEX|--statement JSON --recipient R
                                    An account proof (asks for a password)
    prove --card F --challenge HEX|--statement JSON --recipient R
                                    A root proof (asks for the recovery card)
    verify --log F --proof F --challenge HEX|--statement JSON --recipient R
                                    Verify a proof
    version                         Print the tool and format versions

COMMANDS (linked accounts, SPEC 12.3; low power: a password, never the recovery key):
    link check --account F [--from URL] [--dns-resolver URL]
                        Check the identity's links: read each service and DNS now
    link token --account F          Print the link token to place at the service
    link add --account F --service S --name N [--uid U] [--ref R] [--slot S] [--unchecked]
             [--from URL] [--dns-resolver URL]
                        Check a new link, then publish it in the public profile. GitHub needs
                        --uid (the numeric id) and --ref bio or --ref gist:ID.
    link remove --account F --service S --name N [--slot S] [--from URL]
                        Remove a link from the public profile
    add and remove sign in at the primary host with a password (--slot picks one by id or
    label) and write the updated account file back to --account F. Links are public.
    DNS is read over DNS-over-HTTPS from --dns-resolver (default {RESOLVER}).

Passwords are read from the terminal without echo, or from the environment variable
ROOTCARD_PASSWORD when set (for scripts). Only enter your recovery key in this tool.";

fn usage() -> String {
    USAGE_TEMPLATE.replace("{RESOLVER}", DEFAULT_DNS_RESOLVER)
}

struct Args {
    rest: Vec<String>,
}

impl Args {
    fn opt(&self, name: &str) -> Option<String> {
        let i = self.rest.iter().position(|a| a == name)?;
        self.rest.get(i + 1).cloned()
    }
    fn req(&self, name: &str) -> R<String> {
        self.opt(name).ok_or_else(|| format!("missing {name}"))
    }
    fn all(&self, name: &str) -> Vec<String> {
        self.rest
            .windows(2)
            .filter(|w| w[0] == name)
            .map(|w| w[1].clone())
            .collect()
    }
    fn flag(&self, name: &str) -> bool {
        self.rest.iter().any(|a| a == name)
    }
    fn positional(&self) -> Option<String> {
        self.rest.first().filter(|a| !a.starts_with("--")).cloned()
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random(buf: &mut [u8]) {
    if getrandom::fill(buf).is_err() {
        eprintln!("the operating system's random generator failed");
        std::process::exit(70);
    }
}

fn read_json(path: &str) -> R<Value> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    parse_limited(&bytes, rootcard::file::FILE_LIMIT).map_err(|e| format!("{path}: {}", code(e)))
}

fn write_json(path: &str, v: &Value) -> R<()> {
    let mut b = canonical(v);
    b.push(b'\n');
    std::fs::write(path, b).map_err(|e| format!("{path}: {e}"))?;
    eprintln!("wrote {path}");
    Ok(())
}

fn password(prompt: &str) -> R<Zeroizing<String>> {
    if let Ok(p) = std::env::var("ROOTCARD_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| format!("reading the password: {e}"))
}

fn new_password(username: &str) -> R<Zeroizing<String>> {
    loop {
        let p = password("New password: ")?;
        if let Err(e) = check_password(&p, username) {
            if std::env::var("ROOTCARD_PASSWORD").is_ok() {
                return Err(code(e));
            }
            eprintln!("{}", code(e));
            continue;
        }
        if std::env::var("ROOTCARD_PASSWORD").is_ok() || *password("Repeat it: ")? == *p {
            return Ok(p);
        }
        eprintln!("the passwords differ");
    }
}

// --- HTTP (HOST_PROTOCOL.md) ---

/// The key tool's HTTP: `ureq` with rustls, HTTPS only (loopback over HTTP for development hosts).
struct Http {
    agent: ureq::Agent,
    /// For host pointers ([HST-23]): redirects are not followed.
    pointer: ureq::Agent,
    /// For link checks and DNS-over-HTTPS ([LNK-9]): HTTPS only, no redirects, 10 s. The agent keeps no cookies (ureq
    /// without its `cookies` feature) and sends no credentials.
    link: ureq::Agent,
}

impl Http {
    fn new() -> Self {
        let cfg = ureq::Agent::config_builder().http_status_as_error(false).build();
        let pointer = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .build();
        let link = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .https_only(true)
            .timeout_global(Some(std::time::Duration::from_secs(u64::from(
                rootcard::links::FETCH_TIMEOUT_SECS,
            ))))
            .build();
        Http {
            agent: cfg.into(),
            pointer: pointer.into(),
            link: link.into(),
        }
    }
}

impl Transport for Http {
    fn call(&self, method: &str, url: &str, body: Option<&Value>, bearer: Option<&str>) -> R<(u16, Value)> {
        if !(url.starts_with("https://") || url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost"))
        {
            return Err(format!("{url}: hosts are reached over https"));
        }
        let auth = bearer.map(|t| format!("Bearer {t}"));
        let res = match (method, body) {
            ("GET", _) => {
                let mut r = self.agent.get(url);
                if let Some(a) = &auth {
                    r = r.header("Authorization", a);
                }
                r.call()
            }
            (_, b) => {
                let mut r = if method == "PUT" {
                    self.agent.put(url)
                } else {
                    self.agent.post(url)
                };
                if let Some(a) = &auth {
                    r = r.header("Authorization", a);
                }
                match b {
                    Some(b) => r.header("Content-Type", "application/json").send(&canonical(b)[..]),
                    None => r.send(&[][..]),
                }
            }
        };
        let mut res = res.map_err(|e| format!("{url}: {e}"))?;
        let status = res.status().as_u16();
        let bytes = res.body_mut().read_to_vec().map_err(|e| format!("{url}: {e}"))?;
        let v = if bytes.is_empty() {
            Value::Bool(true)
        } else {
            parse_json(&bytes).map_err(|e| format!("{url}: {}", code(e)))?
        };
        Ok((status, v))
    }

    fn pointer(&self, url: &str) -> R<Option<Vec<u8>>> {
        let Ok(mut res) = self.pointer.get(url).call() else {
            return Ok(None);
        };
        if res.status().as_u16() != 200 {
            return Ok(None);
        }
        let limit = rootcard::WELL_KNOWN_LIMIT as u64 + rootcard::WELL_KNOWN_LIMIT as u64 / 4 + 1;
        res.body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map(Some)
            .map_err(|e| format!("{url}: {e}"))
    }

    fn link_get(&self, url: &str) -> Option<Vec<u8>> {
        if !url.starts_with("https://") {
            return None;
        }
        let res = self.link.get(url).call().ok()?;
        read_link_answer(res)
    }

    fn dns_query(&self, resolver: &str, query: &[u8]) -> Option<Vec<u8>> {
        if !resolver.starts_with("https://") {
            return None;
        }
        let res = self
            .link
            .post(resolver)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .send(query)
            .ok()?;
        read_link_answer(res)
    }
}

/// A `200` answer read up to the limit of [LNK-9]; anything else, or more, is a failure.
fn read_link_answer(mut res: ureq::http::Response<ureq::Body>) -> Option<Vec<u8>> {
    if res.status().as_u16() != 200 {
        return None;
    }
    let limit = rootcard::links::RESPONSE_LIMIT as u64;
    let body = res.body_mut().with_config().limit(limit + 1).read_to_vec().ok()?;
    (body.len() as u64 <= limit).then_some(body)
}

fn report(state: &LogState) {
    println!("handle:   {}", state.handle);
    println!("account:  {}", state.account);
    println!("realm:    {}", state.realm);
    println!(
        "version:  seq {} hash {}",
        state.version.seq,
        base64url_encode(&state.version.hash)
    );
    match (&state.instance, state.retired) {
        (_, true) => println!("status:   retired"),
        (Some(i), _) => println!("instance: seq {} ({}) at {}", i.seq, i.reason.as_str(), i.home.url),
        (None, _) => println!("instance: none"),
    }
}

/// Write a new identity's recovery card as `<username>-<tag>.card.json` in `dir`.
fn write_card(dir: &str, username: &str, account: &str, card: &Value) -> R<()> {
    write_json(
        &format!("{dir}/{username}-{}.card.json", rootcard::id::tag(account)),
        card,
    )
}

fn slot_label(args: &Args) -> String {
    args.opt("--label").unwrap_or_else(|| "Password".to_string())
}

/// [KT-2] with the card, the account file and the hosts named on the command line, and `hosts` already resolved.
fn gather_args(env: &mut Env<'_>, args: &Args, hosts: &[String]) -> R<Identity> {
    let card_path = args.req("--card")?;
    let card = read_json(&card_path)?;
    let account_path = args.opt("--account");
    let account = account_path.as_deref().map(read_json).transpose()?;
    let from = args.all("--from");
    let sources = Sources {
        card: (&card_path, &card),
        account: account_path.as_deref().zip(account.as_ref()),
        from: &from,
        hosts,
    };
    gather(env, &sources)
}

fn run(cmd: &str, args: &Args) -> R<()> {
    let http = Http::new();
    let mut rnd = |b: &mut [u8]| random(b);
    let mut note = |s: &str| eprintln!("{s}");
    let env = &mut Env {
        http: &http,
        now: now(),
        random: &mut rnd,
        note: &mut note,
    };
    match cmd {
        "new" => {
            let realm = args.req("--realm")?;
            let username = args.req("--username")?;
            let dir = args.opt("--dir").unwrap_or_else(|| ".".into());
            let label = slot_label(args);
            let typed = args.opt("--host");
            let mut ask = |username: &str| new_password(username);
            let at = match &typed {
                Some(typed) => NewAt::Host {
                    typed,
                    password: &mut ask,
                    label: &label,
                },
                None => NewAt::CardOnly,
            };
            let mut save = |account: &str, card: &Value| write_card(&dir, &username, account, card);
            let n = new_identity(env, &realm, &username, at, &mut save)?;
            write_json(&format!("{dir}/{}", account_file_name(&n.state)), &n.file)?;
            println!("{}", card_text(&n.card).map_err(code)?);
            report(&n.state);
            eprintln!("\nKeep the recovery card offline. It is the only way to reset a password or move the identity.");
            Ok(())
        }
        "card" => {
            let card = read_json(&args.req("--card")?)?;
            if args.flag("--json") {
                println!("{}", String::from_utf8_lossy(&canonical(&card)));
            } else {
                println!("{}", card_text(&card).map_err(code)?);
            }
            Ok(())
        }
        "inspect" => {
            let path = args.positional().or_else(|| args.opt("--file")).ok_or("missing file")?;
            let v = read_json(&path)?;
            let format = v
                .as_object()
                .and_then(|m| m.get("format"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let realms = |v: &Value| -> Vec<String> {
                let first = match v {
                    Value::Array(a) => a.first(),
                    Value::Object(m) => m.get("log").and_then(Value::as_array).and_then(|a| a.first()),
                    _ => None,
                };
                first
                    .and_then(|e| {
                        e.as_object()?
                            .get("body")?
                            .as_object()?
                            .get("realm")?
                            .as_str()
                            .map(str::to_string)
                    })
                    .into_iter()
                    .collect()
            };
            let st = match format {
                "rootcard-card" => read_card(&v).map_err(code)?.state,
                "rootcard-account" => {
                    let a = import_account(&v, &VerifyOptions::new(realms(&v)).at(now())).map_err(code)?;
                    if let Some((_, p)) = &a.public {
                        println!("profile:  rev {}, {} keys", p.rev, p.data.len());
                    }
                    if let Some((_, vi)) = &a.vault {
                        let labels: Vec<String> = vi.slots.iter().map(|s| format!("{} ({})", s.label, s.id)).collect();
                        println!("vault:    rev {}, passwords: {}", vi.rev, labels.join(", "));
                    }
                    a.state
                }
                _ => {
                    let log = v.as_array().cloned().ok_or("not an account file, a card or a log")?;
                    verify_log(&log, &VerifyOptions::new(realms(&v)).at(now())).map_err(code)?
                }
            };
            report(&st);
            Ok(())
        }
        "prove" | "verify" => {
            let challenge = match (args.opt("--challenge"), args.opt("--statement")) {
                (Some(h), _) => {
                    let b = hex_decode(&h).map_err(code)?;
                    b.try_into()
                        .map_err(|_| "the challenge is 32 bytes of hex".to_string())?
                }
                (None, Some(s)) => statement_challenge(&parse_json(s.as_bytes()).map_err(code)?).map_err(code)?,
                _ => return Err("missing --challenge or --statement".into()),
            };
            let recipient = args.req("--recipient")?;
            if cmd == "verify" {
                let log_v = read_json(&args.req("--log")?)?;
                let log = match &log_v {
                    Value::Array(a) => a.clone(),
                    Value::Object(m) => m.get("log").and_then(Value::as_array).cloned().unwrap_or_default(),
                    _ => Vec::new(),
                };
                let realm = log
                    .first()
                    .and_then(|e| {
                        e.as_object()?
                            .get("body")?
                            .as_object()?
                            .get("realm")?
                            .as_str()
                            .map(str::to_string)
                    })
                    .unwrap_or_default();
                let proof = read_json(&args.req("--proof")?)?;
                let st = verify_proof(
                    &proof,
                    &log,
                    &challenge,
                    &recipient,
                    &VerifyOptions::new([realm.as_str()]).at(now()),
                )
                .map_err(code)?;
                println!("valid proof by {}", st.handle);
                report(&st);
                return Ok(());
            }
            let proof = if args.opt("--card").is_some() {
                let id = gather_args(env, args, &[])?;
                prove(&id.state, ProofBy::Recovery, &id.keys.sign_seed, &challenge, &recipient).map_err(code)?
            } else {
                let path = args.req("--account")?;
                let file = read_json(&path)?;
                let a = import_account(&file, &VerifyOptions::new(Vec::<String>::new()).at(now()))
                    .or_else(|_| {
                        let realm = file
                            .as_object()
                            .and_then(|m| m.get("realm"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        import_account(&file, &VerifyOptions::new([realm]).at(now()))
                    })
                    .map_err(code)?;
                let (vault, info) = a.vault.ok_or("the account file has no vault")?;
                let slot = args
                    .opt("--slot")
                    .unwrap_or_else(|| info.slots.first().map(|s| s.id.clone()).unwrap_or_default());
                let pw = password("Password: ")?;
                let u = unlock_vault(
                    &vault,
                    &a.state,
                    &Secret::Password {
                        lock: &slot,
                        password: &pw,
                    },
                )
                .map_err(code)?;
                prove(
                    &a.state,
                    ProofBy::Account,
                    &u.contents.account_seed,
                    &challenge,
                    &recipient,
                )
                .map_err(code)?
            };
            println!("{}", String::from_utf8_lossy(&canonical(&proof)));
            Ok(())
        }
        "restore" | "fresh" => {
            let base = resolve_host(env, &args.req("--host")?)?;
            let id = gather_args(env, args, std::slice::from_ref(&base))?;
            let st = if cmd == "restore" {
                let (_, u) = current_vault(env, &id)?;
                submit_instance(env, &id, &base, InstanceMode::Restore, Some(&u))?
            } else {
                let pw = new_password(&id.state.username)?;
                let label = slot_label(args);
                let slot = NewSlot {
                    label: &label,
                    password: &pw,
                    username: &id.state.username,
                    kdf: Kdf::DEFAULT,
                };
                submit_instance(env, &id, &base, InstanceMode::Fresh(slot), None)?
            };
            report(&st);
            Ok(())
        }
        "reset-password" | "revoke-password" => {
            let id = gather_args(env, args, &[])?;
            let base = home_url(&id)?;
            let (_, u) = current_vault(env, &id)?;
            let st = if cmd == "reset-password" {
                let pw = new_password(&id.state.username)?;
                let label = slot_label(args);
                let slot = NewSlot {
                    label: &label,
                    password: &pw,
                    username: &id.state.username,
                    kdf: Kdf::DEFAULT,
                };
                submit_instance(env, &id, &base, InstanceMode::Reset(slot), Some(&u))?
            } else {
                let drop = args.req("--slot")?;
                if !u.info.slots.iter().any(|s| s.id == drop) {
                    return Err(format!("no password slot {drop}"));
                }
                submit_instance(env, &id, &base, InstanceMode::Revoke(&[drop.as_str()]), Some(&u))?
            };
            report(&st);
            Ok(())
        }
        "add-password" => {
            let id = gather_args(env, args, &[])?;
            home_url(&id)?;
            let label = args.req("--label")?;
            let pw = new_password(&id.state.username)?;
            let info = add_password(env, &id, &label, &pw)?;
            for s in &info.slots {
                println!("password {} ({})", s.label, s.id);
            }
            Ok(())
        }
        "rotate-recovery" => {
            let id = gather_args(env, args, &[])?;
            let dir = args.opt("--dir").unwrap_or_else(|| ".".into());
            // The new card is saved and shown before the rotation is sent ([KT-5]).
            let mut save = |new_key: &[u8; 32], card: &Value| {
                let path = format!(
                    "{dir}/{}-{}.card.json",
                    id.state.username,
                    &hex_encode(&sha256(new_key))[..8]
                );
                write_json(&path, card)?;
                println!("{}", card_text(card).map_err(code)?);
                Ok(path)
            };
            let path = rotate(env, &id, &mut save)?;
            eprintln!("The new card is {path}. Destroy the old card {}.", id.card_name);
            Ok(())
        }
        "retire" => {
            if !args.flag("--yes") {
                return Err("retiring closes the identity forever; add --yes to confirm".into());
            }
            let id = gather_args(env, args, &[])?;
            retire(env, &id)?;
            println!("{} is retired", id.state.handle);
            Ok(())
        }
        "link" => link(env, args),
        _ => Err(format!("unknown command: {cmd}\n\n{}", usage())),
    }
}

/// One line for a link check ([LNK-12]): the link as text, its status and where the answer came from.
fn print_check(c: &LinkCheck, resolver: &str) {
    let what = c
        .link
        .as_ref()
        .map(|l| format!("{} {}", l.service, l.name))
        .unwrap_or_else(|| "(not a link)".into());
    let status = match &c.result {
        Ok(()) => "verified now".to_string(),
        Err(e @ (rootcard::Error::WrongOwner | rootcard::Error::TokenMissing)) => format!("not verified: {}", e.code()),
        Err(e @ rootcard::Error::FetchFailed) => format!("not checked: {} (try again later)", e.code()),
        Err(e @ rootcard::Error::Unsupported) => format!("unsupported by this tool: {}", e.code()),
        Err(e) => format!("invalid: {}", e.code()),
    };
    println!("{what}: {status}");
    if let Some(d) = &c.display {
        println!("    {d}");
    }
    if let Some(ad) = c.dnssec {
        let v = if ad { "validated" } else { "not validated" };
        println!("    DNS via {resolver}: DNSSEC {v}");
    }
}

fn link(env: &mut Env<'_>, args: &Args) -> R<()> {
    let sub = args.positional().ok_or("missing: link check|token|add|remove")?;
    let path = args.req("--account")?;
    let file = read_json(&path)?;
    let resolver = args
        .opt("--dns-resolver")
        .unwrap_or_else(|| DEFAULT_DNS_RESOLVER.into());
    check_resolver(&resolver)?;
    let mut from = Vec::new();
    for typed in args.all("--from") {
        from.push(resolve_host(env, &typed)?);
    }
    if sub == "token" {
        let account = file
            .as_object()
            .and_then(|m| m.get("account"))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{path}: not an account file"))?;
        println!("{}", link_token(account).map_err(code)?);
        return Ok(());
    }
    let cur = current(env, (&path, &file), &from)?;
    let account = cur.state.account.clone();
    match sub.as_str() {
        "check" => {
            let data = cur.public.as_ref().map(|p| p.data.clone()).unwrap_or_default();
            let checks = check_links(env, &account, &data, &resolver)?;
            if checks.is_empty() {
                println!("no links");
            }
            for c in &checks {
                print_check(c, &resolver);
            }
            Ok(())
        }
        "add" | "remove" => {
            let mut links = editable_links(cur.public.as_ref())?;
            let service = args.req("--service")?;
            let name = args.req("--name")?;
            if sub == "add" {
                let link = Link {
                    service: service.clone(),
                    name: name.clone(),
                    uid: args.opt("--uid"),
                    reference: args.opt("--ref"),
                };
                links.push(link.clone());
                rootcard::links::links_value(&links, &rootcard::links::registry()).map_err(|e| {
                    format!(
                        "{}: {} (already linked, or a field the service does not accept)",
                        e.code(),
                        link.service
                    )
                })?;
                // [LNK-4]: check before publishing, and say that the link is public.
                let c = check_one_link(env, &account, &link, &resolver);
                print_check(&c, &resolver);
                if c.result.is_err() && !args.flag("--unchecked") {
                    return Err(format!(
                        "the link does not check yet. Place the token {} where the service is read, or add \
                         --unchecked to publish it anyway.",
                        link_token(&account).map_err(code)?
                    ));
                }
                eprintln!(
                    "Publishing {} {} in the public profile: anyone who looks up this identity sees it.",
                    link.service, link.name
                );
            } else {
                let before = links.len();
                links.retain(|l| !(l.service == service && l.name.eq_ignore_ascii_case(&name)));
                if links.len() == before {
                    return Err(format!("no link {service} {name}"));
                }
            }
            let pw = password("Password: ")?;
            let session = sign_in(env, &cur, args.opt("--slot").as_deref(), &pw)?;
            let result = publish_links(env, &cur, &session, &links);
            sign_out(env, &session);
            write_json(&path, &result?)?;
            if sub == "remove" {
                eprintln!(
                    "Removed {service} {name}. Also remove the token {} from the service: older copies of the \
                     profile still name the link ([LNK-4]).",
                    link_token(&account).map_err(code)?
                );
            }
            Ok(())
        }
        _ => Err(format!("unknown link command: {sub}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("help" | "--help" | "-h") => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Some("version" | "--version" | "-V") => {
            println!(
                "rootcard {} (format v{})",
                env!("CARGO_PKG_VERSION"),
                rootcard::FORMAT_VERSION
            );
            ExitCode::SUCCESS
        }
        Some(cmd) => {
            let a = Args {
                rest: args[1..].to_vec(),
            };
            match run(cmd, &a) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("rootcard: {e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}
