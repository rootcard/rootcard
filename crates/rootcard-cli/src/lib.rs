//! The flows of the `rootcard` key tool (SPEC §18.2), without a terminal, files or a network stack: gathering the
//! newest log ([KT-2]), minting and submitting instances ([KT-3], [KT-8]), adding passwords ([KT-4]), rotating the
//! recovery key ([KT-5]), retiring ([KT-6]), resolving host addresses ([HST-23]), and checking and editing the
//! identity's linked accounts (SPEC §12.3) with a password session.
//!
//! HTTP, the clock, random bytes and where files go are passed in, as the core takes time and randomness
//! (AGENTS.md rule 4), so the flows are tested without a terminal and a later front end reuses them. The binary
//! `rootcard` (`src/main.rs`) is one such front end: it parses arguments, prompts for passwords, reads and writes files
//! and prints results.
//!
//! This library serves the key tool. Its API is not stable and may change in any release.

#![forbid(unsafe_code)]

use rootcard::account::{InstanceMode, new_instance, register, rotate_recovery};
use rootcard::crypto::ed25519_sign;
use rootcard::encoding::base64url_decode;
use rootcard::encoding::base64url_encode;
use rootcard::file::{export_account, import_account, read_card, recovery_card};
use rootcard::id::inception;
use rootcard::json::{Map, Value};
use rootcard::keys::{KeyType, parse_key};
use rootcard::links::{
    LINKS_KEY, Link, LinkResponse, RequestKind, check_link, find_descriptor, link_display, link_requests, links_value,
    parse_links, registry,
};
use rootcard::log::{Home, LogOrder, LogState, VerifyOptions, compare_logs, retire_event, verify_log};
use rootcard::messages::{Challenge, LoginRequest, fetch_message};
use rootcard::profile::{ProfileInfo, sign_public};
use rootcard::recovery::{RecoveryKeys, derive_recovery_keys, new_recovery_key};
use rootcard::vault::{
    Kdf, NewSlot, Secret, Unlocked, VaultInfo, add_slot, derive_lock_secrets, unlock_vault, verify_vault,
};
use zeroize::Zeroizing;

/// A result with a message for the user.
pub type R<T> = Result<T, String>;

/// An error of the core as the key tool shows it: a description and the code.
pub fn code(e: rootcard::Error) -> String {
    format!("{} ({})", describe(e), e.code())
}

fn describe(e: rootcard::Error) -> &'static str {
    use rootcard::Error::*;
    match e {
        WrongRecoveryKey => "this recovery key is not the identity's current one",
        BadChecksum => "the recovery key has a typo",
        UnlockFailed => "wrong password or recovery key",
        WeakPassword => "the password is too weak: at least 12 characters, not the username",
        Fork => "two versions of the identity's log fork; the primary host's branch must be extended",
        StaleVersion => "a newer version of the identity exists",
        NotHome => "this host is not the identity's primary host",
        AccountRetired => "the identity is retired",
        _ => "error",
    }
}

// --- what the flows are given ---

/// HTTP as the flows need it (HOST_PROTOCOL.md). Implementations send JSON bodies in canonical form.
pub trait Transport {
    /// Send a request, with a session token as `Authorization: Bearer` if given, and return the status and the parsed
    /// JSON answer (`true` for an empty body). Errors are transport errors (no connection, a body that is not JSON); an
    /// HTTP error status is not an error here.
    fn call(&self, method: &str, url: &str, body: Option<&Value>, bearer: Option<&str>) -> R<(u16, Value)>;

    /// `GET` a host pointer ([HST-23]) without following redirects. `Ok(None)` when there is no pointer (no answer, or
    /// a status other than 200); `Ok(Some(body))` with the body read up to a little over `rootcard::WELL_KNOWN_LIMIT`.
    fn pointer(&self, url: &str) -> R<Option<Vec<u8>>>;

    /// `GET` a URL of a link check under [LNK-9]: HTTPS with certificate checks, no redirects, no credentials or
    /// cookies, at most `rootcard::links::RESPONSE_LIMIT` bytes read and `FETCH_TIMEOUT_SECS` seconds. `None` when it fails in any way,
    /// including a status other than 200 and an answer over the limit.
    fn link_get(&self, url: &str) -> Option<Vec<u8>>;

    /// Send a DNS query to a DNS-over-HTTPS resolver (RFC 8484: `POST`, `application/dns-message`) under the same
    /// limits as [`Transport::link_get`], and return the answer message. `None` when it fails in any way.
    fn dns_query(&self, resolver: &str, query: &[u8]) -> Option<Vec<u8>>;
}

/// What a flow runs with: HTTP, the time, random bytes and a place for notes (warnings and progress for the user).
pub struct Env<'a> {
    /// HTTP.
    pub http: &'a dyn Transport,
    /// The current time, Unix seconds.
    pub now: i64,
    /// Random bytes (the operating system's generator in the key tool).
    pub random: &'a mut dyn FnMut(&mut [u8]),
    /// Notes for the user that are not results: warnings, and where a host was found.
    pub note: &'a mut dyn FnMut(&str),
}

impl Env<'_> {
    fn options(&self, realm: &str) -> VerifyOptions {
        VerifyOptions::new([realm]).at(self.now)
    }

    /// `method url` with a 2xx answer, or an error naming the host's error code.
    pub fn ok(&self, method: &str, url: &str, body: Option<&Value>) -> R<Value> {
        self.ok_as(method, url, body, None)
    }

    /// [`Env::ok`] with a session token.
    pub fn ok_as(&self, method: &str, url: &str, body: Option<&Value>, bearer: Option<&str>) -> R<Value> {
        let (s, v) = self.http.call(method, url, body, bearer)?;
        if (200..300).contains(&s) {
            return Ok(v);
        }
        let e = v
            .as_object()
            .and_then(|m| m.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        Err(match rootcard::Error::from_code(&e) {
            Some(c) => format!("{url}: {}", code(c)),
            None => format!("{url}: HTTP {s} {e}"),
        })
    }
}

// --- hosts ---

/// The API root of a host: its base URL, checked ([HST-22]), and the version segment of the HTTP binding
/// (HOST_PROTOCOL.md §1.3, `v0` until 1.0.0). Base URLs (`home.url`, and `url` in signed messages) never include it.
pub fn api(base: &str) -> R<String> {
    rootcard::check_base_url(base).map_err(|_| {
        format!("{base}: not a host base URL (https://host[:port][/path], no trailing slash and no /v0 at the end)")
    })?;
    Ok(format!("{base}/{}", rootcard::API_VERSION))
}

/// A host address as typed (`--host`, `--from`), made into the base URL to use ([HST-23]). An address with a path is a
/// base URL already. For a bare origin (`https://example.com`) the host pointer at `<origin>/.well-known/rootcard` is
/// asked first: a pointer names the host's base URL on that origin (`https://example.com/rootcard`), and without one
/// (no answer, or not 200; redirects are not followed) the origin itself is the base URL. A pointer that does not
/// resolve is an error, never a silent fallback.
pub fn resolve_host(env: &mut Env<'_>, typed: &str) -> R<String> {
    api(typed)?;
    if !rootcard::is_origin(typed) {
        return Ok(typed.to_string());
    }
    let url = format!("{typed}{}", rootcard::WELL_KNOWN_PATH);
    let Some(body) = env.http.pointer(&url).unwrap_or(None) else {
        return Ok(typed.to_string());
    };
    let base = rootcard::json::parse_limited(&body, rootcard::WELL_KNOWN_LIMIT)
        .map_err(|e| format!("{url}: {}", code(e)))
        .and_then(|d| rootcard::well_known_base(typed, &d).map_err(|e| format!("{url}: {}", code(e))))
        .map_err(|e| format!("{e} (it does not point to a rootcard host on {typed})"))?;
    (env.note)(&format!("{typed}: the host is at {base} ({url})"));
    Ok(base)
}

/// The `home` of a host: its base URL and its current key, from its descriptor.
pub fn host_home(env: &Env<'_>, base: &str) -> R<Home> {
    let d = env.ok("GET", &format!("{}/host", api(base)?), None)?;
    let key = parse_key(get(&d, "key")?.as_str().unwrap_or(""), KeyType::Ed25519).map_err(code)?;
    Ok(Home {
        key,
        url: base.to_string(),
    })
}

/// The log a host holds for `account`, verified.
fn host_log(env: &Env<'_>, base: &str, account: &str, realm: &str) -> R<(Vec<Value>, LogState)> {
    let log = env.ok("GET", &format!("{}/id/{account}/log", api(base)?), None)?;
    let events = get(&log, "events")?.as_array().cloned().unwrap_or_default();
    let st = verify_log(&events, &env.options(realm)).map_err(code)?;
    Ok((events, st))
}

/// Member `k` of a JSON object answer.
pub fn get<'a>(v: &'a Value, k: &str) -> R<&'a Value> {
    v.as_object()
        .and_then(|m| m.get(k))
        .ok_or_else(|| format!("answer without {k}"))
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k, v);
    }
    m.into()
}

// --- a new identity ---

/// A new identity: its recovery card, its account file and its state.
pub struct NewIdentity {
    /// The recovery card.
    pub card: Value,
    /// The account file.
    pub file: Value,
    /// The verified log state.
    pub state: LogState,
}

/// Where a new identity lives, if anywhere yet.
pub enum NewAt<'a> {
    /// Only on the card ([KT-1]): the inception, and no instance.
    CardOnly,
    /// Registered at a host ([HST-3]), with one password.
    Host {
        /// The host address as typed ([HST-23]).
        typed: &'a str,
        /// Asked for the password once the host has answered.
        password: &'a mut dyn FnMut(&str) -> R<Zeroizing<String>>,
        /// The label of the password slot.
        label: &'a str,
    },
}

/// Create an identity: a recovery key ([RK-3], [CRY-9]), the inception, and at a host a registration. `save_card` is
/// called with the account id and the card before anything is sent, and the registration is sent only if it succeeds:
/// once the host has the identity, the card is the only copy of its recovery key ([CLT-1], [KT-1]).
pub fn new_identity(
    env: &mut Env<'_>,
    realm: &str,
    username: &str,
    at: NewAt<'_>,
    save_card: &mut dyn FnMut(&str, &Value) -> R<()>,
) -> R<NewIdentity> {
    let rk = new_recovery_key(realm, username, &mut *env.random).map_err(code)?;
    match at {
        NewAt::Host { typed, password, label } => {
            let base = resolve_host(env, typed)?;
            let home = host_home(env, &base)?;
            let pw = password(username)?;
            let reg = register(
                &rk,
                realm,
                username,
                &pw,
                label,
                &home,
                env.now,
                Kdf::DEFAULT,
                &mut *env.random,
            )
            .map_err(code)?;
            save_card(&reg.account, &reg.card)?;
            let body = obj(vec![
                ("log", Value::Array(reg.log.clone())),
                ("vault", reg.vault.clone()),
                ("public", reg.public.clone()),
            ]);
            env.ok("POST", &format!("{}/id/register", api(&base)?), Some(&body))?;
            let (events, state) = host_log(env, &base, &reg.account, realm)?;
            let file = export_account(&state, &events, Some(&reg.public), Some(&reg.vault), None);
            Ok(NewIdentity {
                card: reg.card,
                file,
                state,
            })
        }
        NewAt::CardOnly => {
            let keys = derive_recovery_keys(&rk, realm, username);
            let inc = inception(&keys, realm, username).map_err(code)?;
            let log = vec![Value::Object(inc)];
            let state = verify_log(&log, &env.options(realm)).map_err(code)?;
            let card = recovery_card(realm, username, &state.account, &rk, None);
            save_card(&state.account, &card)?;
            let file = export_account(&state, &log, None, None, None);
            Ok(NewIdentity { card, file, state })
        }
    }
}

// --- an existing identity: card, files and hosts ---

/// Where the newest log is looked for ([KT-2]).
pub struct Sources<'a> {
    /// The recovery card, and its name for messages (its path in the key tool).
    pub card: (&'a str, &'a Value),
    /// An account file, and its name for messages.
    pub account: Option<(&'a str, &'a Value)>,
    /// Hosts as typed (`--from`), resolved by [`resolve_host`].
    pub from: &'a [String],
    /// Hosts already resolved (the target of `restore` and `fresh`).
    pub hosts: &'a [String],
}

/// An identity as the key tool found it: its recovery keys and the newest log.
pub struct Identity {
    /// The name of the card it was read from.
    pub card_name: String,
    /// The recovery keys.
    pub keys: RecoveryKeys,
    /// The recovery key.
    pub key: Zeroizing<[u8; 32]>,
    /// The newest log found.
    pub log: Vec<Value>,
    /// Its state.
    pub state: LogState,
    /// The vault of the account file, if it had one.
    pub vault: Option<Value>,
    /// The public profile of the account file, if it had one.
    pub public: Option<Value>,
}

/// Keep the newer of `log` and `candidate`; a fork stops the operation ([KT-2], [KT-7]).
fn consider(log: &mut Vec<Value>, candidate: Vec<Value>, source: &str, opts: &VerifyOptions) -> R<()> {
    verify_log(&candidate, opts).map_err(|e| format!("{source}: {}", code(e)))?;
    match compare_logs(log, &candidate).map_err(|e| format!("{source}: {}", code(e)))? {
        LogOrder::Newer => *log = candidate,
        LogOrder::Fork => {
            return Err(format!(
                "{source} holds a log that forks from the one already found (seq {} vs {}). Extend the branch the \
                 primary host holds ([KT-7]).",
                candidate.len() - 1,
                log.len() - 1
            ));
        }
        _ => {}
    }
    Ok(())
}

/// [KT-2]: the newest log from the card, the account file, the hosts given and the primary host found; a fork stops
/// the operation, and so does a card whose key is not the identity's current recovery key ([RK-5]).
pub fn gather(env: &mut Env<'_>, sources: &Sources<'_>) -> R<Identity> {
    let (card_name, card_value) = sources.card;
    let card = read_card(card_value).map_err(|e| format!("{card_name}: {}", code(e)))?;
    let opts = env.options(&card.realm);
    let mut log = card.log.clone();
    let mut vault = None;
    let mut public = None;
    if let Some((name, file)) = sources.account {
        let a = import_account(file, &opts).map_err(|e| format!("{name}: {}", code(e)))?;
        if a.state.account != card.account {
            return Err(format!("{name} is another identity"));
        }
        consider(&mut log, a.log.clone(), name, &opts)?;
        vault = a.vault.map(|(v, _)| v);
        public = a.public.map(|(p, _)| p);
    }
    let mut hosts: Vec<String> = Vec::new();
    for typed in sources.from {
        hosts.push(resolve_host(env, typed)?);
    }
    hosts.extend_from_slice(sources.hosts);
    if let Ok(st) = verify_log(&log, &opts)
        && let Some(i) = &st.instance
    {
        hosts.push(i.home.url.clone());
    }
    hosts.dedup();
    for h in &hosts {
        match env
            .http
            .call("GET", &format!("{}/id/{}/log", api(h)?, card.account), None, None)
        {
            Ok((200, v)) => {
                let events = get(&v, "events")?.as_array().cloned().unwrap_or_default();
                consider(&mut log, events, h, &opts)?;
            }
            Ok(_) => {}
            Err(e) => (env.note)(&format!("warning: {e}")),
        }
    }
    let state = verify_log(&log, &opts).map_err(code)?;
    rootcard::log::check_recovery_key(&state, &card.keys.sign_seed).map_err(code)?;
    Ok(Identity {
        card_name: card_name.to_string(),
        keys: card.keys,
        key: card.key,
        log,
        state,
        vault,
        public,
    })
}

/// The base URL of the identity's primary host.
pub fn home_url(id: &Identity) -> R<String> {
    id.state.instance.as_ref().map(|i| i.home.url.clone()).ok_or_else(|| {
        "no instance found: give the account file (--account F) or the primary host (--from URL)".to_string()
    })
}

/// The current vault, unlocked with the recovery lock: from the account file if current, else fetched from the primary
/// host with a recovery-key fetch ([FET-1]).
pub fn current_vault(env: &Env<'_>, id: &Identity) -> R<(Value, Unlocked)> {
    if let Some(v) = &id.vault
        && let Ok(u) = unlock_vault(v, &id.state, &Secret::Recovery(&id.keys))
    {
        return Ok((v.clone(), u));
    }
    let base = home_url(id)?;
    let account = &id.state.account;
    let ch = env.ok(
        "POST",
        &format!("{}/id/{account}/challenge", api(&base)?),
        Some(&obj(vec![("purpose", "fetch".into())])),
    )?;
    let ch = Challenge::from_value(&ch).map_err(code)?;
    let sig = ed25519_sign(
        &id.keys.sign_seed,
        &fetch_message(account, &ch.host, "recovery", &ch.nonce, &base),
    );
    let body = obj(vec![
        ("lock", "recovery".into()),
        ("nonce", base64url_encode(&ch.nonce).into()),
        ("url", base.as_str().into()),
        ("sig", base64url_encode(&sig).into()),
    ]);
    let v = env.ok("POST", &format!("{}/id/{account}/fetch", api(&base)?), Some(&body))?;
    let vault = get(&v, "vault")?.clone();
    let u = unlock_vault(&vault, &id.state, &Secret::Recovery(&id.keys)).map_err(code)?;
    Ok((vault, u))
}

/// Mint a new instance at `base` ([KT-3], [KT-8]), submit it ([HST-5]), tell the previous primary host ([HST-15]) and
/// return the new state the host holds ([KT-7]).
pub fn submit_instance(
    env: &mut Env<'_>,
    id: &Identity,
    base: &str,
    mode: InstanceMode<'_>,
    old: Option<&Unlocked>,
) -> R<LogState> {
    let home = host_home(env, base)?;
    let public = id
        .public
        .as_ref()
        .and_then(|p| rootcard::profile::verify_public(p, &id.state).ok())
        .map(|p| p.data);
    let ni = new_instance(
        &id.state,
        &id.keys,
        old,
        public.as_ref(),
        mode,
        &home,
        env.now,
        &mut *env.random,
    )
    .map_err(code)?;
    let account = &id.state.account;
    let body = obj(vec![
        ("events", Value::Array(id.log.clone())),
        ("instance", Value::Object(ni.event.clone())),
        ("vault", ni.vault),
        ("public", ni.public),
    ]);
    env.ok("POST", &format!("{}/id/{account}/instance", api(base)?), Some(&body))?;
    let (events, st) = host_log(env, base, account, &id.state.realm)?;
    if let Some(old_home) = id.state.instance.as_ref().map(|i| i.home.url.clone())
        && old_home != base
    {
        let new = Value::Array(events[id.log.len().min(events.len())..].to_vec());
        if let Err(e) = env.ok(
            "POST",
            &format!("{}/id/{account}/events", api(&old_home)?),
            Some(&obj(vec![("events", new)])),
        ) {
            (env.note)(&format!("warning: could not tell the previous primary host: {e}"));
        }
    }
    Ok(st)
}

/// Add a password slot ([KT-4]) and store the vault at the primary host. Returns the vault's slots.
pub fn add_password(env: &mut Env<'_>, id: &Identity, label: &str, password: &str) -> R<VaultInfo> {
    let base = home_url(id)?;
    let (vault, u) = current_vault(env, id)?;
    let slot = NewSlot {
        label,
        password,
        username: &id.state.username,
        kdf: Kdf::DEFAULT,
    };
    let v = add_slot(&u, &vault, &id.keys, &slot, &mut *env.random).map_err(code)?;
    let info = verify_vault(&v, &id.state).map_err(code)?;
    env.ok(
        "PUT",
        &format!("{}/id/{}/vault", api(&base)?, id.state.account),
        Some(&obj(vec![("vault", v)])),
    )?;
    Ok(info)
}

/// Rotate the recovery key ([KT-5]). `save_card` is called with the new recovery key and the new card, and returns the
/// name it was saved under; the rotation is sent only after that succeeds, because once the host has the event the old
/// key no longer signs and the new card is the only copy of the new key. Returns the name of the new card.
pub fn rotate(
    env: &mut Env<'_>,
    id: &Identity,
    save_card: &mut dyn FnMut(&[u8; 32], &Value) -> R<String>,
) -> R<String> {
    let base = home_url(id)?;
    let (vault, u) = current_vault(env, id)?;
    let new_key = new_recovery_key(&id.state.realm, &id.state.username, &mut *env.random).map_err(code)?;
    let rot = rotate_recovery(
        &id.state,
        &id.log,
        &id.keys,
        &new_key,
        &vault,
        &u,
        env.now,
        &mut *env.random,
    )
    .map_err(code)?;
    let path = save_card(&new_key, &rot.card)?;
    let body = obj(vec![
        ("events", Value::Array(vec![rot.event.clone().into()])),
        ("vault", rot.vault),
    ]);
    if let Err(e) = env.ok(
        "POST",
        &format!("{}/id/{}/events", api(&base)?, id.state.account),
        Some(&body),
    ) {
        return Err(format!(
            "{e}\nThe rotation may or may not have reached the primary host. Keep both cards: the new card {path} \
             and the old card {}. To see which is current, run `rootcard prove --card {path} --from {base} \
             --statement '\"check\"' --recipient check`: it changes nothing, and it answers \
             wrong_recovery_key if the rotation did not arrive (then the old card is still current).",
            id.card_name
        ));
    }
    Ok(path)
}

/// Retire the identity ([KT-6]): a `retire` event at the primary host. The caller has the user's confirmation.
pub fn retire(env: &mut Env<'_>, id: &Identity) -> R<()> {
    let ev = retire_event(&id.state, &id.keys.sign_seed, env.now).map_err(code)?;
    let base = home_url(id)?;
    let body = obj(vec![("events", Value::Array(vec![ev.into()]))]);
    env.ok(
        "POST",
        &format!("{}/id/{}/events", api(&base)?, id.state.account),
        Some(&body),
    )?;
    Ok(())
}

// --- linked accounts (SPEC §12.3) ---

/// The DNS-over-HTTPS resolver link checks use unless another is given: Cloudflare's, which validates DNSSEC and sets
/// the AD flag. The resolver can forge answers for domains without DNSSEC (THREAT_MODEL.md AR16), so the key tool shows
/// which resolver it asked and whether the answer was validated.
pub const DEFAULT_DNS_RESOLVER: &str = "https://cloudflare-dns.com/dns-query";

const DNS_TXT: u16 = 16;
const DNS_IN: u16 = 1;

/// A DNS query for the TXT records of `name` (RFC 1035 §4.1), as sent to a DNS-over-HTTPS resolver (RFC 8484): id 0
/// (RFC 8484 §4.1), recursion desired, and the AD flag to ask whether the resolver validated the answer (RFC 6840 §5.7).
/// `None` if `name` is not a DNS name of ASCII labels of 1 to 63 bytes, at most 253 characters (one trailing dot
/// allowed).
pub fn dns_query_message(name: &str) -> Option<Vec<u8>> {
    let mut q = vec![0, 0, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend(dns_question(name)?);
    Some(q)
}

fn dns_question(name: &str) -> Option<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut out = Vec::with_capacity(name.len() + 6);
    for label in name.split('.') {
        let ok = (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
        if !ok {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&DNS_TXT.to_be_bytes());
    out.extend_from_slice(&DNS_IN.to_be_bytes());
    Some(out)
}

/// The TXT records of a DNS answer, and whether the resolver says it validated them with DNSSEC (the AD flag).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsTxt {
    /// The TXT records of the answer section, each a list of character strings. Empty for a name that does not exist.
    pub records: Vec<Vec<Vec<u8>>>,
    /// The AD flag: the resolver validated the answer with DNSSEC.
    pub authenticated: bool,
}

/// The TXT records of the DNS answer `msg` to [`dns_query_message`]`(name)`. `None` if the answer is not a complete,
/// well-formed answer to that question: another id, not a response, a truncated message, a question that is not ours,
/// an error other than "no such name", or a record that runs past the message. Every TXT record of class IN in the
/// answer section counts, whatever its owner name, which covers aliases (CNAME): the resolver answers for the name
/// asked. Names are skipped, never decompressed.
pub fn parse_dns_txt(msg: &[u8], name: &str) -> Option<DnsTxt> {
    let question = dns_question(name)?;
    let u16_at = |i: usize| -> Option<u16> { Some(u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?])) };
    let flags = u16_at(2)?;
    let (qr, opcode, tc, ad, rcode) = (
        flags & 0x8000 != 0,
        (flags >> 11) & 0xf,
        flags & 0x0200 != 0,
        flags & 0x0020 != 0,
        flags & 0xf,
    );
    if u16_at(0)? != 0 || !qr || opcode != 0 || tc || u16_at(4)? != 1 {
        return None;
    }
    let asked = msg.get(12..12 + question.len())?;
    if !asked.eq_ignore_ascii_case(&question) {
        return None;
    }
    match rcode {
        0 => {}
        3 => {
            return Some(DnsTxt {
                records: Vec::new(),
                authenticated: ad,
            });
        }
        _ => return None,
    }
    let mut at = 12 + question.len();
    let mut records = Vec::new();
    for _ in 0..u16_at(6)? {
        at = skip_dns_name(msg, at)?;
        let (rtype, class) = (u16_at(at)?, u16_at(at + 2)?);
        let len = usize::from(u16_at(at + 8)?);
        let rdata = msg.get(at + 10..at + 10 + len)?;
        at += 10 + len;
        if rtype == DNS_TXT && class == DNS_IN {
            let mut strings = Vec::new();
            let mut i = 0;
            while i < rdata.len() {
                let n = usize::from(rdata[i]);
                strings.push(rdata.get(i + 1..i + 1 + n)?.to_vec());
                i += 1 + n;
            }
            records.push(strings);
        }
    }
    Some(DnsTxt {
        records,
        authenticated: ad,
    })
}

/// The position after the name at `at`: labels up to the root label or a compression pointer, which ends a name.
fn skip_dns_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let b = *msg.get(at)?;
        match b & 0xc0 {
            0x00 if b == 0 => return Some(at + 1),
            0x00 => at += 1 + usize::from(b),
            0xc0 => {
                msg.get(at + 1)?;
                return Some(at + 2);
            }
            _ => return None,
        }
    }
}

/// The result of checking one link ([LNK-10], [LNK-12]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkCheck {
    /// The link, if it has the schema of [LNK-1].
    pub link: Option<Link>,
    /// Where the linked account is shown ([LNK-12]), for a link that can be checked.
    pub display: Option<String>,
    /// `Ok` for verified; otherwise the reason: `bad_link`, `unsupported`, `wrong_owner`, `token_missing`,
    /// `fetch_failed`.
    pub result: Result<(), rootcard::Error>,
    /// For a check that read DNS: whether every answer was validated with DNSSEC by the resolver.
    pub dnssec: Option<bool>,
}

/// Check one link of `account` ([LNK-8]–[LNK-10]): fetch what [`link_requests`] names under [LNK-9] (DNS through the
/// DNS-over-HTTPS resolver `resolver`) and decide with [`check_link`].
pub fn check_one_link(env: &Env<'_>, account: &str, link: &Link, resolver: &str) -> LinkCheck {
    let registry = registry();
    let mut out = LinkCheck {
        link: Some(link.clone()),
        display: None,
        result: Ok(()),
        dnssec: None,
    };
    let Some(d) = find_descriptor(&registry, &link.service) else {
        out.result = Err(rootcard::Error::Unsupported);
        return out;
    };
    out.display = link_display(link, d).ok();
    let requests = match link_requests(link, d) {
        Ok(r) => r,
        Err(e) => {
            out.result = Err(e);
            return out;
        }
    };
    let mut answers = Vec::with_capacity(requests.len());
    for r in &requests {
        let answer = match r.kind {
            RequestKind::HttpJson | RequestKind::HttpText => env.http.link_get(&r.target).map(LinkResponse::Body),
            RequestKind::DnsTxt => dns_query_message(&r.target)
                .and_then(|q| env.http.dns_query(resolver, &q))
                .and_then(|a| parse_dns_txt(&a, &r.target))
                .map(|t| {
                    out.dnssec = Some(out.dnssec.unwrap_or(true) && t.authenticated);
                    LinkResponse::Txt(t.records)
                }),
        };
        answers.push(answer.unwrap_or(LinkResponse::Failed));
    }
    out.result = check_link(link, account, d, &answers);
    out
}

/// Check every link of a verified profile's `data` ([LNK-2], [LNK-10]), in order. Links that cannot be checked
/// (`bad_link`, `unsupported`) are reported as such and fetch nothing ([LNK-13]).
pub fn check_links(env: &Env<'_>, account: &str, data: &Map, resolver: &str) -> R<Vec<LinkCheck>> {
    check_resolver(resolver)?;
    let entries = parse_links(data, &registry()).map_err(|e| format!("the profile's {LINKS_KEY}: {}", code(e)))?;
    Ok(entries
        .into_iter()
        .map(|e| match (e.status, e.link) {
            (Ok(()), Some(link)) => check_one_link(env, account, &link, resolver),
            (status, link) => LinkCheck {
                link,
                display: None,
                result: status.and(Err(rootcard::Error::BadLink)),
                dnssec: None,
            },
        })
        .collect())
}

/// A DNS-over-HTTPS resolver address: an `https://` URL.
pub fn check_resolver(resolver: &str) -> R<()> {
    let rest = resolver
        .strip_prefix("https://")
        .ok_or_else(|| format!("{resolver}: a DNS-over-HTTPS resolver is an https:// URL"))?;
    if rest.is_empty() || rest.starts_with('/') || rest.contains(['@', ' ', '#']) {
        return Err(format!("{resolver}: not a resolver URL"));
    }
    Ok(())
}

/// An identity as an account file and its primary host know it, for low-power edits: the newest log ([KT-2]) and the
/// newest public profile of the current instance ([DAT-3], [LNK-3]).
pub struct Current {
    /// The newest log found.
    pub log: Vec<Value>,
    /// Its state.
    pub state: LogState,
    /// The newest public profile of the current instance, verified, if there is one.
    pub public: Option<ProfileInfo>,
    /// The primary host's base URL, if the identity has an instance.
    pub home: Option<String>,
}

/// The newest log and profile from the account file `file` and the hosts `from` (resolved base URLs), and from the
/// primary host if it answers. A fork stops; a host that does not answer is a note, not an error.
pub fn current(env: &mut Env<'_>, file: (&str, &Value), from: &[String]) -> R<Current> {
    let (name, file) = file;
    let realm = file
        .as_object()
        .and_then(|m| m.get("realm"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{name}: not an account file"))?
        .to_string();
    let opts = env.options(&realm);
    let a = import_account(file, &opts).map_err(|e| format!("{name}: {}", code(e)))?;
    let account = a.state.account.clone();
    let mut log = a.log;
    for base in from {
        match host_log(env, base, &account, &realm) {
            Ok((events, _)) => consider(&mut log, events, base, &opts)?,
            Err(e) => (env.note)(&format!("{base}: {e}")),
        }
    }
    let mut state = verify_log(&log, &opts).map_err(code)?;
    let mut home = state.instance.as_ref().map(|i| i.home.url.clone());
    if let Some(h) = home.clone().filter(|h| !from.contains(h)) {
        match host_log(env, &h, &account, &realm) {
            Ok((events, _)) => {
                consider(&mut log, events, &h, &opts)?;
                state = verify_log(&log, &opts).map_err(code)?;
                home = state.instance.as_ref().map(|i| i.home.url.clone());
            }
            Err(e) => (env.note)(&format!("the primary host {h}: {e}")),
        }
    }
    let mut public = a
        .public
        .and_then(|(p, _)| rootcard::profile::verify_public(&p, &state).ok());
    if let Some(h) = &home {
        match env
            .http
            .call("GET", &format!("{}/id/{account}/public", api(h)?), None, None)
        {
            Ok((200, p)) => match rootcard::profile::verify_public(&p, &state) {
                Ok(p) if public.as_ref().is_none_or(|q| p.rev >= q.rev) => public = Some(p),
                Ok(_) => {}
                Err(e) => (env.note)(&format!("{h}: the public profile does not verify: {}", code(e))),
            },
            Ok((404, _)) => {}
            Ok((s, _)) => (env.note)(&format!("{h}: no public profile (HTTP {s})")),
            Err(e) => (env.note)(&format!("{h}: {e}")),
        }
    }
    Ok(Current {
        log,
        state,
        public,
        home,
    })
}

/// A session at the primary host ([LGN-1], [HST-10]) and what the password unlocked.
pub struct Session {
    /// The primary host's base URL.
    pub base: String,
    /// The session token.
    pub token: String,
    /// The unlocked vault.
    pub unlocked: Unlocked,
}

/// Sign in at the primary host with a password ([FET-1], [LGN-1]): the lock hints, a password fetch of the vault, then
/// a login signed with the account key. `lock` picks the password slot by id or label; without it the first one is
/// used. Low power ([PWR-3]): no recovery key.
pub fn sign_in(env: &Env<'_>, cur: &Current, lock: Option<&str>, password: &str) -> R<Session> {
    let state = &cur.state;
    let inst = state
        .instance
        .as_ref()
        .ok_or("the identity has no primary host: it lives only on the card")?;
    let base = inst.home.url.clone();
    let root = format!("{}/id/{}", api(&base)?, state.account);
    let hints = env.ok("GET", &format!("{root}/locks"), None)?;
    let hints = get(&hints, "locks")?.as_array().cloned().unwrap_or_default();
    let field = |h: &Value, k: &str| get(h, k).ok().and_then(Value::as_str).map(str::to_string);
    let hint = match lock {
        Some(l) => hints
            .iter()
            .find(|h| field(h, "id").as_deref() == Some(l) || field(h, "label").as_deref() == Some(l)),
        None => hints.first(),
    }
    .ok_or_else(|| {
        let labels: Vec<String> = hints.iter().filter_map(|h| field(h, "label")).collect();
        format!("no such password slot; the identity has: {}", labels.join(", "))
    })?;
    let lock_id = field(hint, "id").ok_or("a lock hint without id")?;
    let kdf = get(hint, "kdf")?;
    let int = |k: &str| -> R<u32> {
        get(kdf, k)?
            .as_int()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("a lock hint with a bad {k}"))
    };
    let k = Kdf {
        m: int("m")?,
        t: int("t")?,
        p: int("p")?,
    };
    let salt: [u8; 16] = get(kdf, "salt")?
        .as_str()
        .and_then(|s| base64url_decode(s).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or("a lock hint with a bad salt")?;
    let secrets = derive_lock_secrets(&state.account, &lock_id, password, &k, &salt).map_err(code)?;
    let ch = env.ok(
        "POST",
        &format!("{root}/challenge"),
        Some(&obj(vec![("purpose", "fetch".into())])),
    )?;
    let ch = Challenge::from_value(&ch).map_err(code)?;
    let sig = ed25519_sign(
        &secrets.auth_seed,
        &fetch_message(&state.account, &ch.host, &lock_id, &ch.nonce, &base),
    );
    let body = obj(vec![
        ("lock", lock_id.as_str().into()),
        ("nonce", base64url_encode(&ch.nonce).into()),
        ("url", base.as_str().into()),
        ("sig", base64url_encode(&sig).into()),
    ]);
    let v = env.ok("POST", &format!("{root}/fetch"), Some(&body)).map_err(|e| {
        if e.contains("bad_signature") {
            format!(
                "wrong password for the slot {} ({e})",
                field(hint, "label").unwrap_or_default()
            )
        } else {
            e
        }
    })?;
    let vault = get(&v, "vault")?;
    let unlocked = unlock_vault(
        vault,
        state,
        &Secret::Password {
            lock: &lock_id,
            password,
        },
    )
    .map_err(code)?;
    let ch = env.ok(
        "POST",
        &format!("{root}/challenge"),
        Some(&obj(vec![("purpose", "login".into())])),
    )?;
    let ch = Challenge::from_value(&ch).map_err(code)?;
    let req = LoginRequest::sign(
        &state.account,
        &state.realm,
        &inst.home.key,
        &state.version,
        &ch,
        &base,
        &lock_id,
        &unlocked.contents.account_seed,
        &unlocked.lock_seed,
    )
    .map_err(code)?;
    let mut body = req
        .to_value()
        .as_object()
        .cloned()
        .ok_or("a login request that is not an object")?;
    body.remove("account");
    let v = env.ok("POST", &format!("{root}/login"), Some(&body.into()))?;
    let token = get(&v, "token")?
        .as_str()
        .ok_or("a login answer without token")?
        .to_string();
    Ok(Session { base, token, unlocked })
}

/// Publish `links` as the profile's `user.links` ([LNK-4]), keeping the rest of the profile: a profile signed with the
/// account key at the next `rev` ([DAT-2], [DAT-3]), stored with the session. No links removes the key. Returns the
/// account file the host exports afterwards ([FIL-2]), which holds the new profile.
pub fn publish_links(env: &Env<'_>, cur: &Current, session: &Session, links: &[Link]) -> R<Value> {
    let inst = cur.state.instance.as_ref().ok_or("the identity has no instance")?;
    let mut data = cur.public.as_ref().map(|p| p.data.clone()).unwrap_or_default();
    if links.is_empty() {
        data.remove(LINKS_KEY);
    } else {
        data.insert(LINKS_KEY, links_value(links, &registry()).map_err(code)?);
    }
    let rev = cur.public.as_ref().map_or(1, |p| p.rev + 1);
    let public = sign_public(
        &cur.state.account,
        &base64url_encode(&inst.hash),
        rev,
        &data,
        &session.unlocked.contents.account_seed,
    )
    .map_err(code)?;
    let api = api(&session.base)?;
    let bearer = Some(session.token.as_str());
    env.ok_as(
        "PUT",
        &format!("{api}/session/public"),
        Some(&obj(vec![("public", public)])),
        bearer,
    )
    .map_err(|e| {
        if e.contains("stale_rev") {
            format!("{e}\nThe profile changed at the host while this ran; run the command again.")
        } else {
            e
        }
    })?;
    env.ok_as("GET", &format!("{api}/session/export"), None, bearer)
}

/// End a session ([HST-11]). A failure is a note: the session expires on its own.
pub fn sign_out(env: &mut Env<'_>, session: &Session) {
    let url = api(&session.base).map(|a| format!("{a}/session/logout"));
    if let Err(e) = url.and_then(|u| env.ok_as("POST", &u, None, Some(&session.token))) {
        (env.note)(&format!("could not end the session (it expires on its own): {e}"));
    }
}

/// The links of a profile as the user edits them. A link this tool cannot check (`unsupported`, a newer service or
/// form, [LNK-13]; or `bad_link`) stops the edit: `links_value` refuses it ([LNK-4]), and dropping it would remove a
/// link a newer client understands.
pub fn editable_links(public: Option<&ProfileInfo>) -> R<Vec<Link>> {
    let Some(p) = public else {
        return Ok(Vec::new());
    };
    let entries = parse_links(&p.data, &registry()).map_err(|e| format!("the profile's {LINKS_KEY}: {}", code(e)))?;
    let mut out = Vec::new();
    for e in entries {
        match (e.status, e.link) {
            (Ok(()), Some(l)) => out.push(l),
            (Err(err), l) => {
                return Err(format!(
                    "the profile holds a link this tool cannot edit ({}): {}. Update the tool, or edit the links \
                     with a client that knows it.",
                    err.code(),
                    l.map(|l| format!("{} {}", l.service, l.name))
                        .unwrap_or_else(|| "(not a link)".into())
                ));
            }
            (Ok(()), None) => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// An answer for `_rootcard.example.org` written out byte by byte (RFC 1035 §4.1): a CNAME to `t.example.net`, then
    /// two TXT records at the alias, one of two strings, and an A record, with names compressed.
    fn answer() -> Vec<u8> {
        let mut m = vec![0, 0, 0x81, 0xa0, 0, 1, 0, 4, 0, 0, 0, 0];
        m.extend_from_slice(b"\x09_rootcard\x07example\x03org\x00\x00\x10\x00\x01");
        // CNAME: owner -> question (offset 12), rdata t.example.net
        m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 15]);
        m.extend_from_slice(b"\x01t\x07example\x03net\x00");
        let alias = 12 + 27 + 12;
        m.extend_from_slice(&[0xc0, alias as u8, 0, 16, 0, 1, 0, 0, 0, 60, 0, 7]);
        m.extend_from_slice(b"\x03abc\x02de");
        m.extend_from_slice(&[0xc0, alias as u8, 0, 16, 0, 1, 0, 0, 0, 60, 0, 1, 0]);
        m.extend_from_slice(&[0xc0, alias as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        m
    }

    #[test]
    fn dns_query() {
        let q = dns_query_message("_rootcard.Example.org.").unwrap();
        assert_eq!(&q[..12], &[0, 0, 1, 0x20, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[12..], b"\x09_rootcard\x07Example\x03org\x00\x00\x10\x00\x01");
        for bad in [
            "",
            ".",
            "a..b",
            "a b.c",
            &"a".repeat(64),
            &format!("{}.x", "abc.".repeat(63)),
            "é.se",
        ] {
            assert_eq!(dns_query_message(bad), None, "{bad}");
        }
    }

    #[test]
    fn dns_txt_answers() {
        let t = parse_dns_txt(&answer(), "_rootcard.example.org").unwrap();
        assert_eq!(t.records, vec![vec![b"abc".to_vec(), b"de".to_vec()], vec![Vec::new()]]);
        assert!(t.authenticated);
        // The question is compared without regard to case (resolvers may echo it as sent).
        assert!(parse_dns_txt(&answer(), "_ROOTCARD.example.org").is_some());

        // No such name: no records. Any other error, a truncated answer, a query, another id or opcode, or another
        // question: no answer.
        let mut m = answer();
        m[3] = 0x83;
        m[7] = 0;
        assert_eq!(
            parse_dns_txt(&m, "_rootcard.example.org").unwrap().records,
            Vec::<Vec<Vec<u8>>>::new()
        );
        for (i, v) in [(3, 0x82), (2, 0x83), (2, 0x01), (1, 1), (2, 0x89)] {
            let mut m = answer();
            m[i] = v;
            assert_eq!(parse_dns_txt(&m, "_rootcard.example.org"), None, "byte {i} = {v:#x}");
        }
        assert_eq!(parse_dns_txt(&answer(), "_rootcard.example.net"), None);
        // Every cut of the message fails, never panics.
        let a = answer();
        for n in 0..a.len() {
            assert_eq!(parse_dns_txt(&a[..n], "_rootcard.example.org"), None, "cut at {n}");
        }
        // A character string that runs past its record, and a label type that is reserved (0x40, 0x80).
        let mut m = answer();
        let txt = 12 + 27 + 12 + 15 + 12;
        m[txt] = 9;
        assert_eq!(parse_dns_txt(&m, "_rootcard.example.org"), None);
        let mut m = answer();
        m[12 + 27] = 0x40;
        assert_eq!(parse_dns_txt(&m, "_rootcard.example.org"), None);
    }

    #[test]
    fn dns_parser_survives_any_bytes() {
        let a = answer();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..20_000 {
            let mut m = a.clone();
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x as usize) % m.len();
                m[i] = (x >> 32) as u8;
            }
            let _ = parse_dns_txt(&m, "_rootcard.example.org");
        }
    }

    #[test]
    fn resolvers() {
        assert!(check_resolver(DEFAULT_DNS_RESOLVER).is_ok());
        for bad in [
            "http://dns.example/q",
            "https://",
            "https:///q",
            "https://u@dns.example/q",
            "dns.example",
        ] {
            assert!(check_resolver(bad).is_err(), "{bad}");
        }
    }
}
