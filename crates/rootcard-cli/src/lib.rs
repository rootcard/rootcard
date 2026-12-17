//! The flows of the `rootcard` key tool (SPEC §18.2), without a terminal, files or a network stack: gathering the
//! newest log ([KT-2]), minting and submitting instances ([KT-3], [KT-8]), adding passwords ([KT-4]), rotating the
//! recovery key ([KT-5]), retiring ([KT-6]) and resolving host addresses ([HST-23]).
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
use rootcard::encoding::base64url_encode;
use rootcard::file::{export_account, import_account, read_card, recovery_card};
use rootcard::id::inception;
use rootcard::json::{Map, Value};
use rootcard::keys::{KeyType, parse_key};
use rootcard::log::{Home, LogOrder, LogState, VerifyOptions, compare_logs, retire_event, verify_log};
use rootcard::messages::{Challenge, fetch_message};
use rootcard::recovery::{RecoveryKeys, derive_recovery_keys, new_recovery_key};
use rootcard::vault::{Kdf, NewSlot, Secret, Unlocked, VaultInfo, add_slot, unlock_vault, verify_vault};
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
    /// Send a request and return the status and the parsed JSON answer (`true` for an empty body). Errors are
    /// transport errors (no connection, a body that is not JSON); an HTTP error status is not an error here.
    fn call(&self, method: &str, url: &str, body: Option<&Value>) -> R<(u16, Value)>;

    /// `GET` a host pointer ([HST-23]) without following redirects. `Ok(None)` when there is no pointer (no answer, or
    /// a status other than 200); `Ok(Some(body))` with the body read up to a little over `rootcard::WELL_KNOWN_LIMIT`.
    fn pointer(&self, url: &str) -> R<Option<Vec<u8>>>;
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
        let (s, v) = self.http.call(method, url, body)?;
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
            .call("GET", &format!("{}/id/{}/log", api(h)?, card.account), None)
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
