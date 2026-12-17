//! Host rules about bytes and about what leaves the host, through the HTTP router: verification over canonical bytes
//! ([CJ-7]), canonical output ([CJ-10]), vaults that never leave the primary host ([HST-13]), what a host learns and
//! keeps of passwords ([LGN-3], [HST-2], [CHG-3]), collisions ([HDL-4]) and profile values as data ([DAT-8]).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
use common::*;

use rootcard::crypto::{ed25519_public, sha256};
use rootcard::encoding::base64url_encode;
use rootcard::json::{Value, canonical, parse_json};
use rootcard::log::event_hash;
use rootcard::testing::TestRandom;
use rootcard_host::Host;
use rootcard_host::http::{API_VERSION, Request, Response, route};
use rootcard_host::peer::sign_peer_request;
use rootcard_host::store::{MemoryChallengeStore, MemoryIdentityStore, MemorySessionStore};

const A: &str = "https://a.example";

fn send(h: &TestHost, method: &str, path: &str, body: Vec<u8>) -> Response {
    let req = Request {
        method: method.into(),
        path: format!("/{API_VERSION}{path}"),
        body,
        ..Request::default()
    };
    route(h, &req, T0, &mut fill)
}

/// [CJ-10] the body is exactly the canonical bytes of what it holds.
fn assert_canonical(r: &Response) -> Value {
    let body = r.body.clone().unwrap();
    let v = parse_json(&body).unwrap();
    assert_eq!(canonical(&v), body, "a host answer is not canonical");
    v
}

#[test]
fn verification_is_over_canonical_bytes_and_answers_are_canonical() {
    let a = host([0xa1; 32], A);
    let mut rng = TestRandom::new(b"rules-cj");
    let rk = rng.bytes::<32>();
    let mut random = |x: &mut [u8]| rng.fill(x);
    let reg = rootcard::account::register(
        &rk,
        "global",
        "Astra",
        PW,
        "Laptop",
        &home_of(&a, A),
        T0,
        rootcard::vault::Kdf::MIN,
        &mut random,
    )
    .unwrap();
    let body = obj(&[
        ("log", Value::Array(reg.log.clone())),
        ("vault", reg.vault.clone()),
        ("public", reg.public.clone()),
    ]);

    // [CJ-7] a registration sent in another serialization of the same values is accepted: the host hashes and verifies
    // the parsed values, not the bytes it received.
    let text = loose(&body);
    assert_ne!(text, canonical(&body));
    assert_ne!(sha256(&text), sha256(&canonical(&body)));
    let r = send(&a, "POST", "/id/register", text);
    assert_eq!(r.status, 201);
    let answer = assert_canonical(&r);
    let account = get(&answer, "account").as_str().unwrap().to_string();
    assert_eq!(account, reg.account);
    // The version the host answers is the hash of the canonical instance event (with its receipt), not of any bytes
    // the client sent.
    let (events, state) = fetch_log(&a, &account);
    assert_eq!(event_hash(events[1].as_object().unwrap()), state.version.hash);
    assert_eq!(
        get(get(&answer, "version"), "hash").as_str().unwrap(),
        base64url_encode(&state.version.hash)
    );

    // [CJ-10] every answer that carries a structure is canonical, and so are the stored events it returns.
    for path in [
        "/host".to_string(),
        format!("/id/{account}/log"),
        format!("/id/{account}/public"),
        format!("/id/{account}/locks"),
        format!(
            "/id/lookup?realm=global&handle={}",
            get(&answer, "handle").as_str().unwrap().replace('#', "%23")
        ),
    ] {
        let r = send(&a, "GET", &path, Vec::new());
        assert_eq!(r.status, 200, "{path}");
        assert_canonical(&r);
    }
    // An error answer too.
    let r = send(&a, "POST", "/id/register", b"{\"log\":[]}".to_vec());
    assert_eq!(r.status, 400);
    assert_canonical(&r);
}

#[test]
fn vaults_never_leave_the_primary_host() {
    let (sa, sb) = ([0xa1u8; 32], [0xb2u8; 32]);
    let mut cfg = config(sa, A);
    cfg.peers = vec![ed25519_public(&sb)];
    let a = Host::new(
        cfg,
        MemoryIdentityStore::new(),
        MemoryChallengeStore::new(),
        MemorySessionStore::new(),
    );
    let mut rng = TestRandom::new(b"rules-hst13");
    let (reg, _) = register_at(&a, A, "Astra", &mut rng);
    let account = reg.account.clone();
    let ct = get(&reg.vault, "ct").as_str().unwrap().to_string();
    let pa = ed25519_public(&sa);
    let peer = |method: &str, path: &str, body: Vec<u8>| {
        let full = format!("/{API_VERSION}{path}");
        let req = Request {
            method: method.into(),
            path: full.clone(),
            peer: Some(sign_peer_request(&sb, method, &full, T0, &pa, &body)),
            body,
            ..Request::default()
        };
        route(&a, &req, T0, &mut fill)
    };

    // [HST-13] what a peer reads (the change list, then the log and the profile) holds no vault.
    let changes = peer("GET", "/peer/changes?since=0", Vec::new());
    assert_eq!(changes.status, 200);
    let mut shared = vec![changes];
    for path in [format!("/id/{account}/log"), format!("/id/{account}/public")] {
        shared.push(send(&a, "GET", &path, Vec::new()));
    }
    for r in &shared {
        assert_eq!(r.status, 200);
        let text = String::from_utf8(r.body.clone().unwrap()).unwrap();
        assert!(!text.contains(&ct), "a vault left the primary host");
        assert!(!text.contains("\"vault\""), "a vault left the primary host");
    }

    // [HST-13] a peer push carries the log and the profile only: a vault in it is refused, not stored.
    let (events, _) = fetch_log(&a, &account);
    let push = obj(&[
        ("account", account.clone().into()),
        ("events", Value::Array(events)),
        ("vault", reg.vault.clone()),
    ]);
    let r = peer("POST", "/peer/push", canonical(&push));
    assert_eq!(r.status, 400);
    assert_eq!(err(&parse_json(&r.body.unwrap()).unwrap()), "bad_field");
    // The same push without the vault is accepted.
    let without = obj(&[
        ("account", account.clone().into()),
        ("events", get(&push, "events").clone()),
    ]);
    assert_eq!(peer("POST", "/peer/push", canonical(&without)).status, 200);
}

/// Every spelling of `secret` that could carry it in JSON: base64url, hex and base32.
fn spellings(secret: &[u8]) -> Vec<String> {
    use rootcard::encoding::{base32_encode, hex_encode};
    vec![base64url_encode(secret), hex_encode(secret), base32_encode(secret)]
}

/// The password secrets of one slot ([LCK-7]): the Argon2id-derived `auth` seed and `box` secret, and their public keys.
fn lock_secrets(vault: &Value, st: &rootcard::log::LogState, password: &str) -> ([Vec<u8>; 2], [[u8; 32]; 2]) {
    let info = rootcard::vault::verify_vault(vault, st).unwrap();
    let id = info.slots[0].id.clone();
    let p = info.password_lock(&id).unwrap();
    let s = rootcard::vault::derive_lock_secrets(&st.account, &id, password, &p.kdf, &p.salt).unwrap();
    assert_eq!(ed25519_public(&s.auth_seed), p.auth);
    ([s.auth_seed.to_vec(), s.box_secret.to_vec()], [p.auth, p.box_key])
}

#[test]
fn hosts_learn_no_password_and_a_password_change_keeps_sessions() {
    use rootcard::messages::{Challenge, change_message};
    use rootcard::recovery::derive_recovery_keys;
    use rootcard::vault::{Kdf, Secret, change_password, unlock_vault};
    use rootcard_host::store::IdentityStore;

    let a = host([0xa1; 32], A);
    let mut rng = TestRandom::new(b"rules-lgn3");
    let (reg, rk) = register_at(&a, A, "Astra", &mut rng);
    let account = reg.account.clone();
    let token = login(&a, &account, A, PW, T0 + 10).unwrap();

    // A password change with the old password ([CHG-1], [CHG-2]).
    let (_, st) = fetch_log(&a, &account);
    let (_, v) = call(&a, "GET", "/session/vault", None, Some(&token), T0 + 20);
    let vault = get(&v, "vault").clone();
    let slot = rootcard::vault::verify_vault(&vault, &st).unwrap().slots[0].id.clone();
    let up = unlock_vault(
        &vault,
        &st,
        &Secret::Password {
            lock: &slot,
            password: PW,
        },
    )
    .unwrap();
    let mut random = |x: &mut [u8]| rng.fill(x);
    let (v2, new_hash) = change_password(&up, &vault, &slot, PW2, "Astra", &Kdf::MIN, &mut random).unwrap();
    let (_, ch) = call(
        &a,
        "POST",
        &format!("/id/{account}/challenge"),
        Some(obj(&[("purpose", "change".into())])),
        None,
        T0 + 30,
    );
    let ch = Challenge::from_value(&ch).unwrap();
    let proof = rootcard::crypto::ed25519_sign(
        &up.lock_seed,
        &change_message(&account, &ch.host, &slot, &new_hash, &ch.nonce, A),
    );
    let body = obj(&[
        ("lock", slot.as_str().into()),
        ("nonce", base64url_encode(&ch.nonce).into()),
        ("url", A.into()),
        ("proof", base64url_encode(&proof).into()),
        ("vault", v2.clone()),
    ]);
    let (s, v) = call(&a, "POST", "/session/password", Some(body), Some(&token), T0 + 30);
    assert_eq!(s, 200, "{v:?}");

    // [CHG-3] the change takes effect at once for logins, and the session that made it, opened with the old password,
    // stays valid.
    assert_eq!(login(&a, &account, A, PW, T0 + 40).unwrap_err().1, "bad_signature");
    let token2 = login(&a, &account, A, PW2, T0 + 40).unwrap();
    assert_eq!(call(&a, "GET", "/session/vault", None, Some(&token), T0 + 50).0, 200);
    assert_eq!(call(&a, "GET", "/session/vault", None, Some(&token2), T0 + 50).0, 200);

    // What the host must never learn: both passwords, what Argon2id derived from them, the vault key, the account key
    // and the recovery key.
    let (old_secrets, old_public) = lock_secrets(&vault, &st, PW);
    let (new_secrets, new_public) = lock_secrets(&v2, &st, PW2);
    let keys = derive_recovery_keys(&rk, "global", "Astra");
    let mut forbidden: Vec<String> = vec![PW.into(), PW2.into()];
    for secret in old_secrets.iter().chain(new_secrets.iter()).map(Vec::as_slice).chain([
        &up.vault_key[..],
        &up.contents.account_seed[..],
        &rk[..],
        &keys.sign_seed[..],
        &keys.box_secret[..],
    ]) {
        forbidden.extend(spellings(secret));
    }

    // [LGN-3] no request carried any of them: the host saw signatures and, at a fetch, which lock was used.
    let requests = sent();
    assert!(requests.len() >= 10, "{}", requests.len());
    for (path, body) in &requests {
        let text = String::from_utf8(body.clone()).unwrap();
        for f in &forbidden {
            assert!(!text.contains(f.as_str()), "{path} sent a secret");
        }
    }

    // [HST-2] the host stores none of them either. What it keeps that a password determines is the lock's public
    // keys, and only inside the vault: the log and the profile do not hold them.
    let stored = a.store.load(&account).unwrap().unwrap();
    let events = String::from_utf8(canonical(&Value::Array(stored.events.clone()))).unwrap();
    let public = String::from_utf8(canonical(stored.public.as_ref().unwrap())).unwrap();
    let vault_text = String::from_utf8(canonical(stored.vault.as_ref().unwrap())).unwrap();
    for text in [&events, &public, &vault_text] {
        for f in &forbidden {
            assert!(!text.contains(f.as_str()), "the host stores a secret");
        }
    }
    for key in old_public.iter().chain(new_public.iter()) {
        let k = base64url_encode(key);
        assert!(
            !events.contains(&k) && !public.contains(&k),
            "a lock key outside the vault"
        );
    }
    assert!(vault_text.contains(&base64url_encode(&new_public[0])));
    assert!(
        !vault_text.contains(&base64url_encode(&old_public[0])),
        "the old lock was kept"
    );
}

#[test]
fn collisions_need_the_realm_a_similar_username_and_the_tag() {
    use rootcard::account::register;
    use rootcard::log::verify_log;
    use rootcard::vault::Kdf;
    use rootcard_host::store::{HandleKey, IdentityStore, Insert, Stored};

    let mut rng = TestRandom::new(b"rules-hdl4");
    let rk = rng.bytes::<32>();
    let a = host([0xa1; 32], A);
    let mut random = |x: &mut [u8]| rng.fill(x);
    let reg = register(
        &rk,
        "global",
        "Astra",
        PW,
        "Laptop",
        &home_of(&a, A),
        T0,
        Kdf::MIN,
        &mut random,
    )
    .unwrap();
    let astra = verify_log(&reg.log[..1], &opts()).unwrap();
    // Records made by hand with chosen realms, usernames and ids: finding a real tag collision takes ~2^20 inceptions.
    let like = |realm: &str, username: &str, same_tag: bool, fill: &str| {
        let mut st = astra.clone();
        st.realm = realm.into();
        st.username = username.into();
        let tag = if same_tag { &astra.account[..4] } else { "ZZZZ" };
        st.account = format!("{tag}{}", fill.repeat(astra.account.len() - 4));
        st
    };
    let colliding = like("global", "ASTRA", true, "V");
    let others = [
        like("other", "Astra", true, "W"),   // another realm
        like("global", "Astro", true, "X"),  // a username that is not similar ([USR-2])
        like("global", "astra", false, "Y"), // another tag
    ];

    // [HDL-4] the three conditions together, as the host's index key sees them.
    assert_eq!(HandleKey::of(&colliding), HandleKey::of(&astra));
    for o in &others {
        assert_ne!(
            HandleKey::of(o),
            HandleKey::of(&astra),
            "{}/{}/{}",
            o.realm,
            o.username,
            o.account
        );
    }

    let body = obj(&[("log", Value::Array(reg.log.clone())), ("vault", reg.vault.clone())]);
    let stored = |st| Stored {
        events: Vec::new(),
        state: st,
        vault: None,
        public: None,
    };
    // Registered identities that miss any one condition do not block the registration...
    for o in others {
        assert_eq!(a.store.insert(&stored(o), true).unwrap(), Insert::Done);
    }
    let (s, v) = call(&a, "POST", "/id/register", Some(body.clone()), None, T0);
    assert_eq!(s, 201, "{v:?}");
    // ...and one that meets all three does ([HDL-5]).
    let b = host([0xa1; 32], A);
    assert_eq!(b.store.insert(&stored(colliding), true).unwrap(), Insert::Done);
    let (s, v) = call(&b, "POST", "/id/register", Some(body), None, T0);
    assert_eq!((s, err(&v)), (409, "handle_taken"));
}

#[test]
fn profile_values_are_data_and_limited() {
    use rootcard::json::Map;
    use rootcard::profile::sign_public;
    use rootcard::recovery::derive_recovery_keys;
    use rootcard::vault::{Secret, unlock_vault};

    let a = host([0xa1; 32], A);
    let mut rng = TestRandom::new(b"rules-dat8");
    let (reg, rk) = register_at(&a, A, "Astra", &mut rng);
    let account = reg.account.clone();
    let token = login(&a, &account, A, PW, T0 + 10).unwrap();
    let (_, st) = fetch_log(&a, &account);
    let keys = derive_recovery_keys(&rk, "global", "Astra");
    let u = unlock_vault(&reg.vault, &st, &Secret::Recovery(&keys)).unwrap();
    let inst = base64url_encode(&st.instance.as_ref().unwrap().hash);
    let put = |p: Value| {
        call(
            &a,
            "PUT",
            "/session/public",
            Some(obj(&[("public", p)])),
            Some(&token),
            T0 + 20,
        )
    };
    let sign = |rev: i64, data: Map| sign_public(&account, &inst, rev, &data, &u.contents.account_seed).unwrap();

    // [DAT-8] markup in a value is stored and served as the same JSON string: the host does not interpret, strip or
    // rewrite it.
    let markup = "<script>alert(1)</script><img src=x onerror=alert(2)> https://evil.example/";
    let (s, v) = put(sign(2, Map::new().with("user.name", markup)));
    assert_eq!(s, 200, "{v:?}");
    let r = send(&a, "GET", &format!("/id/{account}/public"), Vec::new());
    let served = assert_canonical(&r);
    let data = get(&served, "data");
    assert_eq!(get(data, "user.name").as_str(), Some(markup));

    // [DAT-8] the limits hold on what it accepts: a profile over 16 KiB ([DAT-1]) is refused and not stored. The core
    // signs no such profile, so the data of a signed one is replaced.
    let mut big = sign(3, Map::new()).as_object().unwrap().clone();
    big.insert(
        "data",
        Value::Object(Map::new().with("user.name", "x".repeat(17 * 1024))),
    );
    let (s, v) = put(big.into());
    assert_eq!((s, err(&v)), (413, "too_large"));
    let r = send(&a, "GET", &format!("/id/{account}/public"), Vec::new());
    assert_eq!(get(&assert_canonical(&r), "rev").as_int(), Some(2));
}
