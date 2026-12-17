//! The key tool's flows through the library, without a terminal or a network: the hosts are `rootcard_host::http::route`
//! behind an in-process [`Transport`] that also records every request, so the tests can check what was sent and when.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rootcard::account::InstanceMode;
use rootcard::json::{Value, canonical, parse_json};
use rootcard::testing::TestRandom;
use rootcard_cli::{Env, NewAt, R, Sources, Transport, current_vault, gather, new_identity, rotate, submit_instance};
use rootcard_host::http::{Request, route};
use rootcard_host::store::{MemoryChallengeStore, MemoryIdentityStore, MemorySessionStore};
use rootcard_host::{Host, HostConfig, RealmConfig, UsernamePolicy};
use std::cell::RefCell;
use zeroize::Zeroizing;

type TestHost = Host<MemoryIdentityStore, MemoryChallengeStore, MemorySessionStore>;

const T0: i64 = 1_800_000_000;
const PASSWORD: &str = "correct horse battery staple";

/// Hosts by base URL, and a log of `METHOD path` for every request and every saved card, in order.
struct Net {
    hosts: Vec<(String, TestHost)>,
    events: RefCell<Vec<String>>,
}

impl Net {
    fn new(urls: &[&str]) -> Net {
        let hosts = urls
            .iter()
            .enumerate()
            .map(|(i, url)| {
                let config = HostConfig {
                    key_seed: Zeroizing::new([i as u8 + 1; 32]),
                    retired_keys: Vec::new(),
                    urls: vec![url.to_string()],
                    realms: vec![RealmConfig {
                        realm: "global".into(),
                        policy: UsernamePolicy::DEFAULT,
                    }],
                    peers: Vec::new(),
                };
                let h = Host::new(
                    config,
                    MemoryIdentityStore::new(),
                    MemoryChallengeStore::new(),
                    MemorySessionStore::new(),
                );
                (url.to_string(), h)
            })
            .collect();
        Net {
            hosts,
            events: RefCell::new(Vec::new()),
        }
    }

    fn log(&self, e: String) {
        self.events.borrow_mut().push(e);
    }

    fn sent(&self, what: &str) -> Option<usize> {
        self.events.borrow().iter().position(|e| e.contains(what))
    }
}

impl Transport for Net {
    fn call(&self, method: &str, url: &str, body: Option<&Value>) -> R<(u16, Value)> {
        let (base, host) = self
            .hosts
            .iter()
            .find(|(b, _)| url.starts_with(b.as_str()))
            .ok_or_else(|| format!("{url}: no such host"))?;
        let path = url[base.len()..].to_string();
        self.log(format!("{method} {path}"));
        let req = Request {
            method: method.into(),
            path,
            body: body.map(canonical).unwrap_or_default(),
            ..Request::default()
        };
        let mut rng = TestRandom::new(url.as_bytes());
        let r = route(host, &req, T0, &mut |b| rng.fill(b));
        let v = r.body.map(|b| parse_json(&b).unwrap()).unwrap_or(Value::Bool(true));
        Ok((r.status, v))
    }

    fn pointer(&self, _url: &str) -> R<Option<Vec<u8>>> {
        Ok(None)
    }
}

fn with_env<T>(net: &Net, seed: &[u8], f: impl FnOnce(&mut Env<'_>) -> T) -> T {
    let mut rng = TestRandom::new(seed);
    let mut random = |b: &mut [u8]| rng.fill(b);
    let mut note = |_: &str| {};
    let mut env = Env {
        http: net,
        now: T0,
        random: &mut random,
        note: &mut note,
    };
    f(&mut env)
}

/// A new identity registered at `url`; returns its card.
fn registered(net: &Net, url: &str) -> Value {
    with_env(net, b"flows-new", |env| {
        let mut password = |_: &str| Ok(Zeroizing::new(PASSWORD.to_string()));
        let at = NewAt::Host {
            typed: url,
            password: &mut password,
            label: "Laptop",
        };
        let mut save = |_: &str, _: &Value| {
            net.log("saved card".into());
            Ok(())
        };
        new_identity(env, "global", "Astra", at, &mut save).unwrap().card
    })
}

#[test]
fn new_saves_the_card_before_registering() {
    let net = Net::new(&["https://a.example"]);
    registered(&net, "https://a.example");
    // [CLT-1], [KT-1]: once the host has the identity, the card is the only copy of its recovery key.
    let saved = net.sent("saved card").unwrap();
    let register = net.sent("POST /v0/id/register").unwrap();
    assert!(saved < register, "{:?}", net.events.borrow());

    // A card that cannot be saved stops the registration: nothing is sent.
    let net = Net::new(&["https://a.example"]);
    let r = with_env(&net, b"flows-new", |env| {
        let mut password = |_: &str| Ok(Zeroizing::new(PASSWORD.to_string()));
        let at = NewAt::Host {
            typed: "https://a.example",
            password: &mut password,
            label: "Laptop",
        };
        let mut save = |_: &str, _: &Value| Err("disk full".to_string());
        new_identity(env, "global", "Astra", at, &mut save).map(|_| ())
    });
    assert_eq!(r.err().as_deref(), Some("disk full"));
    assert_eq!(net.sent("POST"), None);
}

#[test]
fn gather_finds_the_newest_log_and_stops_on_a_fork() {
    let net = Net::new(&["https://a.example", "https://b.example", "https://c.example"]);
    let card = registered(&net, "https://a.example");
    let sources = |from: &'static [String]| Sources {
        card: ("card.json", &card),
        account: None,
        from,
        hosts: &[],
    };
    // The card holds only the inception: the primary host is named.
    static A: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| vec!["https://a.example".into()]);
    assert_eq!(
        with_env(&net, b"g0", |env| gather(env, &sources(&[])))
            .unwrap()
            .log
            .len(),
        1
    );
    let id = with_env(&net, b"g1", |env| gather(env, &sources(&A))).unwrap();
    assert_eq!(id.log.len(), 2, "[KT-2] the newer log at the host is taken");

    // Two instances on top of the same version, at two hosts: a fork. (The vault is fetched once: after the first
    // move, the old home no longer hands it out.)
    let (_, u) = with_env(&net, b"g2", |env| current_vault(env, &id)).unwrap();
    with_env(&net, b"g3", |env| {
        submit_instance(env, &id, "https://b.example", InstanceMode::Restore, Some(&u)).unwrap();
        submit_instance(env, &id, "https://c.example", InstanceMode::Restore, Some(&u)).unwrap();
    });
    static B: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| vec!["https://b.example".into()]);
    static BC: std::sync::LazyLock<Vec<String>> =
        std::sync::LazyLock::new(|| vec!["https://b.example".into(), "https://c.example".into()]);
    let newer = with_env(&net, b"g4", |env| gather(env, &sources(&B))).unwrap();
    assert_eq!(newer.log.len(), 3);
    assert_eq!(newer.state.instance.unwrap().home.url, "https://b.example");
    // [KT-2], [KT-7]: a fork stops the operation.
    let err = with_env(&net, b"g5", |env| gather(env, &sources(&BC)).map(|_| ())).unwrap_err();
    assert!(err.contains("forks"), "{err}");
}

#[test]
fn rotate_sends_nothing_until_the_new_card_is_saved() {
    let net = Net::new(&["https://a.example"]);
    let card = registered(&net, "https://a.example");
    let from = vec!["https://a.example".to_string()];
    let sources = Sources {
        card: ("card.json", &card),
        account: None,
        from: &from,
        hosts: &[],
    };
    let id = with_env(&net, b"r1", |env| gather(env, &sources)).unwrap();

    // [KT-5] a card that cannot be saved: no rotation is sent, and the old card stays current.
    let r = with_env(&net, b"r2", |env| {
        rotate(env, &id, &mut |_: &[u8; 32], _: &Value| Err("disk full".to_string()))
    });
    assert_eq!(r.err().as_deref(), Some("disk full"));
    assert_eq!(net.sent("/events"), None);
    with_env(&net, b"r3", |env| gather(env, &sources)).unwrap();

    // Saved: then sent, and the old card no longer works ([RK-5]).
    let mut new_card = None;
    let path = with_env(&net, b"r4", |env| {
        rotate(env, &id, &mut |_: &[u8; 32], c: &Value| {
            net.log("saved card".into());
            new_card = Some(c.clone());
            Ok("new.card.json".into())
        })
    })
    .unwrap();
    assert_eq!(path, "new.card.json");
    let saved = net.events.borrow().iter().rposition(|e| e == "saved card").unwrap();
    assert!(saved < net.sent("/events").unwrap());
    let old = with_env(&net, b"r5", |env| gather(env, &sources).map(|_| ())).unwrap_err();
    assert!(old.contains("wrong_recovery_key"), "{old}");
    let new_card = new_card.unwrap();
    let new_sources = Sources {
        card: ("new.card.json", &new_card),
        ..sources
    };
    assert_eq!(
        with_env(&net, b"r6", |env| gather(env, &new_sources))
            .unwrap()
            .log
            .len(),
        3
    );
}
