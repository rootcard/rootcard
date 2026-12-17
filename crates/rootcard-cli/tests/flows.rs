//! The key tool's flows through the library, without a terminal or a network: the hosts are `rootcard_host::http::route`
//! behind an in-process [`Transport`] that also records every request, so the tests can check what was sent and when.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rootcard::account::InstanceMode;
use rootcard::json::{Value, canonical, parse_json};
use rootcard::links::{LINKS_KEY, Link, link_token};
use rootcard::testing::TestRandom;
use rootcard_cli::{
    DEFAULT_DNS_RESOLVER, Env, NewAt, R, Sources, Transport, check_links, current, current_vault, editable_links,
    gather, new_identity, publish_links, rotate, sign_in, sign_out, submit_instance,
};
use rootcard_host::http::{Request, route};
use rootcard_host::store::{MemoryChallengeStore, MemoryIdentityStore, MemorySessionStore};
use rootcard_host::{Host, HostConfig, RealmConfig, UsernamePolicy};
use std::cell::RefCell;
use zeroize::Zeroizing;

type TestHost = Host<MemoryIdentityStore, MemoryChallengeStore, MemorySessionStore>;

const T0: i64 = 1_800_000_000;
const PASSWORD: &str = "correct horse battery staple";

/// A DNS name, its TXT record (a list of strings) and the AD flag of the answer.
type Txt = (String, Vec<Vec<u8>>, bool);

/// Hosts by base URL, and a log of `METHOD path` for every request and every saved card, in order. `pages` and `txt`
/// stand in for linked services ([LNK-9]) and DNS: a URL's body, and a DNS name's TXT records and AD flag.
struct Net {
    hosts: Vec<(String, TestHost)>,
    events: RefCell<Vec<String>>,
    pages: RefCell<Vec<(String, Vec<u8>)>>,
    txt: RefCell<Vec<Txt>>,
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
            pages: RefCell::new(Vec::new()),
            txt: RefCell::new(Vec::new()),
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
    fn call(&self, method: &str, url: &str, body: Option<&Value>, bearer: Option<&str>) -> R<(u16, Value)> {
        let (base, host) = self
            .hosts
            .iter()
            .find(|(b, _)| url.starts_with(b.as_str()))
            .ok_or_else(|| format!("{url}: no such host"))?;
        let path = url[base.len()..].to_string();
        let session = if bearer.is_some() { " (session)" } else { "" };
        self.log(format!("{method} {path}{session}"));
        let req = Request {
            method: method.into(),
            path,
            bearer: bearer.map(str::to_string),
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

    fn link_get(&self, url: &str) -> Option<Vec<u8>> {
        self.log(format!("link GET {url}"));
        self.pages
            .borrow()
            .iter()
            .find(|(u, _)| u == url)
            .map(|(_, b)| b.clone())
    }

    fn dns_query(&self, resolver: &str, query: &[u8]) -> Option<Vec<u8>> {
        let name = question_name(query);
        self.log(format!("DNS {resolver} {name}"));
        let txt = self.txt.borrow();
        let (_, strings, ad) = txt.iter().find(|(n, _, _)| *n == name)?;
        Some(dns_answer(query, std::slice::from_ref(strings), *ad))
    }
}

/// The name a DNS query asks for (RFC 1035 §4.1.2), dotted.
fn question_name(q: &[u8]) -> String {
    let mut at = 12;
    let mut labels = Vec::new();
    while q[at] != 0 {
        let n = q[at] as usize;
        labels.push(String::from_utf8(q[at + 1..at + 1 + n].to_vec()).unwrap());
        at += 1 + n;
    }
    labels.join(".")
}

/// A DNS answer to `query` with one TXT record per entry of `records`, owner names compressed to the question.
fn dns_answer(query: &[u8], records: &[Vec<Vec<u8>>], ad: bool) -> Vec<u8> {
    let mut a = query.to_vec();
    a[2] = 0x81;
    a[3] = 0x80 | if ad { 0x20 } else { 0 };
    a[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    for strings in records {
        let rdata: Vec<u8> = strings
            .iter()
            .flat_map(|s| std::iter::once(s.len() as u8).chain(s.iter().copied()))
            .collect();
        a.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 1, 0x2c]);
        a.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        a.extend_from_slice(&rdata);
    }
    a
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
    registered_with_file(net, url).0
}

/// A new identity registered at `url`; returns its card and its account file.
fn registered_with_file(net: &Net, url: &str) -> (Value, Value) {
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
        let n = new_identity(env, "global", "Astra", at, &mut save).unwrap();
        (n.card, n.file)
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

fn dns_link(name: &str) -> Link {
    Link {
        service: "dns".into(),
        name: name.into(),
        uid: None,
        reference: None,
    }
}

#[test]
fn links_are_published_with_a_password_session_and_checked() {
    let net = Net::new(&["https://a.example"]);
    let (_, file) = registered_with_file(&net, "https://a.example");
    let cur = with_env(&net, b"l0", |env| current(env, ("a.json", &file), &[])).unwrap();
    let account = cur.state.account.clone();
    let token = link_token(&account).unwrap().into_bytes();
    assert!(editable_links(cur.public.as_ref()).unwrap().is_empty());

    // [LGN-1], [LNK-4]: a password session (no recovery key) publishes the links in a profile at the next rev.
    let wrong = with_env(&net, b"l1", |env| {
        sign_in(env, &cur, None, "not the password").map(|_| ())
    });
    let wrong = wrong.unwrap_err();
    assert!(wrong.starts_with("wrong password for the slot Laptop"), "{wrong}");
    let links = vec![
        dns_link("example.org"),
        dns_link("example.net"),
        dns_link("example.com"),
    ];
    let exported = with_env(&net, b"l2", |env| {
        let s = sign_in(env, &cur, Some("Laptop"), PASSWORD).unwrap();
        let f = publish_links(env, &cur, &s, &links).unwrap();
        sign_out(env, &s);
        f
    });
    assert!(net.sent("PUT /v0/session/public (session)").is_some());
    assert!(net.sent("POST /v0/session/logout (session)").is_some());
    assert_eq!(net.sent("recovery"), None, "[PWR-3] links need no recovery key");

    // The exported account file holds the new profile, and so does the host.
    let cur = with_env(&net, b"l3", |env| current(env, ("a.json", &exported), &[])).unwrap();
    let p = cur.public.clone().unwrap();
    assert_eq!(editable_links(Some(&p)).unwrap(), links);

    // [LNK-9], [LNK-10]: one verified with DNSSEC, one without the token, one that does not resolve.
    net.txt.borrow_mut().push((
        "_rootcard.example.org".into(),
        vec![b"x ".to_vec(), token.clone()],
        true,
    ));
    net.txt.borrow_mut().push((
        "_rootcard.example.net".into(),
        vec![b"rootcard:someone-else".to_vec()],
        false,
    ));
    let checks = with_env(&net, b"l4", |env| {
        check_links(env, &account, &p.data, DEFAULT_DNS_RESOLVER)
    })
    .unwrap();
    let results: Vec<_> = checks
        .iter()
        .map(|c| (c.result.map_err(|e| e.code()), c.dnssec))
        .collect();
    assert_eq!(
        results,
        vec![
            (Ok(()), Some(true)),
            (Err("token_missing"), Some(false)),
            (Err("fetch_failed"), None)
        ]
    );
    assert_eq!(checks[0].display.as_deref(), Some("https://example.org/"));
    assert!(
        net.sent(&format!("DNS {DEFAULT_DNS_RESOLVER} _rootcard.example.org"))
            .is_some()
    );
    assert!(
        with_env(&net, b"l5", |env| check_links(
            env,
            &account,
            &p.data,
            "http://dns.example"
        ))
        .is_err()
    );

    // Removing all links removes the key; a stale profile is refused by the host ([DAT-3]).
    with_env(&net, b"l6", |env| {
        let s = sign_in(env, &cur, None, PASSWORD).unwrap();
        publish_links(env, &cur, &s, &[]).unwrap();
        let again = publish_links(env, &cur, &s, &links[..1]).unwrap_err();
        assert!(again.contains("stale_rev"), "{again}");
    });
    let cur = with_env(&net, b"l7", |env| current(env, ("a.json", &exported), &[])).unwrap();
    assert!(
        !cur.public.unwrap().data.get(LINKS_KEY).is_some(),
        "the host's newer profile wins over the file's"
    );
}
