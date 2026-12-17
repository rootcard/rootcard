# Changelog: rootcard-cli

All notable changes to this package are recorded here.

## Unreleased

- The key tool's flows (gathering the newest log, new identities, instances, passwords, rotation, retirement and host
  resolution, SPEC [KT-2]–[KT-8] and [HST-23]) move from the binary into a library target, `rootcard_cli`, that takes
  HTTP (the `Transport` trait), the time and random bytes as parameters. The binary is a front end on it and behaves as
  before. The library serves the key tool and later front ends; its API is not stable and may change in any release.
- `rootcard link check|token|add|remove`: check the identity's linked accounts (SPEC §12.3) now, print the link
  token, and add or remove a link in the public profile with a password session at the primary host (low power, no
  recovery key). `add` checks the link first and refuses to publish one that does not check unless `--unchecked` is
  given; both write the updated account file back. DNS is read over DNS-over-HTTPS (RFC 8484) from
  `--dns-resolver` (default `https://cloudflare-dns.com/dns-query`), and each DNS check shows the resolver and
  whether it validated DNSSEC. Linked services are read under [LNK-9]: HTTPS, no redirects, no cookies, 64 KiB, 10 s.
- The library's HTTP, prompt and random-generator dependencies are behind the default feature `cli`, which the binary
  requires. The `Transport` trait gains a bearer token on `call`, and `link_get` and `dns_query`.
- New tests drive the flows without a terminal or a network (`tests/flows.rs`): the card is saved before a
  registration or a rotation is sent, nothing is sent when it cannot be saved, and a fork stops `gather`.

## 0.3.6 - 2026-11-30

No changes.

## 0.3.5 - 2026-11-15

No changes.

## 0.3.4 - 2026-11-12

No changes.

## 0.3.3 - 2026-11-11

No changes.

## 0.3.2 - 2026-11-06

- `--host` and `--from` accept a bare domain (`https://example.com`) and resolve it through the host pointer
  `/.well-known/rootcard` ([HST-23]) to the host's base URL on that domain (`https://example.com/rootcard`); without a
  pointer the domain itself is the base URL, as before.

## 0.3.1 - 2026-11-05

- The crate metadata (`repository`, `homepage`) and the README links point to `github.com/rootcard/rootcard`.

## 0.3.0 - 2026-11-05

- `new` and `rotate-recovery` generate recovery keys with `new_recovery_key`, so the signing key works in every
  browser ([CRY-9]).
- Host addresses with dot segments or percent-encoding in their path are refused ([HST-22]), and new passwords are
  checked by the core as well as by the tool ([LCK-8]).

## 0.2.1 - 2026-11-05

- **Fixed (loss of the recovery key):** `rotate-recovery` sent the rotation to the primary host before it wrote the new
  card. If the card could not be written (a missing `--dir`, a full disk) or the host's answer was lost, the host had
  the rotation, the old card no longer worked and the new key was gone. The new card is now written and printed first;
  if sending fails, the tool says to keep both cards and how to check which one is current.
- **Fixed:** `new --host` wrote the card only after the registration and a further request had succeeded. The card is
  now written before anything is sent.

## 0.2.0 - 2026-11-05

- License: MIT OR Apache-2.0, at the user's option (0.1.0 was MIT only). The package now ships `LICENSE-MIT` and
  `LICENSE-APACHE`.
- **Breaking (HTTP binding):** the key tool calls hosts under `<base URL>/v0` (HOST_PROTOCOL.md §1.3). Host addresses
  are given and stored without the version segment, as before.
- Every host address given to the tool, or read from a log, is checked as a base URL before use ([HST-22]); an address
  ending in `/v0` or with a trailing slash is refused with a hint.
- README points to the project README.

## 0.1.0 - 2026-11-04

- First release of the key tool `rootcard`: `new`, `restore`, `fresh`, `reset-password`, `add-password`,
  `revoke-password`, `rotate-recovery`, `retire`, `card`, `inspect`, `prove`, `verify`.
- Gathers the newest log from the card, the account file and the hosts before signing, and stops on a fork.
