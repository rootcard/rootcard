# rootcard-cli

The key tool for [rootcard](https://github.com/rootcard/rootcard) identities, binary `rootcard`. It is the only place
besides `keytool.html` where a recovery key is entered (SPEC [PWR-6]).

> **New to rootcard?** Start with the [project README](https://github.com/rootcard/rootcard#readme): what rootcard is,
> the two ways to use it (a safer username-and-password login for your own service, or an ID card across services),
> how it compares with other login methods, and the roadmap.

```sh
cargo install rootcard-cli
rootcard new --realm global --username Astra --host https://id.example.com
rootcard restore --card Astra-3F9C.card.json --account Astra-3F9C.rootcard.json --host https://other.example
rootcard reset-password --card Astra-3F9C.card.json --from https://other.example
rootcard add-password --card Astra-3F9C.card.json --from https://other.example --label Phone
rootcard rotate-recovery --card Astra-3F9C.card.json --from https://other.example
rootcard inspect Astra-3F9C.rootcard.json
rootcard link add --account Astra-3F9C.rootcard.json --service dns --name example.org
rootcard link check --account Astra-3F9C.rootcard.json
rootcard help
```

Before it signs anything, the tool gathers the newest log from the card, the account file and every host given, and
stops on a fork (SPEC [KT-2], [KT-7]). It talks only to the hosts you name, over HTTPS, and for `rootcard link` to the
linked services and a DNS-over-HTTPS resolver.

Host addresses are base URLs without the API version (`https://id.example.com` or `https://example.com/rootcard`, never
`…/v0`); the tool calls `<base URL>/v0/…` itself (HOST_PROTOCOL.md §1.3, SPEC [HST-22]). A bare domain
(`https://example.com`) is looked up at `https://example.com/.well-known/rootcard` first: if that names a base URL on the
domain (`https://example.com/rootcard`), the tool uses it and says so; otherwise the domain is the base URL (SPEC
[HST-23]).

`rootcard link` checks and edits linked accounts (SPEC §12.3). Editing a link is a profile edit: it asks for a
password, never the recovery key, and signs in at the primary host. Put the token (`rootcard link token`) where the
service is read first: for a domain a TXT record at `_rootcard.<domain>`, for a website the file
`/.well-known/rootcard-link`, for GitHub the profile bio (`--ref bio`) or a gist (`--ref gist:<id>`), with `--uid`, the
numeric account id. `add` checks the link before publishing it. Links are public. DNS is read over DNS-over-HTTPS from
Cloudflare's resolver unless `--dns-resolver` names another, and the result says whether the resolver validated DNSSEC.

The flows behind the commands are also a library (`rootcard_cli`), with HTTP, the time and random bytes passed in. It
exists for the key tool and its tests; its API is not stable.

## License

Licensed under either of MIT or Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`).
