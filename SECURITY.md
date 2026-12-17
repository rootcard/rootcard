# Security policy

rootcard is security software. Please report vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://github.com/rootcard/rootcard/security/advisories/new). Do not open a public issue.

## Supported versions

rootcard is pre-1.0: only the newest minor release line gets fixes, as a new patch release of every package together
(docs/RELEASING.md). Identities, logs and signatures made by any release stay valid in later ones (format version 1).

| Version | Supported |
|---|---|
| 0.3.x | Yes |
| 0.2.x | No: upgrade to 0.3.x |
| 0.1.x | No: upgrade to 0.3.x |

## Disclosure

rootcard has one maintainer, so these are targets, not guarantees. There is no bug bounty.

- **Acknowledgement** within 7 days of a report.
- **Assessment** within 30 days: whether it is a vulnerability, how severe, and a plan. A report that can lose a
  recovery key, let someone else sign in or take over an identity, or forge a signature or a log comes first.
- **Coordinated disclosure.** Details are published in a GitHub security advisory when a fixed release is out, or after
  90 days, whichever comes first. The reporter and the maintainer may agree on another date, for example when a fix
  needs a format change. If a vulnerability is already being exploited or is public, the fix and the advisory go out
  as soon as they are ready.
- **Credit.** The advisory credits the reporter unless they ask otherwise.

If a report gets no answer within 14 days, write again through the same form.
