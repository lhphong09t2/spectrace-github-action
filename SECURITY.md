# Security Policy - RevClamp SpecTrace CI Gate

## Mandatory Workflow Hardening: Avoid `pull_request_target`

Never run `lhphong09t2/spectrace-github-action` under `on: pull_request_target` when checking out untrusted fork code (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` or `head.ref`):

1. `pull_request_target` executes with base-repository write privileges and access to repository secrets (including `REVCLAVE_LICENSE_KEY`, `GITHUB_TOKEN`, or org Ed25519 signing keys).
2. An untrusted fork PR could alter repository files or symlinks in an attempt to exfiltrate secrets or tamper with traceability baselines.
3. Always use `on: pull_request` or protected tag `on: push` workflows with least-privilege permissions:

```yaml
permissions:
  contents: read
  security-events: write
```

If you require sticky PR comments on fork PRs, use GitHub's two-workflow `workflow_run` artifact pattern instead of `pull_request_target` with fork checkout.

## Built-In Runtime Security Controls

- **Zero Shell Execution & Zero Dependencies:** Pure `node20` ESM entrypoint (`dist/index.mjs`); zero `bash`, zero `child_process`, zero external npm dependencies (`dependencies: {}`).
- **Bounded Regular-File Reads (`O_RDONLY | O_NOFOLLOW` + Full-Buffer Binary Skip):** Every specification, source, and test file is opened with `O_NOFOLLOW`, verified via `fstatSync` against `max-file-bytes` (`2 MiB` default, `10 MiB` hard cap), and binary-skipped via full-buffer NUL detection (`buf.includes(0)`). File count truncation fails closed (`exitCode: 2`) on both Free and Pro tiers.
- **Static ReDoS Guard on Custom Requirement Patterns:** Custom Pro `req-id-pattern` regexes are statically validated (`<= 6` total quantifiers, `<= 2` unbounded quantifiers, zero nested/adjacent quantifiers, zero lookarounds/backreferences, zero empty-string matches) before compilation.
- **Zero Outbound Network Egress by Default:** `fetch-pr-metadata` and `post-pr-comment` default to `'false'`. Offline Ed25519 `.lic` verification runs locally via `node:crypto` against a pinned 44-byte Ed25519 SPKI DER public key (environment-variable public-key overrides are permanently disabled).
- **Strict Runner & Workspace Containment:** Canonicalizes allowed roots via `fs.realpathSync` and omits shared `os.tmpdir()` whenever `GITHUB_WORKSPACE` or `RUNNER_TEMP` is configured. Walks every path segment with `fs.lstatSync`, blocking escaping symlinks on reads, refusing ANY symlink (including dangling leaf symlinks) on output writes (`rtm-out`, `markdown-out`, `csv-out`, `sarif-file`), and opening output files with `O_NOFOLLOW`.
- **Immediate Secret Masking & Zero-Echo Scrubbing:** Emits `::add-mask::` for real GitHub runner hyphenated env vars (`INPUT_LICENSE-KEY`, `INPUT_GITHUB-TOKEN`) and aliases (`INPUT_LICENSE_KEY`, `REVCLAVE_LICENSE_KEY`, `SPECTRACE_LICENSE_JSON`, `INPUT_GITHUB_TOKEN`, `GITHUB_TOKEN`, contained `license-file` & `signing-key-file`) before processing. Linear-time secret redaction scrubs exposed secrets from specs, commits, PR metadata, baseline paths, and discovery notices BEFORE HTML/Markdown escaping, BEFORE OWASP CSV formula neutralization, and BEFORE final UTF-8 truncation (`<= 1 MiB` summary, `<= 64 KiB` PR comment).
- **OWASP Formula-Safe CSV Export:** Strips C0/DEL control bytes and lone UTF-16 surrogates BEFORE checking formula trigger characters (`=`, `+`, `-`, `@`, `|`, tab, CR, full-width equivalents), prepends UTF-8 BOM, and writes CRLF line endings.
- **SSRF & Redirect Hardening (Opt-In GitHub API Only):** Rejects raw `..` and `%2e%2e` segments before `new URL()`, enforces `https:` with zero credentials/query/fragments, restricts IPv6 strictly to Global Unicast `2000::/3` while explicitly blocking `2002::/16`, `2001:db8::/32`, `2001::/32`, `2001:2::/48`, `3fff::/20`, `64:ff9b::/96`, `100::/64`, `::127.0.0.1`, `::169.254.169.254`, and `::ffff:*`, enforces `redirect: 'error'`, catches non-JSON responses, and paginates comments across bounded `1..10` same-origin `Link: rel="next"` pages.
- **Prototype Pollution Defense:** Parses all JSON inputs with a reviver stripping `__proto__`, `constructor`, and `prototype`.

## Reporting a Vulnerability

Report security issues privately to `support@apps.revclamp.com`. Do not attach private signing keys, production `.lic` signatures, or GitHub tokens to public issues.
