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
- **Bounded Regular-File Reads (`lstatSync` + `O_RDONLY | O_NOFOLLOW` + Bounded Binary Skip):** Every specification, source, test, license, signing-key, event, and JSON input file is checked with `lstatSync` and opened with `O_NOFOLLOW`, verified via `fstatSync` for finite non-negative size within byte limits (`2 MiB` default, `10 MiB` hard cap for scanned files; `64 KiB` for license/key files), read via a chunked `readSync` loop, and binary-skipped via full-buffer NUL, UTF-16/UTF-32 BOM, and fatal UTF-8 validation. File count truncation fails closed (`exitCode: 2`) on both Free and Pro tiers.
- **Static ReDoS Guard & Linear Parsing:** Custom Pro `req-id-pattern` regexes are statically validated (`<= 6` total quantifiers, `<= 2` unbounded quantifiers, zero nested/adjacent quantifiers, zero lookarounds/backreferences, zero empty-string matches) before compilation, and Markdown/YAML field parsing runs zero-overlap linear matching on trimmed lines with invisible-Unicode normalization on requirement IDs and ignored directories.
- **Zero Outbound Network Egress by Default:** `fetch-pr-metadata` and `post-pr-comment` default to `'false'`. Offline Ed25519 `.lic` verification runs locally via `node:crypto` against a pinned 44-byte Ed25519 SPKI DER public key (environment-variable public-key overrides are permanently disabled).
- **Strict Runner & Workspace Containment:** Canonicalizes allowed roots via `fs.realpathSync` and omits shared `os.tmpdir()` whenever `GITHUB_WORKSPACE` or `RUNNER_TEMP` is configured. Walks every path segment with `fs.lstatSync`, blocking escaping symlinks on reads, refusing ANY symlink (including dangling leaf symlinks) on output writes (`rtm-out`, `markdown-out`, `csv-out`, `sarif-file`), and opening output files with `O_NOFOLLOW`.
- **Immediate Secret Masking & Zero-Echo Scrubbing:** Emits `::add-mask::` (refusing control bytes) for real GitHub runner hyphenated env vars (`INPUT_LICENSE-KEY`, `INPUT_GITHUB-TOKEN`) and aliases (`INPUT_LICENSE_KEY`, `REVCLAVE_LICENSE_KEY`, `SPECTRACE_LICENSE_JSON`, `INPUT_GITHUB_TOKEN`, `GITHUB_TOKEN`, contained `license-file` & `signing-key-file`) before processing. Strictly linear `O(n)` secret redaction (PEM/PuTTY, provider tokens, `lastIndexOf('@')` URL authority parsing, order-independent Azure SAS, quoted/unquoted KV, invisible-Unicode and bounded 2-pass percent/`\uXXXX` decode probes, with live-prefix secrets never exempted as placeholders) scrubs exposed secrets from specs, commits, PR metadata, baseline paths, discovery notices, and errors BEFORE HTML/Markdown escaping, BEFORE OWASP CSV formula neutralization, and BEFORE final UTF-8 truncation (`<= 1 MiB` summary, `<= 64 KiB` PR comment).
- **OWASP Formula-Safe CSV & Markdown Normalization:** Strips C0/DEL/C1 control bytes and lone UTF-16 surrogates BEFORE checking expanded formula triggers (`=`, `+`, `-`, `@`, `|`, tab, CR, `\u2212`, `\uFE62`, `\uFE63`, `\uFE66`, `\uFE6B`, `\u00AD`, `\u034F`, `\u180E`, `\p{Cf}`, full-width equivalents, leading whitespace), normalizes `\u2028`/`\u2029` in CSV and Markdown output, prepends UTF-8 BOM, and writes CRLF line endings.
- **SSRF, Traversal & Redirect Hardening:** SARIF URI normalization and path traversal checks block `..`, `%2e%2e`, `%2f`, `%5c`, drive letters, `file://`, leading `/`, NUL bytes, and invisible dot-dot segments while scrubbing secrets. Opt-in GitHub API calls reject raw/double-encoded/invisible traversal segments before `new URL()`, enforce `https:` with zero credentials/query/fragments, restrict IPv6 strictly to Global Unicast `2000::/3` while explicitly blocking `2002::/16`, `2001:db8::/32`, `2001::/32`, `2001:2::/48`, `3fff::/20`, `64:ff9b::/96`, `100::/64`, `::127.0.0.1`, `::169.254.169.254`, and `::ffff:*`, enforce `redirect: 'error'`, catch non-JSON responses, and paginate comments across bounded `1..10` same-origin `Link: rel="next"` pages.
- **Prototype Pollution Defense:** Parses all JSON inputs (depth ceiling `<= 128`) into `Object.create(null)` objects with a reviver stripping `__proto__`, `constructor`, and `prototype`; `canonicalizeObject` and YAML spec parsing likewise enforce `Object.create(null)` and dangerous-key filtering.

## Reporting a Vulnerability

Report security issues privately to `support@apps.revclamp.com`. Do not attach private signing keys, production `.lic` signatures, or GitHub tokens to public issues.
