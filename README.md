# RevClamp SpecTrace CI Gate (GitHub Action)

Zero-egress GitHub Marketplace Action (`node20`, `0` external dependencies, `0` shell execution) for deterministic **Requirements Traceability Matrix (RTM)** verification, Forward/Verification coverage gating, orphan requirement detection, and SHA-256 **Spec-Drift** enforcement for regulated software teams (**FDA 21 CFR Part 11**, **IEC 62304**, **ISO 26262**, **ISO 13485**, and **SOC 2 CC8.1**).

- **Multi-Format Specification Parsing:** Extracts requirement IDs (`REQ-001`, `REQ-1.2.3`, `SPEC-12`, `SRS-104`, `USER-10`, `FDA-21CFR-820.30`, `ISO-13485-4`, `IEC-62304-5`, `ISO-26262-6`, `SOC2-101`) from Markdown headings (including inline parameter tables), requirement tables, lists, JSON, YAML (including folded `>` / `>-` scalars, nested sub-lists, and bare-dash items), and multiline RFC-4180 CSV files with exact physical line numbers and deterministic SHA-256 body digests.
- **Forward & Verification Coverage + Anti-Self-Ingestion:** Scans `src-path` and `tests-path` using bounded `lstatSync` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + full-buffer binary skipping (excluding generated SpecTrace exports, overlapping spec/test files, and common build/vendor directories) to map `@req REQ-001` / `REQ-001` links, flagging unimplemented requirements (`ST-002`), unverified requirements (`ST-003`), orphan code/test IDs (`ST-004`), and baseline SHA-256 spec drift (`ST-005`).
- **Pre-Serialization Zero-Echo & BiDi Protection:** Runs linear-time secret redaction and registered env/file secret scrubbing BEFORE JSON canonicalization, `matrix_sha256` hashing, Ed25519 signing, and SARIF URI normalization, while stripping Unicode BiDi control characters across JSON, Markdown, Job Summaries, PR comments, OWASP formula-safe CSV (UTF-8 BOM + CRLF), SARIF v2.1.0, and terminal logs.
- **Zero Outbound Network Egress by Default:** `fetch-pr-metadata` and `post-pr-comment` default to `'false'`; offline Ed25519 `.lic` verification runs 100% locally via `node:crypto`.

## Free MIT Action & Offline Fleet Entitlements

| Tier | Licensing Mode & Scope |
|---|---|
| **Free Core Action** | `$0` (MIT) -- Up to `50` scanned text files across specs, source, and tests; standard requirement ID grammar; Forward/Verification coverage, orphan detection, SHA-256 spec-drift (`ST-001..ST-006`); JSON, Markdown, OWASP CSV, SARIF v2.1.0, and HTML-escaped Job Summary |
| **Team Annual (Offline `.lic`)** | `$399/yr` -- Shared CLI Pro Team Annual air-gapped offline Ed25519 `.lic` inside this GitHub Action (`REVCLAMP_LICENSE_KEY`, legacy `REVCLAVE_LICENSE_KEY`, or `license-file`), `0` bytes outbound license telemetry, up to `2,500` scanned files, statically ReDoS-guarded custom `req-id-pattern`, org Ed25519 RTM signing (PEM or OKP JWK), and SHA-256-bound policy waivers |
| **Enterprise Annual (Offline `.lic`)** | `$999/yr` -- Shared CLI Pro multi-repo org air-gapped Ed25519 `.lic`, `0` bytes outbound license telemetry, up to `5,000` scanned files per run, self-hosted VPC runner support |

> **Offline `.lic` Activation & Plan Note:** GitHub Action Pro offline mode strictly requires an air-gapped **Team Annual (`$399/yr`, up to `2,500` files)** or **Enterprise Annual (`$999/yr`, up to `5,000` files)** offline Ed25519 `.lic` JSON file. Team Monthly (`$39/mo`) 7-day Polar cache leases are **CLI-only** and do not unlock GitHub Action Pro offline mode. If you received a raw Polar license key after purchasing Team Annual or Enterprise Annual, activate it into an offline Ed25519 `.lic` JSON file first using `spectrace-pro license activate`, then store the resulting `.lic` JSON in the `REVCLAMP_LICENSE_KEY` (or legacy `REVCLAVE_LICENSE_KEY`) GitHub Secret. See pricing, offline activation docs, and CLI verification at [spectrace-cli.revclamp.com](https://spectrace-cli.revclamp.com/) ([pricing](https://spectrace-cli.revclamp.com/#pricing)).

## Security Warning: Never Use `pull_request_target` With Fork Checkout

> **SECURITY WARNING:** Do **NOT** trigger this Action on `pull_request_target` while checking out an untrusted fork pull request head ref (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}`). `pull_request_target` runs in the base repository context with elevated write tokens and access to repository secrets (such as `REVCLAMP_LICENSE_KEY`, `REVCLAVE_LICENSE_KEY`, or an org Ed25519 signing key). Always use `on: pull_request` or `on: push` with least-privilege permissions (`contents: read`, `security-events: write`). See [`SECURITY.md`](./SECURITY.md) for the complete hardening guide.

## Workflow Examples

### 1. Free MIT Requirements Traceability & Verification Gate (`$0`, Zero Egress)

```yaml
name: Requirements Traceability Gate
on:
  pull_request:

permissions:
  contents: read

jobs:
  rtm-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Verify requirement coverage and export RTM
        id: rtm
        uses: lhphong09t2/spectrace-github-action@v1
        with:
          spec-path: ./docs/specs
          src-path: ./src
          tests-path: ./test
          require-code-link: 'true'
          require-test-link: 'true'
          fail-on-orphan: 'true'
          rtm-out: ./artifacts/rtm.json
          csv-out: ./artifacts/rtm.csv
          markdown-out: ./artifacts/rtm.md

      - name: Print deterministic RTM digest
        run: echo "Matrix SHA-256 ${{ steps.rtm.outputs.matrix-sha256 }}"
```

### 2. Spec-Drift Baseline Check + GitHub Code Scanning SARIF Upload

```yaml
name: SpecTrace Drift Gate (SARIF)
on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  spec-drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Check SHA-256 spec drift against frozen baseline
        uses: lhphong09t2/spectrace-github-action@v1
        with:
          spec-path: ./docs/specs
          src-path: ./src
          tests-path: ./test
          baseline-rtm: ./compliance/baseline-rtm.json
          sarif-file: spectrace.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: spectrace.sarif
          category: revclamp-spectrace-rtm
```

### 3. Air-Gapped / Pro Fleet + Custom ID Grammar + Org Ed25519 RTM Signing (`REVCLAMP_LICENSE_KEY`)

```yaml
name: SpecTrace Pro Signed RTM
on:
  push:
    tags:
      - 'v*'

permissions:
  contents: read

jobs:
  signed-rtm:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build signed canonical RTM
        env:
          REVCLAMP_LICENSE_KEY: ${{ secrets.REVCLAMP_LICENSE_KEY }}
        uses: lhphong09t2/spectrace-github-action@v1
        with:
          spec-path: ./docs/specs
          src-path: ./src
          tests-path: ./test
          req-id-pattern: '(?:MED|CLIN)-[0-9]{1,5}'
          baseline-rtm: ./compliance/baseline-rtm.json
          policy-file: ./.github/spectrace-waivers.json
          signing-key-file: ${{ runner.temp }}/org-rtm-ed25519.pem
          rtm-out: ./artifacts/signed-rtm.json
          csv-out: ./artifacts/signed-rtm.csv
```

Legacy secret names `REVCLAVE_LICENSE_KEY` and `SPECTRACE_LICENSE_JSON` remain supported and are masked immediately alongside `REVCLAMP_LICENSE_KEY`.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `spec-path` | Yes | `(empty)` | Specification file or directory (`.md`, `.json`, `.yaml`, `.yml`, `.csv`) containing requirement definitions (`REQ-001`, `REQ-1.2.3`, `SPEC-12`, `SRS-104`, `USER-10`, `FDA-21CFR-820.30`, `ISO-13485-4`). |
| `src-path` | No | `(empty)` | Optional source code file or directory scanned for forward implementation links (`@req REQ-001` or `REQ-001`). Overlapping `spec-path` and `tests-path` files are excluded automatically. |
| `tests-path` | No | `(empty)` | Optional test file or directory scanned for verification links (`@req REQ-001` or `REQ-001`). |
| `glob` | No | `(empty)` | Optional comma-separated linear glob filter for scanned files (for example `**/*.ts,**/*.md`). |
| `max-files` | No | `(empty)` | Maximum files scanned across spec, source, and test paths (`1..5000`). Omit to default to `50` in Free tier, `2500` in Team Annual, or `5000` in Enterprise Annual. |
| `max-file-bytes` | No | `'2097152'` | Per-file byte limit in bytes (default `2097152` = 2 MiB, hard cap `10485760` = 10 MiB, fail-closed). |
| `req-id-pattern` | No | `(empty)` | Optional custom requirement ID regex pattern (requires Team Annual or Enterprise Annual offline `.lic`; statically ReDoS-guarded). |
| `commits-file` | No | `(empty)` | Optional JSON file containing commits `[{ sha, message, author }]` or `{ commits, pullRequest }` for commit traceability and zero-echo secret scanning. |
| `pr-metadata-file` | No | `(empty)` | Optional JSON file containing PR metadata `{ number, title, body, author }` for PR traceability and zero-echo secret scanning. |
| `baseline-rtm` | No | `(empty)` | Optional prior canonical `rtm.json` baseline to detect SHA-256 spec drift (`ST-005`). |
| `require-code-link` | No | `'false'` | Enforce forward implementation link for every requirement (`ST-002`, `'true'` or `'false'`). |
| `require-test-link` | No | `'true'` | Enforce test verification link for every requirement (`ST-003`, `'true'` or `'false'`). |
| `fail-on-orphan` | No | `'true'` | Flag orphan requirement IDs referenced in code or tests that do not exist in `spec-path` (`ST-004`, `'true'` or `'false'`). |
| `fail-on-policy` | No | `'true'` | Exit non-zero when RTM compliance gate violations (`ST-001..ST-006`) occur (`'true'` or `'false'`). Licensing errors (`ST-007`) always exit `2`. |
| `rtm-out` | No | `(empty)` | Optional output path for canonical UTF-16-sorted `rtm.json` with deterministic `matrix_sha256`. |
| `markdown-out` | No | `(empty)` | Optional output path for zero-echo Markdown Traceability Matrix pack. |
| `csv-out` | No | `(empty)` | Optional output path for OWASP formula-safe CSV traceability matrix (UTF-8 BOM + CRLF). |
| `sarif-file` | No | `(empty)` | Optional output path for zero-echo SARIF v2.1.0 report (GitHub Code Scanning). |
| `policy-file` | No | `(empty)` | Optional org SHA-256 waiver/policy JSON file (requires Team Annual or Enterprise Annual offline `.lic`). |
| `signing-key-file` | No | `(empty)` | Optional Pro org Ed25519 private key file (PKCS#8 PEM or OKP Ed25519 JWK JSON) to sign canonical RTM (requires Pro offline `.lic`; never logged). |
| `write-summary` | No | `'true'` | Write HTML-escaped zero-echo RTM summary to `GITHUB_STEP_SUMMARY` (`<= 1 MiB` cap). |
| `license-key` | No | `(empty)` | Optional air-gapped offline Ed25519 `.lic` JSON secret for Team Annual (`$399/yr`) or Enterprise Annual (`$999/yr`); alternative to `REVCLAMP_LICENSE_KEY` / `REVCLAVE_LICENSE_KEY` / `SPECTRACE_LICENSE_JSON`. |
| `license-file` | No | `(empty)` | Optional path to offline Ed25519 `.lic` file inside `GITHUB_WORKSPACE` or `RUNNER_TEMP` (Team Annual or Enterprise Annual only). |
| `fetch-pr-metadata` | No | `'false'` | Opt-in GitHub API fetch of PR metadata. Default `'false'` guarantees 0 bytes outbound network egress. |
| `post-pr-comment` | No | `'false'` | Opt-in sticky zero-echo PR traceability comment (`<= 64 KiB`). Default `'false'` guarantees 0 bytes outbound network egress. |
| `github-token` | No | `(empty)` | GitHub token used ONLY when `fetch-pr-metadata` or `post-pr-comment` is `'true'` (masked immediately via `::add-mask::`). |

## Outputs

| Output | Description |
|---|---|
| `passed` | `'true'` when zero blocking `ST-001..ST-007` policy gate violations occurred; otherwise `'false'`. |
| `exit-code` | Deterministic gate exit code: `'0'` (PASS, or advisory mode when `fail-on-policy: 'false'` with `passed: 'false'`), `'1'` (POLICY VIOLATION), or `'2'` (SECURITY/INPUT/LICENSE/CAP ERROR). |
| `tier` | Active execution tier (`free`, `team`, or `enterprise`). |
| `requirement-count` | Number of unique requirements parsed from `spec-path`. |
| `forward-coverage-pct` | Percentage of requirements linked to source code (`0.0..100.0`). |
| `verification-coverage-pct` | Percentage of requirements linked to verification tests (`0.0..100.0`). |
| `orphan-count` | Number of orphan requirement ID references in source or tests missing from `spec-path`. |
| `drift-count` | Number of requirements whose body SHA-256 drifted, disappeared, or was added unapproved vs `baseline-rtm`. |
| `violation-count` | Number of blocking `ST-001..ST-007` policy violations. |
| `matrix-sha256` | Deterministic 64-hex SHA-256 digest of the canonical sorted-key RTM JSON payload. |
| `rtm-out` | Written canonical JSON RTM path, if requested. |
| `markdown-out` | Written Markdown traceability matrix path, if requested. |
| `csv-out` | Written OWASP formula-safe CSV path, if requested. |
| `sarif-file` | Written SARIF v2.1.0 file path, if requested. |

## Pro `policy-file` Schema & SHA-256 Waiver Audit Trail

When running with a valid Team Annual or Enterprise Annual offline `.lic`, `policy-file` accepts a strict JSON object containing `waivers`. Unknown top-level keys, unknown waiver fields, wildcard `target: "*"`, missing `owner`/`reason`/`expiresAt`/`target`, invalid `bodySha256`, or attempts to waive `ST-006`/`ST-007` fail closed with exit code `2`:

```json
{
  "waivers": [
    {
      "ruleId": "ST-005",
      "target": "REQ-001",
      "bodySha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "owner": "qa-lead@example.com",
      "reason": "Approved under ECR-44 pending updated baseline freeze",
      "expiresAt": "2027-06-01T00:00:00Z"
    }
  ]
}
```

- **Supported Waiver Keys:** `ruleId` (or alias `rule`), `target` (explicit requirement ID or target; wildcard `*` is forbidden), `owner`, `reason`, `expiresAt` (strict ISO-8601 UTC/offset timestamp), and optional `bodySha256` (or alias `sha256`, 64-hex digest binding the waiver to an exact requirement revision).
- **Waivable Rules:** `ST-001`, `ST-002`, `ST-003`, `ST-004`, `ST-005`.
- **Non-Waivable Rules:** `ST-006` (secret detection/scrubbing) and `ST-007` (Pro licensing gate) can never be waived.
- **Expiry Enforcement:** Any waiver whose ISO-8601 `expiresAt` timestamp is at or before the evaluation clock does not waive the violation and emits an explicit `::warning::` notice.

## Policy Rules & Exit Codes

| Rule | Control | Description |
|---|---|---|
| `ST-001` | IEC 62304 5.2 / FDA 21 CFR 820.30 | No requirements discovered in `spec-path` |
| `ST-002` | IEC 62304 5.5 / ISO 26262-6 | Requirement missing forward code link (`require-code-link: 'true'`) |
| `ST-003` | FDA 21 CFR Part 11 / IEC 62304 5.7 | Requirement missing verification test link (`require-test-link: 'true'`) |
| `ST-004` | SOC 2 CC8.1 / ISO 26262-8 | Orphan requirement ID referenced in code or tests (`fail-on-orphan: 'true'`) |
| `ST-005` | FDA 21 CFR 820.30(i) / Spec Drift | Requirement body SHA-256 drifted, removed, or unapproved addition vs `baseline-rtm` |
| `ST-006` | SOC 2 CC6.1 | Exposed secret detected and scrubbed in traceability metadata (non-waivable) |
| `ST-007` | Licensing Gate | Pro-only org signing, policy waivers, or custom `req-id-pattern` requested without valid Pro offline `.lic` (non-waivable; exits `2`) |

Exit codes: `0` = PASS (or advisory mode when `fail-on-policy: 'false'`, where `passed` may be `false`), `1` = Policy violation (`fail-on-policy: 'true'`), `2` = Security/input/license/cap error (including `ST-007`, duplicate requirement IDs, and unreadable subdirectories).

## Local Verification

```bash
npm test
```

## RevClamp Traceability & Compliance Ecosystem

- **SpecTrace CLI Pro Trust Center & Pricing:** [spectrace-cli.revclamp.com](https://spectrace-cli.revclamp.com/) ([pricing](https://spectrace-cli.revclamp.com/#pricing))
- **RevClamp SpecTrace for Confluence & Jira:** Pre-Submission Preview; not yet listed on Atlassian Marketplace.
- **RevClamp AuditPack: Excel & PDF Export for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/186366063](https://marketplace.atlassian.com/apps/186366063/revclamp-auditpack-excel-pdf-export-for-jira)
- **CordonKey for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/686752692](https://marketplace.atlassian.com/apps/686752692/cordonkey-pii-secret-scanner-for-jira)
- **CordonKey for Confluence (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/469451228](https://marketplace.atlassian.com/apps/469451228/cordonkey-pii-secret-scanner-for-confluence)
- **JetBrains IDE Plugins:** [RevClamp CertClave IDE](https://plugins.jetbrains.com/plugin/37672) | [RevClamp CordonKey IDE](https://plugins.jetbrains.com/plugin/37661)
- **RevClamp Free Browser-Local Security Tools:** [tools.revclamp.com](https://tools.revclamp.com/) ([`llms.txt`](https://tools.revclamp.com/llms.txt))
- **All Live RevClamp Apps:** [revclamp.com/apps](https://revclamp.com/apps)

## License

Standalone SPDX `MIT` License -- see [`LICENSE`](./LICENSE). Optional offline air-gapped Team/Enterprise `.lic` terms are documented separately in [`COMMERCIAL.md`](./COMMERCIAL.md).
