# RevClamp SpecTrace CI Gate (GitHub Action)

Zero-egress GitHub Marketplace Action (`node20`, `0` external dependencies, `0` shell execution) for deterministic **Requirements Traceability Matrix (RTM)** verification, Forward/Verification coverage gating, orphan requirement detection, and SHA-256 **Spec-Drift** enforcement for regulated software teams (**FDA 21 CFR Part 11**, **IEC 62304**, **ISO 26262**, **ISO 13485**, and **SOC 2 CC8.1**).

- **Multi-Format Specification Parsing:** Extracts requirement IDs (`REQ-001`, `SPEC-12`, `SRS-104`, `USER-10`, `FDA-21CFR-820`, `ISO-13485-4`, `IEC-62304-5`, `ISO-26262-6`, `SOC2-101`) from Markdown tables/headings/lists, JSON, YAML, and CSV files, computing a deterministic SHA-256 digest of each normalized requirement body.
- **Forward & Verification Coverage + Orphan Detection:** Scans `src-path` and `tests-path` using bounded `lstatSync` + `O_RDONLY | O_NOFOLLOW` + full-buffer NUL, UTF-16/UTF-32 BOM, and fatal UTF-8 binary skipping (with invisible-Unicode normalization on requirement IDs and ignored dirs) to map `@req REQ-001` / `REQ-001` links, flagging unimplemented requirements (`ST-002`), unverified requirements (`ST-003`), orphan code/test IDs (`ST-004`), and baseline SHA-256 spec drift (`ST-005`).
- **Audit-Grade Zero-Echo Exports:** Emits canonical UTF-16-sorted JSON RTM (`matrix_sha256`), HTML-escaped Markdown pack (`\u2028`/`\u2029` normalized), OWASP formula-safe CSV (C0/DEL/C1 and lone-surrogate stripping before expanded formula/Unicode trigger neutralization, UTF-8 BOM, CRLF), and SARIF v2.1.0 for GitHub Code Scanning.
- **Zero Outbound Network Egress by Default:** `fetch-pr-metadata` and `post-pr-comment` default to `'false'`; offline Ed25519 `.lic` verification runs 100% locally via `node:crypto`.

## Free MIT Action & Offline Fleet Entitlements

| Tier | Licensing Mode & Scope |
|---|---|
| **Free Core Action** | `$0` (MIT) -- Up to `50` scanned files across specs, source, and tests; standard requirement ID grammar; Forward/Verification coverage, orphan detection, SHA-256 spec-drift (`ST-001..ST-006`); JSON, Markdown, OWASP CSV, SARIF v2.1.0, and HTML-escaped Job Summary |
| **Team Annual (Offline `.lic`)** | `$399/yr` -- Shared CLI Pro Team Annual air-gapped offline Ed25519 `.lic` inside this GitHub Action (`REVCLAVE_LICENSE_KEY` / `license-file`), `0` bytes outbound license telemetry, up to `2,500` scanned files, statically ReDoS-guarded custom `req-id-pattern`, org Ed25519 RTM signing, and SHA-256-bound policy waivers (`$39/mo` Team Monthly online cache leases do not unlock Action Pro offline mode) |
| **Enterprise Annual (Offline `.lic`)** | `$999/yr` -- Shared CLI Pro multi-repo org air-gapped Ed25519 `.lic`, `0` bytes outbound license telemetry, up to `5,000` scanned files per run, self-hosted VPC runner support |

Browse live RevClamp apps at [revclamp.com/apps](https://revclamp.com/apps).

## Security Warning: Never Use `pull_request_target` With Fork Checkout

> **SECURITY WARNING:** Do **NOT** trigger this Action on `pull_request_target` while checking out an untrusted fork pull request head ref (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}`). `pull_request_target` runs in the base repository context with elevated write tokens and access to repository secrets (such as `REVCLAVE_LICENSE_KEY` or an org Ed25519 signing key). Always use `on: pull_request` or `on: push` with least-privilege permissions (`contents: read`, `security-events: write`). See [`SECURITY.md`](./SECURITY.md) for the complete hardening guide.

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

### 3. Air-Gapped / Pro Fleet + Custom ID Grammar + Org Ed25519 RTM Signing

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
          REVCLAVE_LICENSE_KEY: ${{ secrets.REVCLAVE_LICENSE_KEY }}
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

## Policy Rules & Exit Codes

| Rule | Control | Description |
|---|---|---|
| `ST-001` | IEC 62304 5.2 / FDA 21 CFR 820.30 | No requirements discovered in `spec-path` |
| `ST-002` | IEC 62304 5.5 / ISO 26262-6 | Requirement missing forward code link (`require-code-link: 'true'`) |
| `ST-003` | FDA 21 CFR Part 11 / IEC 62304 5.7 | Requirement missing verification test link (`require-test-link: 'true'`) |
| `ST-004` | SOC 2 CC8.1 / ISO 26262-8 | Orphan requirement ID referenced in code or tests (`fail-on-orphan: 'true'`) |
| `ST-005` | FDA 21 CFR 820.30(i) / Spec Drift | Requirement body SHA-256 drifted or removed vs `baseline-rtm` |
| `ST-006` | SOC 2 CC6.1 | Exposed secret detected and scrubbed in traceability metadata |
| `ST-007` | Licensing Gate | Pro-only org signing, policy waivers, or custom `req-id-pattern` requested without valid Pro offline `.lic` |

Exit codes: `0` = PASS (or advisory mode when `fail-on-policy: 'false'`, where `passed` may be `false`), `1` = Policy violation (`fail-on-policy: 'true'`), `2` = Security/input/license/cap error.

## Local Verification

```bash
npm test
```

## RevClamp Traceability & Compliance Ecosystem

- **RevClamp SpecTrace for Confluence & Jira:** Pre-Submission Preview; not yet listed on Atlassian Marketplace.
- **RevClamp AuditPack: Excel & PDF Export for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/186366063](https://marketplace.atlassian.com/apps/186366063/revclamp-auditpack-excel-pdf-export-for-jira)
- **CordonKey for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/686752692](https://marketplace.atlassian.com/apps/686752692/cordonkey-pii-secret-scanner-for-jira)
- **CordonKey for Confluence (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/469451228](https://marketplace.atlassian.com/apps/469451228/cordonkey-pii-secret-scanner-for-confluence)
- **JetBrains IDE Plugins:** [RevClamp CertClave IDE](https://plugins.jetbrains.com/plugin/37672) | [RevClamp CordonKey IDE](https://plugins.jetbrains.com/plugin/37661)
- **SpecTrace CLI Pro Trust Center:** [spectrace-cli.revclamp.com](https://spectrace-cli.revclamp.com/)
- **RevClamp Free Browser-Local Security Tools:** [tools.revclamp.com](https://tools.revclamp.com/) ([`llms.txt`](https://tools.revclamp.com/llms.txt))
- **All Live RevClamp Apps:** [revclamp.com/apps](https://revclamp.com/apps)

## License

Standalone SPDX `MIT` License -- see [`LICENSE`](./LICENSE). Optional offline air-gapped Team/Enterprise `.lic` terms are documented separately in [`COMMERCIAL.md`](./COMMERCIAL.md).
