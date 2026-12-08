<p align="center">
  <img src="docs/assets/banner-aegis-dragon.png" alt="Aegis: Infrastructure as Code security scanner, 1,155 rules, 8 IaC formats" width="100%">
</p>

<p align="center">
  <a href="https://github.com/segfaultshade/aegis-engine/releases/tag/v2.7.1"><img src="https://img.shields.io/badge/release-v2.7.1-000000?style=flat" alt="Release v2.7.1"></a>
  <a href="https://github.com/segfaultshade/aegis-engine/actions/workflows/ci.yml"><img src="https://github.com/segfaultshade/aegis-engine/actions/workflows/ci.yml/badge.svg" alt="Aegis Release CI"></a>
  <img src="https://img.shields.io/badge/rules-1155%20active-000000" alt="1,155 active rules">
  <img src="https://img.shields.io/badge/R7%20F1-0.925-000000" alt="R7 blind evaluation F1 0.925">
  <img src="https://img.shields.io/badge/go-1.27-000000" alt="Go 1.27">
  <img src="https://img.shields.io/badge/platforms-linux%20%7C%20macOS%20%7C%20windows-lightgrey" alt="Platforms">
  <img src="https://img.shields.io/badge/license-MIT-000000" alt="MIT license">
</p>

<p align="center">
  <a href="https://app.fossa.com/projects/sbom%2B65554%2Faegis-engine?ref=badge_shield&issueType=license"><img src="https://app.fossa.com/api/projects/sbom%2B65554%2Faegis-engine.svg?type=shield&issueType=license" alt="FOSSA license scan: passing"></a>
  <a href="https://app.fossa.com/projects/sbom%2B65554%2Faegis-engine?ref=badge_shield&issueType=security"><img src="https://app.fossa.com/api/projects/sbom%2B65554%2Faegis-engine.svg?type=shield&issueType=security" alt="FOSSA security scan: passing"></a>
</p>

<p align="center">
  <b>FOSSA license scan: passing. FOSSA security scan: passing.</b><br>
  Verified 2026-12-07 on revision 2.7.0, 0 open license, security or quality issues.
</p>

<p align="center">
  <b>Infrastructure-as-Code security scanner: deterministic, evidence-backed,<br>
  and 571× faster than Checkov on the R7 blind evaluation.</b>
</p>

Aegis scans Terraform, CloudFormation, ARM, Bicep, Kubernetes manifests,
Dockerfiles, docker-compose, Pulumi YAML and Terraform plan JSON, a whole
directory or a single file. It builds a resource relationship graph across
your estate and reports misconfigurations with file-and-line evidence,
including full **attack paths** from the internet to your data stores.

**Latest release: v2.7.1** (2026-12-07), **1,155 active rules**, Go 1.27,
Linux / macOS / Windows binaries plus a GHCR container image. See
[What's new in v2.7.1](#whats-new-in-v271) below.

---

## What's new in v2.7.1

Latest release **v2.7.1** shipped 2026-12-07, following v2.7.0 and
v2.6.0 the same day.

- **SBOM license data (v2.7.1).** CycloneDX and SPDX SBOMs now carry
  SPDX license identifiers for known components: HashiCorp providers
  MPL-2.0, nginx BSD-2-Clause, and a catalog of common providers and
  container images. Unknown components get no license entry, Aegis
  never guesses a license.
- **FOSSA SBOM upload (v2.7.0).** `aegis scan <dir> --fossa` uploads
  the in-memory CycloneDX 1.6 SBOM to FOSSA through the SBOM import
  API for license and vulnerability analysis. Token from
  `FOSSA_API_KEY` only, push-only token sufficient, dry-run preview
  included. Verified live 2026-12-07: **FOSSA license scan passing,
  security scan passing, 0 open issues.** See
  [docs/integrations/fossa.md](docs/integrations/fossa.md).
- **CBOM report (v2.6.0).** `--cbom` emits a cryptographic bill of
  materials classified by quantum risk, secret material redacted.
- **SARIF chunking (v2.6.0).** `--sarif-chunk-size` splits SARIF into
  complete chunk files plus a manifest for GitHub code scanning limits.
- **Deeper CloudFormation and Pulumi coverage (v2.6.0).** About 120
  CloudFormation types and about 160 Pulumi tokens added, compliance
  summaries recomputed after baseline suppression.
- **Post-quantum pack and NIST-PQC framework (v2.5.x).** Seven checks
  AEGIS-PQC-001 to 007, 11 compliance frameworks, expanded CIS
  Kubernetes and Docker mappings, SARIF tags and security-severity.
- **R8 false positive evaluation run and honestly reported.** 240
  projects, Aegis FP rate 0.834 vs Checkov 0.795, bootstrap CI
  includes zero, criterion fail. No tuning on the R8 corpus. See
  [docs/audit/36_EVAL_R8_REPORT.md](docs/audit/36_EVAL_R8_REPORT.md).

Full list: [CHANGELOG.md](CHANGELOG.md).

## Why Aegis

- 🎯 **Measured accuracy, not marketing.** On the fresh blind R7 set
  (151-concept ground truth, 210 *new* projects): **F1 0.925, recall 0.861**
  vs Checkov's 0.530 / 0.361, leading on all 8 formats and all 4 providers.
- ⚡ **Absurdly fast.** The 210-project R7 sweep runs at **0.010 s median**
  per project (Checkov: 5.92 s). A 1.7M-line fixture yields **1,003,677 findings in ~2 minutes**.
- 🕸️ **Attack paths, not just findings.** `INTERNET → SG(0.0.0.0/0) → EC2 → IAM role → RDS`,
  every hop cited with evidence; `[UNCERTAIN]` markers instead of guesses.
- 🔁 **Deterministic.** Identical input → byte-identical output, every run.
  CI proves it; release gates block on drift.

## Install

**Homebrew (macOS / Linux):**

```bash
brew tap segfaultshade/aegis
brew install aegis-engine
aegis doctor
```

**Cargo:**

```bash
cargo install aegis-engine
aegis doctor
```

**Download a release binary** (v2.7.1: Linux, macOS, Windows):

| OS | Asset |
|----|-------|
| Linux x86-64 | `aegis-linux-amd64` |
| Linux ARM64 | `aegis-linux-arm64` |
| macOS Intel | `aegis-darwin-amd64` |
| macOS Apple Silicon | `aegis-darwin-arm64` |
| Windows x86-64 | `aegis-windows-amd64.exe` |

Grab them from the [**v2.7.1 release page**](https://github.com/segfaultshade/aegis-engine/releases/tag/v2.7.1)
and verify against `SHA256SUMS.txt`:

```bash
# Linux / macOS example
curl -LO https://github.com/segfaultshade/aegis-engine/releases/download/v2.7.1/aegis-linux-amd64
chmod +x aegis-linux-amd64
./aegis-linux-amd64 doctor        # aegis 2.7.1, 1,155 rules loaded
```

**Or run the container image** (published to GHCR on every release):

```bash
docker run --rm -v "$PWD:/src" ghcr.io/segfaultshade/aegis-engine:v2.7.1 scan /src
# Podman works the same way: podman run --rm -v "$PWD:/src" ghcr.io/segfaultshade/aegis-engine:v2.7.1 scan /src
```

**Or build from source** (Go 1.27+):

```bash
go build -o aegis ./cmd/aegis
./aegis doctor
```

## GitHub Action

Run Aegis in CI as the principal IaC scanner, findings land in GitHub
code scanning as native annotations, and the job fails at the severity
you choose:

```yaml
jobs:
  aegis:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # for the SARIF upload
    steps:
      - uses: actions/checkout@v4
      - uses: segfaultshade/aegis-engine@v2
        with:
          path: ./infra
          fail-on: high        # critical | high | medium | low | none
```

| Input | Default | Meaning |
|-------|---------|---------|
| `path` | `.` | Directory to scan |
| `version` | `v2.7.1` | Aegis release to run (downloaded and SHA-256 verified) |
| `fail-on` | `high` | Lowest severity that fails the job |
| `baseline` | none | Baseline file from a previous `--baseline-out` run |
| `upload-sarif` | `true` | Upload SARIF to code scanning |
| `args` | none | Extra arguments passed verbatim to `aegis scan` |

Outputs: `sarif-file` (absolute path of the SARIF report) and `findings`
(total findings after baseline suppression). The Action downloads the
pinned Aegis release, verifies its SHA-256 against the published
`SHA256SUMS.txt`, scans, and uploads SARIF. Baselines (`--baseline-out`
once, commit the file, pass `baseline: aegis-baseline.json`) suppress known
debt so the gate only fires on new findings. Full guide, inputs and the
phased shadow → gate → cutover adoption path:
[docs/github-actions.md](docs/github-actions.md).

## Quick start

```bash
./aegis scan ./my-infra                                   # text report
./aegis scan main.tf                                      # a single file also works
./aegis scan ./my-infra --format=json --fail-on=high      # CI mode
./aegis scan ./my-infra --attack-paths                    # evidence-backed kill chains
./aegis scan ./my-infra --format=sarif > aegis.sarif      # GitHub code scanning
./aegis scan ./my-infra --format=html > report.html        # standalone attestation report
./aegis scan ./my-infra --compliance=all                  # posture per framework
./aegis scan ./my-infra --sbom spdx-json                # SPDX 2.3 dependency inventory with license data (see docs/SBOM.md)
./aegis scan ./my-infra --cbom                          # cryptographic bill of materials, quantum risk classified
./aegis scan ./my-infra --webhook https://siem.example.com/hook  # POST the JSON report to SIEM/SOAR (see docs/WEBHOOK.md)
./aegis scan ./my-infra --fossa                          # upload CycloneDX SBOM to FOSSA (see docs/integrations/fossa.md)
./aegis fix ./my-infra                                    # safe fixes (dry run by default)
./aegis serve                                             # HTTP API on 127.0.0.1:8734
./aegis quality-gate                                      # release gates: precision / recall / perf
./aegis doctor                                            # self-check: version, 1,155 rules, smoke tests
```

`aegis serve` exposes `POST /v1/scan` (scan files sent as JSON) and
`GET /v1/health`, binds loopback by default, and takes a Bearer token
(`--auth-token`, or `AEGIS_SERVE_TOKEN`), required in practice whenever
it binds a non-loopback address.

### What a finding looks like

```text
Aegis 2.7.1 - scan: ./infra
================================================================
  files:     1 discovered, 1 parsed
  resources: 2
  findings:  10  (critical 1, high 4, medium 2, low 3)
================================================================

CRITICAL (1)
----------------------------------------------------------------
  AEGIS-AWS-104  Public S3 exfiltration path
    infra/main.tf:3  aws_s3_bucket.data
    why: An S3 bucket is readable by the public internet through a bucket
         policy granting s3:GetObject to everyone, or a public ACL ...
    evidence: acl = bucket ACL is public-read
    expected: private ACL with public access blocked
    compliance: CIS-AWS-1.5:2.1.1 NIST-800-53:AC-4 PCI-DSS-4.0:1.4.1
    attack path:
      -> internet - anonymous requests from the public internet
      -> aws_s3_bucket.data - bucket ACL grants public read
      -> aws_s3_bucket.data - bucket data is readable under the public ACL
```

Every finding carries the rule ID, exact location, the evidence that fired it,
what was expected instead, compliance mappings, and a remediation path.

## Accuracy: measured, with the receipts

**R7 blind evaluation** (v2.4.0, frozen 151-concept ground truth, 210 *new*
projects, same pipeline for every tool, the gain from the R6 gap fixes
held on fresh code, not just the tuned corpus):

| Metric | Aegis 2.4.0 | Checkov |
|--------|------------:|--------:|
| F1 | **0.925** | 0.530 |
| Recall | **0.861** | 0.361 |
| True positives | **125** | 45 |
| False positives | 0 | 0 |
| Median scan time | **0.010 s** | 5.92 s |

Aegis leads on all 8 formats and all 4 providers. Honest verdict: **not yet
a clean win**: the false-positive criterion fails on a genuine 0–0 tie
(both scanners factually perfect on 2,355 adjudicated findings), so it can
only be settled on a corpus where Checkov slips and Aegis does not. Full
data: [docs/audit/32_FINAL_EVAL_R7_REPORT.md](docs/audit/32_FINAL_EVAL_R7_REPORT.md).

**Scale** (generated fixtures, seeded and reproducible):

| Fixture | Findings | Wall time |
|---------|---------:|----------:|
| vuln-1000 (17,911 lines) | 9,719 | ~0.5 s |
| vuln-10000 (177,760 lines) | 100,926 | ~5.4 s |
| vuln-100000 (1.7M lines) | 1,003,677 | ~2 min |

Methodology: [R7 evaluation protocol](docs/audit/31_EVAL_R7_PROTOCOL.md) ·
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [CHANGELOG.md](CHANGELOG.md)

## Coverage

| Surface | Formats |
|---------|---------|
| **Cloud** | AWS · Azure · GCP · Alibaba Cloud · OCI |
| **Formats** | Terraform / HCL · Terraform plan JSON · CloudFormation · ARM · Bicep · Kubernetes YAML · Dockerfile · docker-compose · Pulumi YAML |
| **Rule packs** | AWS, Azure, GCP, Alibaba, OCI, Kubernetes, Docker, Compose, supply-chain, Terraform-generic, post-quantum cryptography (PQC), custom YAML rules |
| **Mappings** | CIS AWS 1.5 · CIS Azure 2.1 · CIS GCP 1.3 · CIS Kubernetes 1.8 · CIS Docker 1.6 · NIST 800-53 · NIST PQC (IR 8547) · PCI DSS 4.0 · ISO 27001 · SOC 2 · HIPAA |

**1,155 active detection rules** across those packs. Full per-service
inventory: [docs/COVERAGE_MATRIX.md](docs/COVERAGE_MATRIX.md)

## Features

- **1,155 active detection rules**, each with positive/negative regression tests
- **Attack paths** (`--attack-paths`): cross-resource kill chains with cited evidence
- **IAM kill-chain links**: Lambda/EC2 roles with over-broad grants and open
  trust relationships linked to in-scope data stores, evidence-backed, no invented hops
- **IAM negative-logic evaluation**: `NotAction` / `NotResource` statements are
  evaluated with real policy semantics instead of silently skipped
- **Secret taint tracking**: user data, tags, outputs, variable defaults; values redacted in all output
- **Quality gates** (`quality-gate`): precision/recall/coverage/perf checks that block releases
- **Safe remediation** (`fix`): dry-run default, minimal diffs, re-parse validation; IAM and security groups never auto-patched without `--force`; attack-path findings get ordered SOC steps (contain → audit → recover → verify)
- **Suppressions & baselines**: `# aegis:ignore=RULE-ID`, stable baseline files for CI, expiring waivers (`--waiver-reason/--waiver-owner/--waiver-expires`)
- **YAML custom rules**: user-defined checks without writing Go (`--custom-rules`)
- **SARIF / JSON / text / HTML** output; SARIF chunking for GitHub code scanning (`--sarif-chunk-size`, `--sarif-out-dir`), stable fingerprints and compliance tags per result, plus CBOM output (`--cbom`) for post-quantum migration inventory
- **SIEM/SOAR webhook** (`--webhook`): POST the JSON report to an HTTPS endpoint after a scan; see [docs/WEBHOOK.md](docs/WEBHOOK.md)
- **SBOM generation** (`--sbom spdx-json|cyclonedx-json`): SPDX 2.3 /
  CycloneDX 1.6 dependency inventory of the scanned project
  (providers, modules, base images) with SPDX license identifiers
  for known components, unknown stays blank; see
  [docs/SBOM.md](docs/SBOM.md)
- **CBOM generation** (`--cbom`): cryptographic bill of materials,
  algorithms, keys, certificates and TLS classified by quantum risk,
  secret material redacted
- **FOSSA upload** (`--fossa`): push the CycloneDX SBOM to FOSSA for
  license and vulnerability analysis; token via `FOSSA_API_KEY`,
  dry-run preview included; see
  [docs/integrations/fossa.md](docs/integrations/fossa.md)
- **HTTP API** (`serve`): `POST /v1/scan`, `GET /v1/health`, loopback by
  default, Bearer-token auth for non-loopback binds
- **Compliance posture** (`--compliance`): per-control pass/fail for one
  framework or `all` (11 frameworks), plus a standalone HTML attestation
  report with `--format=html`
- **Completeness auditing**: skipped, oversize and unreadable files are reported, never silently dropped
- **Project config**: `aegis.yaml` with severity overrides and excluded
  rules; `--exclude` globs, `--strict` parse-failure mode, `--timeout` and
  `--max-file-size` (10 MB default) guards

## What's next

- **R9 false positive evaluation**: concept-level adjudication and
  hygiene-complete traps on a fresh corpus, predeclared after the
  honest R8 criterion fail. No tuning on R8.
- **Closing the last gaps**: the 17 findings Aegis still misses on R7, led
  by hard-coded secrets in Bicep parameter files and public RDS snapshots.
- **ARM & Bicep depth**: the two formats where Checkov still leads, now the
  focus of the next rule batch.

## Docs

- [Evaluation record](docs/audit/32_FINAL_EVAL_R7_REPORT.md): R7 blind eval (v2.4.0) · [R6 blind eval](docs/audit/28_FINAL_EVAL_R6_REPORT.md) · [final state (v2.1.0 closeout, historical)](docs/audit/26_AEGIS_FINAL_STATE.md)
- [Changelog](CHANGELOG.md): what changed in every release
- [Coverage matrix](docs/COVERAGE_MATRIX.md): per-service rule inventory
- [Architecture](docs/ARCHITECTURE.md) · [CI integration](docs/CI_INTEGRATION.md) · [Baselines](docs/BASELINES.md)
- [Compliance & waivers](docs/compliance.md): framework mappings, posture reporting, HTML attestation, expiring waivers
- [SIEM/SOAR webhook](docs/WEBHOOK.md): push scan results to an HTTPS endpoint after a scan
- [SBOM generation](docs/SBOM.md): SPDX 2.3 / CycloneDX 1.6 dependency inventory of the scanned project
- [FOSSA integration](docs/integrations/fossa.md): upload the CycloneDX SBOM to FOSSA after a scan
- [Attack paths](docs/PHASE3_ATTACK_PATHS.md) · [Production hardening](docs/PHASE4_PRODUCTION.md)
- [Final verdict](docs/FINAL_VERDICT.md): the honest comparison
- [Checkov comparison](docs/CHECKOV_COMPARISON.md): head-to-head detail
- Release notes: [v2.7.1](https://github.com/segfaultshade/aegis-engine/releases/tag/v2.7.1) · [v2.7.0](https://github.com/segfaultshade/aegis-engine/releases/tag/v2.7.0) · [v2.6.0](https://github.com/segfaultshade/aegis-engine/releases/tag/v2.6.0) · [v2.5.2](https://github.com/segfaultshade/aegis-engine/releases/tag/v2.5.2) · [v2.4.0](https://github.com/segfaultshade/aegis-engine/releases/tag/v2.4.0) · [v2.0.0](docs/audit/16_RELEASE_NOTES_v2.0.0.md) · [v1.0.0](docs/RELEASE_NOTES_v1.0.0.md)

## Project layout

```
cmd/aegis/            CLI (scan, fix, serve, quality-gate, doctor)
internal/rules/       rule packs: aws, azure, gcp, alibaba, oci, k8s,
                      docker, compose, supplychain, terraform, pqc, custom
internal/adapter/     format adapters: terraform, cloudformation, k8s,
                      dockerfile, compose, bicep, arm, pulumi
internal/attackpath/  kill-chain builder with uncertainty handling
internal/qualitygate/ release-blocking precision/recall/perf gates
internal/remediation/ safe auto-fix with IAM/networking blocklist
internal/graph/       resource relationship graph
internal/report/      text / JSON / SARIF / HTML renderers (secrets redacted)
internal/webhook/     SIEM/SOAR webhook delivery (HTTPS, Bearer, bounded retry)
internal/sbom/        SBOM generation with license catalog (SPDX 2.3 / CycloneDX 1.6)
internal/fossa/       FOSSA SBOM import upload (signed URL, Bearer token)
benchmark/            held-out corpus generator + raw results
docs/                 coverage matrix, validation, release notes
examples/             sample projects and workflows
```

<p align="center">
  <sub>Built with Go 1.27 · Deterministic by design · Every claim in this README is measured: see <a href="docs/audit/32_FINAL_EVAL_R7_REPORT.md">the audit record</a>.</sub>
</p>
