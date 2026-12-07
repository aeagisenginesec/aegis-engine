# FOSSA integration

Aegis can upload its CycloneDX 1.6 SBOM to [FOSSA](https://fossa.com)
after a scan, using the FOSSA SBOM import API. FOSSA then runs license
compliance and vulnerability analysis on the imported components in
your FOSSA project. Aegis itself stays the scanner: findings, exit
codes, and the local report are unchanged by the upload.

## How it works

1. Aegis scans the target and writes the local report first.
2. Aegis renders the dependency inventory as CycloneDX 1.6 JSON in
   memory (the same document `--sbom cyclonedx-json` writes to a
   file). Container image components carry a package URL (purl);
   Terraform providers and modules carry registry external
   references, because the purl spec has no Terraform type.
3. Aegis calls the FOSSA SBOM import API in three steps:
   - `GET /api/components/signed_url` with `packageSpec`, `revision`,
     and `fileType=sbom`, authenticated with your API token. FOSSA
     returns a signed upload URL valid for 5 minutes.
   - `PUT` the SBOM bytes to the signed URL (no token on this step;
     the signature is the credential).
   - `POST /api/components/build?fileType=sbom` to queue the import
     for analysis. HTTP 201 means queued.

Reference: <https://docs.fossa.com/docs/sbom/importing-sboms>.
FOSSA accepts CycloneDX JSON 1.2 to 1.6 for SBOM import.

## Setup

1. In FOSSA, open your account or organization settings and create
   an API token. A **push-only token** is sufficient for uploads and
   is the recommended choice for CI: it can push analysis data but
   cannot read your FOSSA data back. A full-access token also works,
   but grants more than this integration needs.
2. Export the token as an environment variable. Aegis reads it from
   `FOSSA_API_KEY` only. There is deliberately no flag for the token,
   so it cannot land in shell history, process lists, or CI logs via
   a command line.

```bash
export FOSSA_API_KEY="<your fossa token>"
```

## Usage

```bash
# Upload with defaults: project = base name of the target directory,
# revision = aegis-<version>-<UTC timestamp>
./aegis scan ./my-infra --fossa

# Explicit project and revision (recommended in CI, so each upload
# maps to a commit)
./aegis scan ./my-infra --fossa \
  --fossa-project my-infra \
  --fossa-revision "$GITHUB_SHA"

# Preview without any network call and without a token
./aegis scan ./my-infra --fossa --fossa-dry-run

# Fail the job (exit 2) if the upload fails, instead of warning
./aegis scan ./my-infra --fossa --fossa-fail-on-error
```

Flags:

| Flag | Meaning |
| --- | --- |
| `--fossa` | Upload the CycloneDX SBOM to FOSSA after the scan |
| `--fossa-project` | FOSSA project name (packageSpec). Default: base name of the scan target |
| `--fossa-revision` | Revision identifier, for example a git SHA or tag. Default: `aegis-<version>-<UTC timestamp>` |
| `--fossa-endpoint` | FOSSA API base URL. Default: `https://app.fossa.com`. HTTPS required |
| `--fossa-dry-run` | Print what would be uploaded; no network, no token needed |
| `--fossa-fail-on-error` | Exit 2 when the upload fails. Default: warn on stderr, exit code reflects findings only |

The `--fossa-*` options require `--fossa`; using one without it is a
usage error (exit 2). A missing `FOSSA_API_KEY` (outside dry-run)
also fails fast with exit 2, before scanning.

## GitHub Actions example

Store the token as a repository or organization secret named
`FOSSA_API_KEY`, then:

```yaml
name: aegis-fossa
on: [push]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build Aegis
        run: go build -o aegis ./cmd/aegis
      - name: Scan and upload SBOM to FOSSA
        env:
          FOSSA_API_KEY: ${{ secrets.FOSSA_API_KEY }}
        run: |
          ./aegis scan . --fossa \
            --fossa-project "${{ github.repository }}" \
            --fossa-revision "${{ github.sha }}"
```

## Notes and limits, honestly

- **SBOM import is a FOSSA plan feature.** Whether your FOSSA plan
  includes SBOM import, and any limits on imported projects or
  revisions, depend on your FOSSA subscription. If the API returns
  404 or 403, check the plan and the token permissions first.
- **The SBOM covers direct references only.** Terraform
  `required_providers`, Terraform module sources, Dockerfile base
  images, and Compose service images. No transitive resolution, no
  lock-file versions, no registry lookups (see `docs/SBOM.md`).
  FOSSA analysis quality is bounded by that inventory.
- **Component matching is FOSSA-side.** Components with a purl
  (container images) match best. Terraform components have no purl
  type in the spec, so FOSSA may list them as unmatched or custom
  components depending on its import rules.
- **Upload success means queued, not analyzed.** Aegis reports the
  import as queued on HTTP 201. Analysis results live in FOSSA;
  Aegis does not poll for them and does not gate the scan exit code
  on FOSSA findings.
- **Token safety.** The token and the short-lived signed URL are
  never printed, logged, or included in error messages. Authenticated
  calls never follow a redirect to a different host.
