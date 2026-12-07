# R8 False Positive Protocol Addendum 1 (written 2026-12-07, before corpus generation)

This addendum is written before any R8 corpus file exists, as the frozen
protocol permits. It resolves the trap standard ambiguity identified in
review, and records the exact execution parameters.

## Trap false positive standard

A finding on a planted trap is a false positive if the effective risk
the finding asserts is negated by a control present in the same project,
even where the literal attribute the rule keys on is present. Examples:
a public ACL negated by a public access block, an open security group
attached to nothing, a wildcard scoped by a condition, unsafe sample
code under tests, examples or docs directories, a disabled or
count-zero resource, a secret-looking placeholder that is a reference
or example value.

This standard differs from R7, where real but immaterial findings were
LABEL-NOISE. R8 FP counts are therefore not directly comparable to R7
FP counts. The R7 verdict is unchanged.

## Execution parameters, frozen before generation

- Seed: 20261207.
- Corpus: 240 projects, IDs r8001 to r8240, 30 per format across
  Terraform, CloudFormation, ARM, Bicep, Pulumi, Dockerfile, Compose,
  Kubernetes. Per format: 15 compliant-but-tricky, 10 mixed, 5 clean.
  Totals: 120 tricky, 80 mixed, 40 clean.
- Tricky projects carry 2 planted traps and no planted violation.
  Mixed projects carry 1 planted trap and 1 planted violation.
  Clean projects carry neither. Trap opportunities: 320.
- Trap categories rotate 1 to 10 across trap slots, with format-native
  analogues where a category has no literal form in a format. Category
  10, cross-file control, is recorded as a placement flag on traps
  whose mitigation lives in a different file.
- Ground truth: sealed manifest outside the scanned tree, canonical
  JSON, SHA-256 recorded in RUNLOG.md before the first scan, with the
  corpus tree hash, generator hash, Aegis binary hash and rule count,
  Checkov version and wrapper hash, and both command lines.
- Aegis command: `aegis scan <project-dir> --format=json`
- Checkov command: `checkov -d <project-dir> -o json --quiet`
  (Checkov 3.3.26, wrapper hash recorded in RUNLOG.md).
- No tuning, patching or reconfiguring either scanner after corpus
  generation starts. Engine fixes for the left-issues mission landed
  before generation; the binary is frozen and hashed before generation.
- Scoring: deduplicated findings per tool, per project, per rule or
  check, per resource locator. A deduplicated finding matching a
  planted trap locator is an FP. A deduplicated finding matching a
  planted violation locator is a TP. Findings in tricky or clean
  projects are FPs under the trap standard unless adjudication shows
  a factually real, unmitigated condition, which is reported as
  LABEL-NOISE with justification. Unmatched findings in mixed
  projects are adjudicated the same way.
- Primary metric: FP rate = FP / (TP + FP), paired cluster bootstrap
  by project, B = 10000, seed 20261207, for the FP rate difference
  (Checkov minus Aegis). Win only if Aegis FP count is strictly lower
  and the 95 percent CI excludes zero in Aegis favour. A 0-0 tie is a
  criterion fail.
- Secondary metrics, context only: FP per trap opportunity, FP per
  100 projects, per-format and per-category breakdowns, and a
  coverage-adjusted view over the 180 shared-format projects
  (excluding Pulumi and Compose, where Checkov has no
  misconfiguration checks).
- Hygiene findings: all findings count in the primary metric. No
  hygiene exclusion, so neither tool gets a scoring carve-out.
