# R8 False Positive Evaluation Report (2026-12-07)

## Verdict: criterion FAIL, honestly reported

Aegis did not beat Checkov on false positives under the frozen R8
protocol plus Addendum 1. No tuning was done on the R8 corpus.

## Setup

- 240 projects, r8001 to r8240, 30 per format across Terraform,
  CloudFormation, ARM, Bicep, Pulumi, Dockerfile, Compose, Kubernetes.
  120 compliant-but-tricky, 80 mixed, 40 clean, 320 trap
  opportunities, 80 planted violations, seed 20261207.
- Manifest hash 4f18846928ac1d4ad802acc83b2b5e18c9ea70ac38dcec1d5c9418c6d161ec49,
  corpus tree hash 4cd7e608cc8df996b683f7106b3ff3c3aa840eed6835fa461ae7aa4438ab99b1,
  recorded in raw/final-eval-r8/RUNLOG.md before the first scan.
- Aegis 2.6.0 release candidate, 1,155 rules, binary SHA-256
  c084263e264c4074397ffb8170e80a4ab9bd0d789f26cb3dbc564803c8aa6eef,
  frozen before generation. Engine left-issue fixes landed first.
- Checkov 3.3.26, same wrapper as R7.
- Commands: `aegis scan <dir> --format=json`,
  `checkov -d <dir> -o json --quiet`, identical project copies.
- Trap standard (Addendum 1, written before generation): a finding on
  a planted trap is an FP if the effective risk asserted is negated by
  a control in the same project. This differs from R7 LABEL-NOISE, so
  R8 FP counts are not comparable to R7.

## Primary result, automated deduplicated scoring

| Tool | TP | FP | FP rate | FP per trap |
|---|---|---|---|---|
| Aegis | 367 | 1,850 | 0.834 | 5.78 |
| Checkov | 250 | 967 | 0.795 | 3.02 |

Paired cluster bootstrap by project, B = 10,000, seed 20261207:
FP rate difference (Checkov minus Aegis) 95 percent CI
[-0.100, 0.018], includes zero and the point estimate favours
Checkov. Win condition required Aegis strictly fewer FPs and CI
excluding zero in Aegis favour. Neither holds. Criterion fail.

## Why the counts are so large, adjudication note

Both tools fire large numbers of absence and hygiene findings on
intentionally minimal trap and clean resources: missing logging,
replication, lifecycle, image digest, probes, and similar. Under the
Addendum those factually real, unmitigated absences are LABEL-NOISE,
not trap FPs, but the automated locator scoring counted every finding
in tricky and clean projects, and every finding on a trap locator, as
FP. That inflates both tools, and inflates Aegis more because Aegis
has broader absence-rule coverage, notably Bicep and ARM storage,
where Aegis recorded 826 and 264 deduplicated findings against
Checkov 146 and 75, and because Checkov has no Pulumi or Compose
misconfiguration findings at all in this corpus, 0 against Aegis 200
and 33, which mechanically lowers Checkov FP exposure.

Even restricting to trap-locator findings only, Aegis 1,265 against
Checkov 784, the verdict does not change. A concept-level adjudication
that separates trap-risk assertions from unrelated absence findings
would lower both counts, but it was not predeclared at that
granularity, so it is not used to claim a win. It is the main design
lesson for R9: predeclare concept-level adjudication, and build trap
and clean resources to full hygiene baseline so absence rules stay
quiet, as R7 did.

## Per-format deduplicated findings

Aegis: Terraform 325, CloudFormation 199, ARM 264, Bicep 826,
Pulumi 200, Dockerfile 263, Compose 33, Kubernetes 325.
Checkov: Terraform 330, CloudFormation 69, ARM 75, Bicep 146,
Pulumi 0, Dockerfile 62, Compose 0, Kubernetes 606.

## What this does and does not change

R7 remains the blind recall and F1 result: Aegis F1 0.925, Checkov
0.530, FP tied 0-0, criterion fail on the tie. R8 was designed to
break that tie on traps and did not: under its own predeclared
standard Aegis produced more trap-project findings than Checkov.
The honest claim today is higher recall and coverage with more
findings to triage, not a lower false positive rate. Any future FP
claim needs R9 with concept-level adjudication predeclared and
hygiene-complete trap resources, generated fresh, with no tuning on
R8.

Raw artifacts: docs/audit/raw/final-eval-r8/ (generator, sweep and
scoring script, sealed manifest, scores, RUNLOG). Corpus and scanner
output follow the R7 convention and are not committed.
