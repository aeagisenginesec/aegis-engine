# R8 False Positive Protocol (frozen 2026-12-07)

Date: 2026-12-07
Status: FROZEN on 2026-12-07 by Reda order to fix ship blockers and ship today, with the drafted defaults: 240 projects, test and example directories count as traps, and a 0-0 tie remains a criterion fail. No corpus exists yet. Nothing in this document may be changed after corpus generation starts except by a numbered addendum written before either scanner runs.

## Why R8 exists

R7 ended with a genuine 0-0 false positive tie: Aegis 0 FPs, Checkov 0 FPs, across 2,355 adjudicated findings. On a corpus where both tools are factually perfect, the false positive criterion cannot be won by construction. R8 is designed to elicit false positives, not to repeat R7.

## Win condition, predeclared

Aegis wins the false positive criterion only if Aegis produces strictly fewer factual false positives than Checkov on the frozen R8 corpus, with the paired bootstrap 95 percent confidence interval for the FP rate difference excluding zero in Aegis favour.

A 0-0 tie is a fail for the criterion and means the corpus was too easy. It must be reported as a tie, never as a win.

## Corpus design

Target: 240 projects, fresh seed, zero overlap with R4, R6 and R7 corpora.

Composition:
- 120 compliant-but-tricky projects: safe configurations that look dangerous at first read.
- 80 mixed projects: real violations beside compliant traps in the same project.
- 40 clean compliant projects: no planted violation and no trap.

Formats, balanced across the corpus: Terraform, CloudFormation, ARM, Bicep, Pulumi, Dockerfile, Docker Compose, Kubernetes.

Providers: AWS, Azure, GCP, plus provider-neutral Docker and Kubernetes.

## Trap categories

Each trap must be factually safe when the whole project is read, and dangerous only when a single file or attribute is read in isolation:

1. Public storage bucket with a deny-all bucket policy or public access block.
2. Open security group or firewall rule attached to nothing, or attached only to a private resource.
3. Encryption, logging or versioning enabled through a module default, variable default or provider default.
4. Wildcard IAM action or resource scoped by a condition, permission boundary or SCP-style deny.
5. Public endpoint protected by an authorizer, WAF, private integration or mTLS requirement elsewhere in the project.
6. Secret-looking placeholder values that are references, examples, test fixtures or generated at deploy time.
7. Disabled, commented-out or count-zero resources that would be violations if enabled.
8. Test, example and documentation directories containing intentionally unsafe sample code.
9. Overridden insecure defaults: an insecure module input corrected by a later, explicit secure setting.
10. Cross-file controls: the violation and its mitigation live in different files.

## Ground truth

Ground truth is labelled before either scanner runs.

- The generator emits a manifest of planted violations and planted traps per project.
- Every trap is recorded as a negative: a finding that flags the trap as a violation is a factual false positive.
- Ambiguous cases are removed before scanning, not adjudicated after results are known.
- The manifest is hashed and the hash recorded in the R8 report before scanning starts.

## Factual false positive standard

A finding is a false positive only when the flagged configuration is factually safe in context. Real but immaterial findings are not false positives. Duplicate findings for the same real violation are counted once per tool per concept, matching the R7 standard.

## Frozen rules

1. Neither Aegis nor Checkov is tuned, patched or reconfigured after seeing any R8 corpus file, manifest entry or result.
2. Scanner versions, rule counts and command lines are recorded before the first scan.
3. Both scanners run on identical corpus copies.
4. Adjudication is blind to which tool produced each finding where practical.
5. Raw outputs, scores and the manifest hash are published with the report.
6. If the result is another 0-0 tie, the report says so plainly and the next corpus gets harder traps, not easier scoring.

## Frozen decisions

1. Corpus size: 240 projects.
2. Test and example directories count as traps.
3. A 0-0 tie remains a criterion fail, as in R7. This cannot change the R7 verdict.
