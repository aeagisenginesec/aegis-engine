# PQC checks shipped 2026-12-07

Implemented in `internal/rules/pqc/`, pack name `pqc`, IDs AEGIS-PQC-001 to 007.
Rule count moves from 1,148 to 1,155.

| ID | Check | Severity | Evidence |
|---|---|---|---|
| AEGIS-PQC-001 | Internet-facing TLS endpoint names no hybrid ML-KEM policy | Medium | Listener protocol plus load balancer internal flag join, ssl_policy name |
| AEGIS-PQC-002 | TLS policy caps negotiation at TLS 1.2 | High, Medium when internal | Ceiling policy names only, floor policies never fire |
| AEGIS-PQC-003 | Certificate uses a classical key algorithm | Medium | aws_acm_certificate key_algorithm, cert-manager spec.privateKey.algorithm |
| AEGIS-PQC-004 | KMS key uses a classical asymmetric algorithm | Medium | customer_master_key_spec or key_spec RSA, ECC, SM2; absent spec is symmetric and silent |
| AEGIS-PQC-005 | SSH pinned to classical cryptography | Medium | Explicit KexAlgorithms without hybrid group, or RSA/ECDSA aws_key_pair |
| AEGIS-PQC-006 | VPN tunnel uses classical DH groups | Medium | Explicit tunnel DH group lists |
| AEGIS-PQC-007 | Signing profile uses a classical signature algorithm | Low | aws_signer_signing_profile platform_id |

Honesty rules: severities are never critical, unresolved attributes never
fire, and wording is inventory and migration planning. IaC cannot prove a
provider does not negotiate a hybrid group server-side.

Compliance: mapped to NIST-PQC (IR 8547 categories) plus NIST-800-53 anchors
SC-8, SC-12, SC-13, SI-7. No CIS mapping: CIS has no PQC control, and fake
mappings are banned.

Deferred, with reasons:
- PQC-008 hardcoded algorithm strings with no central policy variable: the IR
  does not retain variable provenance, so the second half is unprovable and
  free-text scanning would false-positive on descriptions and tags.
- PQC-009 data store under classical wrapping key: RDS, S3 and EBS require
  symmetric KMS keys, so the premise is not deployable IaC.
- PQC-010 CBOM output: a report feature, not a rule. Future work is a
  --cbom flag mirroring --sbom, reusing the signal extraction above.

Known limits: CloudFormation and Pulumi adapters do not map VPN connection,
Signer profile, or API Gateway domain name types yet, so PQC-002 (API
Gateway), PQC-006 and PQC-007 are Terraform and plan only. Unknown
ssl_policy values stay silent under the house contract.
