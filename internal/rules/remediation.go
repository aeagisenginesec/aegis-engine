// Package rules — remediation guidance and documentation links.
//
// RemediationFor maps rule IDs to concrete fix steps (Terraform snippets)
// and documentation URLs. EnrichRemediation attaches them to findings at
// report time, mirroring EnrichCompliance. Rules never set these directly.
//
// Coverage: detailed entries for all Critical rules and the highest-impact
// High rules. Everything else falls back to category-aware templates derived
// from the rule title, so no finding ever ships without guidance.
package rules

import (
	"strings"
	"sync"

	"aegis/internal/ir"
)

// remediationEntry holds fix steps and doc links for one rule.
type remediationEntry struct {
	fix  string
	refs []string
}

// RemediationFor returns the fix steps and documentation URLs for a rule.
// Falls back to a category-aware template when no detailed entry exists.
func RemediationFor(ruleID string) (string, []string) {
	if e, ok := remediationDB[ruleID]; ok {
		return e.fix, e.refs
	}
	return fallbackRemediation(ruleID)
}

// EnrichRemediation attaches remediation guidance and doc links to each finding.
func EnrichRemediation(findings []ir.Finding) []ir.Finding {
	for i := range findings {
		fix, refs := RemediationFor(findings[i].RuleID)
		findings[i].Remediation = fix
		findings[i].References = refs
	}
	return findings
}

// fallbackRemediation generates category-aware guidance from the rule ID
// prefix and title keywords. Never returns empty. The guidance is
// cloud-aware: the category templates are selected by the rule-ID prefix
// so an Azure/GCP/Kubernetes finding never ships AWS-specific fix steps
// (Secrets Manager, CloudTrail, `aws ec2 describe-security-groups`).
func fallbackRemediation(ruleID string) (string, []string) {
	t := strings.ToLower(ruleTitle(ruleID))
	switch fallbackCloud(ruleID) {
	case "azure":
		return fallbackAzure(t)
	case "gcp":
		return fallbackGCP(t)
	case "k8s":
		return fallbackK8s(t)
	case "container":
		return fallbackContainer(t)
	case "neutral":
		return fallbackNeutral(t)
	default:
		return fallbackAWS(t)
	}
}

// fallbackCloud maps a rule ID to the cloud its fallback guidance must
// target. Unknown prefixes fall back to neutral, never AWS-specific.
func fallbackCloud(ruleID string) string {
	switch {
	case strings.HasPrefix(ruleID, "AEGIS-AZURE-"):
		return "azure"
	case strings.HasPrefix(ruleID, "AEGIS-GCP-"):
		return "gcp"
	case strings.HasPrefix(ruleID, "AEGIS-K8S-"):
		return "k8s"
	case strings.HasPrefix(ruleID, "AEGIS-DOCKER-") || strings.HasPrefix(ruleID, "AEGIS-COMPOSE-"):
		return "container"
	case strings.HasPrefix(ruleID, "AEGIS-AWS-"):
		return "aws"
	default:
		return "neutral"
	}
}

// fallbackAWS is the original category-aware AWS guidance (unchanged).
func fallbackAWS(t string) (string, []string) {
	switch {
	case containsAny(t, []string{"encrypt", "kms", "sse"}):
		return "Enable encryption at rest. For AWS-managed keys add the service's " +
				"encryption block (e.g. `storage_encrypted = true` for RDS, " +
				"`server_side_encryption_configuration` for S3). For regulated data use " +
				"a customer-managed KMS key via `kms_key_id` and enable key rotation.",
			[]string{"https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html"}
	case containsAny(t, []string{"public", "open to the world", "0.0.0.0", "internet-facing", "exposure"}):
		return "Remove public exposure. Restrict ingress to known CIDR ranges, move the " +
				"resource into private subnets, and front it with a load balancer or API " +
				"gateway if external access is required. Verify with `aws ec2 describe-security-groups`.",
			[]string{"https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html"}
	case containsAny(t, []string{"iam", "policy", "privilege", "assume", "role"}):
		return "Apply least privilege. Replace wildcard (`*`) actions and resources with the " +
				"minimum scoped ARNs the workload needs. Split policy authoring from attachment. " +
				"Use IAM Access Analyzer to generate scoped policies from CloudTrail history.",
			[]string{"https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html"}
	case containsAny(t, []string{"log", "trail", "audit", "monitor", "alarm", "metric"}):
		return "Enable audit logging. Turn on CloudTrail (multi-region, log file validation, " +
				"KMS-encrypted bucket), VPC flow logs, and service access logs. Ship logs to a " +
				"dedicated, MFA-delete-protected bucket in a security account.",
			[]string{"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html"}
	case containsAny(t, []string{"secret", "password", "credential", "token", "hardcoded"}):
		return "Remove the hardcoded secret immediately and rotate it. Store secrets in AWS " +
				"Secrets Manager or SSM Parameter Store (SecureString) and reference them via " +
				"data sources. Never commit secrets to version control — scan history with " +
				"gitleaks if the value was ever committed.",
			[]string{"https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html"}
	case containsAny(t, []string{"tls", "ssl", "https", "http", "plaintext"}):
		return "Enforce TLS 1.2+. Replace HTTP listeners with HTTPS, set a modern TLS policy " +
				"(e.g. `ELBSecurityPolicy-TLS13-1-2-2021-06`), and redirect HTTP→HTTPS. " +
				"Disable weak ciphers and old protocol versions everywhere.",
			[]string{"https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-security-policy-table.html"}
	case containsAny(t, []string{"versioning", "backup", "retention", "pitr", "snapshot"}):
		return "Enable data protection. Turn on versioning / point-in-time recovery / automated " +
				"backups with a retention period ≥ 7 days (30+ for production). Test restores " +
				"regularly — untested backups are not backups.",
			[]string{"https://docs.aws.amazon.com/aws-backup/latest/devguide/whatisbackup.html"}
	case containsAny(t, []string{"deletion protection", "termination protection", "force_destroy"}):
		return "Enable deletion protection to prevent accidental destruction:\n" +
				"resource \"aws_db_instance\" \"this\" {\n" +
				"  deletion_protection = true\n" +
				"}\n" +
				"For S3, remove `force_destroy = true`. For EC2, set " +
				"`disable_api_termination = true`.",
			[]string{"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_DeleteInstance.html"}
	case containsAny(t, []string{"multi-az", "multi_az", "availability zone"}):
		return "Enable Multi-AZ for high availability and automatic failover:\n" +
				"resource \"aws_db_instance\" \"this\" {\n" +
				"  multi_az = true\n" +
				"}",
			[]string{"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZ.html"}
	case containsAny(t, []string{"waf"}):
		return "Attach a WAFv2 Web ACL with managed rule groups (AWSManagedRulesCommonRuleSet,\n" +
				"AWSManagedRulesKnownBadInputsRuleSet) to the load balancer / API / distribution.\n" +
				"Set the default action to block and monitor via CloudWatch metrics.",
			[]string{"https://docs.aws.amazon.com/waf/latest/developerguide/waf-chapter.html"}
	case containsAny(t, []string{"rotation"}):
		return "Enable automatic rotation. For KMS: `enable_key_rotation = true`. For secrets:\n" +
				"configure Secrets Manager rotation with a Lambda function on a 30-day schedule.\n" +
				"For IAM keys: rotate every 90 days and prefer short-lived credentials.",
			[]string{"https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html"}
	case containsAny(t, []string{"mfa", "root"}):
		return "Enable MFA on the account and restrict root usage. Create individual IAM users " +
				"or federate via SSO, attach least-privilege policies, and never use root for " +
				"daily operations.",
			[]string{"https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html"}
	default:
		return "Review the flagged configuration against AWS security best practices and the " +
				"CIS AWS Foundations Benchmark. Apply the control the rule describes, preferring " +
				"restrictive defaults, encryption, and audit logging. Validate with `aegis scan` " +
				"after the change.",
			[]string{"https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards.html"}
	}
}

// fallbackAzure is the category-aware guidance for Azure rules.
func fallbackAzure(t string) (string, []string) {
	switch {
	case containsAny(t, []string{"encrypt", "kms", "sse"}):
		return "Enable encryption at rest. For storage accounts set " +
				"`infrastructure_encryption_enabled = true` and use a customer-managed key " +
				"via `azurerm_key_vault_key`. For regulated data use a customer-managed " +
				"key in Key Vault with purge protection and key rotation.",
			[]string{"https://learn.microsoft.com/en-us/azure/security/fundamentals/encryption-atrest"}
	case containsAny(t, []string{"public", "open to the world", "0.0.0.0", "internet-facing", "exposure"}):
		return "Remove public exposure. Restrict ingress to known CIDR ranges, disable " +
				"public network access (`public_network_access_enabled = false`), and use " +
				"private endpoints / Private Link if external access is required. Verify " +
				"with `az network nsg rule list`.",
			[]string{"https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview"}
	case containsAny(t, []string{"iam", "policy", "privilege", "assume", "role"}):
		return "Apply least privilege. Replace wildcard permissions with the minimum " +
				"scoped Azure RBAC roles the workload needs. Use Entra ID groups, " +
				"managed identities, and Privileged Identity Management for privileged roles.",
			[]string{"https://learn.microsoft.com/en-us/azure/role-based-access-control/best-practices"}
	case containsAny(t, []string{"log", "trail", "audit", "monitor", "alarm", "metric"}):
		return "Enable audit logging. Turn on Azure Monitor diagnostic settings, the " +
				"Activity Log, and Defender for Cloud. Ship logs to a Log Analytics " +
				"workspace in a security subscription.",
			[]string{"https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/diagnostic-settings"}
	case containsAny(t, []string{"secret", "password", "credential", "token", "hardcoded"}):
		return "Remove the hardcoded secret immediately and rotate it. Store secrets in " +
				"Azure Key Vault and reference them via Key Vault references or managed " +
				"identities. Never commit secrets to version control — scan history with " +
				"gitleaks if the value was ever committed.",
			[]string{"https://learn.microsoft.com/en-us/azure/key-vault/general/overview"}
	case containsAny(t, []string{"tls", "ssl", "https", "http", "plaintext"}):
		return "Enforce TLS 1.2+. Set `min_tls_version = \"TLS1_2\"` / " +
				"`minimum_tls_version = \"1.2\"`, replace HTTP listeners with HTTPS, and " +
				"redirect HTTP→HTTPS. Disable weak ciphers and old protocol versions.",
			[]string{"https://learn.microsoft.com/en-us/azure/security/fundamentals/tls-best-practices"}
	case containsAny(t, []string{"versioning", "backup", "retention", "pitr", "snapshot"}):
		return "Enable data protection. Turn on versioning / point-in-time restore / " +
				"automated backups with a retention period ≥ 7 days (30+ for production). " +
				"Test restores regularly — untested backups are not backups.",
			[]string{"https://learn.microsoft.com/en-us/azure/backup/backup-overview"}
	case containsAny(t, []string{"deletion protection", "termination protection", "force_destroy"}):
		return "Enable deletion protection to prevent accidental destruction: set " +
				"`deletion_protection_enabled = true` where supported and enable soft " +
				"delete + purge protection on Key Vault and storage accounts.",
			[]string{"https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/lock-resources"}
	case containsAny(t, []string{"waf"}):
		return "Attach Azure WAF (Application Gateway WAF / Front Door WAF) with managed " +
				"rule sets. Set the default action to block and monitor via Azure Monitor.",
			[]string{"https://learn.microsoft.com/en-us/azure/web-application-firewall/overview"}
	case containsAny(t, []string{"rotation"}):
		return "Enable automatic rotation. For Key Vault: configure key/secret " +
				"auto-rotation. For credentials: rotate every 90 days and prefer " +
				"short-lived credentials / managed identities.",
			[]string{"https://learn.microsoft.com/en-us/azure/key-vault/secrets/tutorial-rotation"}
	case containsAny(t, []string{"mfa", "root"}):
		return "Enable MFA on the account and restrict privileged usage. Use Entra ID " +
				"Conditional Access + Privileged Identity Management; create individual " +
				"accounts and never use a global admin for daily operations.",
			[]string{"https://learn.microsoft.com/en-us/entra/identity/authentication/concept-mfa-howitworks"}
	default:
		return "Review the flagged configuration against Azure security best practices " +
				"and the CIS Microsoft Azure Foundations Benchmark. Apply the control the " +
				"rule describes, preferring restrictive defaults, encryption, and audit " +
				"logging. Validate with `aegis scan` after the change.",
			[]string{"https://learn.microsoft.com/en-us/security/benchmark/azure/"}
	}
}

// fallbackGCP is the category-aware guidance for GCP rules.
func fallbackGCP(t string) (string, []string) {
	switch {
	case containsAny(t, []string{"os login", "oslogin", "os-login"}):
		// Must precede the log/audit branch: "login" contains "log".
		return "Enable OS Login so SSH access is managed through IAM instead of " +
				"project metadata keys. Set it on the instance (or project-wide):\n" +
				"resource \"google_compute_instance\" \"this\" {\n" +
				"  # ...\n" +
				"  metadata = {\n" +
				"    enable-oslogin = \"TRUE\"\n" +
				"  }\n" +
				"}",
			[]string{"https://cloud.google.com/compute/docs/oslogin"}
	case containsAny(t, []string{"encrypt", "kms", "sse"}):
		return "Enable encryption at rest. Google-managed keys apply by default; for " +
				"regulated data use customer-managed keys (CMEK) via Cloud KMS with " +
				"key rotation.",
			[]string{"https://cloud.google.com/security/encryption/default-encryption"}
	case containsAny(t, []string{"public", "open to the world", "0.0.0.0", "internet-facing", "exposure"}):
		return "Remove public exposure. Restrict ingress to known CIDR ranges, disable " +
				"public IPs / public access, and use Private Service Connect / VPC " +
				"Service Controls if external access is required. Verify with " +
				"`gcloud compute firewall-rules list`.",
			[]string{"https://cloud.google.com/vpc/docs/firewalls"}
	case containsAny(t, []string{"iam", "policy", "privilege", "assume", "role"}):
		return "Apply least privilege. Replace broad roles with the minimum predefined " +
				"or custom IAM roles the workload needs. Use Workload Identity Federation " +
				"and service accounts with minimal scopes.",
			[]string{"https://cloud.google.com/iam/docs/using-iam-securely"}
	case containsAny(t, []string{"log", "trail", "audit", "monitor", "alarm", "metric"}):
		return "Enable audit logging. Turn on Cloud Audit Logs (Admin Activity + Data " +
				"Access), VPC flow logs, and Security Command Center. Ship logs to a " +
				"dedicated project with locked retention.",
			[]string{"https://cloud.google.com/logging/docs/audit"}
	case containsAny(t, []string{"secret", "password", "credential", "token", "hardcoded"}):
		return "Remove the hardcoded secret immediately and rotate it. Store secrets in " +
				"Secret Manager and reference them via Secret Manager versions. Never " +
				"commit secrets to version control — scan history with gitleaks if the " +
				"value was ever committed.",
			[]string{"https://cloud.google.com/secret-manager/docs/overview"}
	case containsAny(t, []string{"tls", "ssl", "https", "http", "plaintext"}):
		return "Enforce TLS 1.2+. Set `min_tls_version = \"TLS_1_2\"` / " +
				"`minimum_tls_version`, replace HTTP with HTTPS, and redirect HTTP→HTTPS.",
			[]string{"https://cloud.google.com/load-balancing/docs/ssl-policies-concepts"}
	case containsAny(t, []string{"versioning", "backup", "retention", "pitr", "snapshot"}):
		return "Enable data protection. Turn on versioning / point-in-time recovery / " +
				"automated backups with a retention period ≥ 7 days (30+ for production). " +
				"Test restores regularly — untested backups are not backups.",
			[]string{"https://cloud.google.com/backup-disaster-recovery/docs"}
	case containsAny(t, []string{"deletion protection", "termination protection", "force_destroy"}):
		return "Enable deletion protection to prevent accidental destruction. For Cloud SQL " +
				"and Compute instances set `deletion_protection = true`. For GCS buckets there " +
				"is no deletion_protection argument — instead remove `force_destroy = true` " +
				"(or omit it; the default is false) and consider a `retention_policy` or a " +
				"resource-manager lien for critical data.",
			[]string{"https://cloud.google.com/resource-manager/docs/creating-managing-liens"}
	case containsAny(t, []string{"waf"}):
		return "Attach Google Cloud Armor with managed protection / WAF rules to the " +
				"load balancer. Set the default action to deny and monitor via Cloud Logging.",
			[]string{"https://cloud.google.com/armor/docs"}
	case containsAny(t, []string{"rotation"}):
		return "Enable automatic rotation. For KMS: set `rotation_period`. For secrets: " +
				"configure Secret Manager rotation. Rotate credentials every 90 days and " +
				"prefer short-lived credentials.",
			[]string{"https://cloud.google.com/secret-manager/docs/rotation"}
	case containsAny(t, []string{"mfa", "root"}):
		return "Enable MFA (2SV) on the account and restrict privileged usage. Use IAM " +
				"and organization policies; never use the organization owner account for " +
				"daily operations.",
			[]string{"https://cloud.google.com/identity/docs/how-to-enable-2sv"}
	default:
		return "Review the flagged configuration against Google Cloud security best " +
				"practices and the CIS Google Cloud Foundations Benchmark. Apply the " +
				"control the rule describes, preferring restrictive defaults, encryption, " +
				"and audit logging. Validate with `aegis scan` after the change.",
			[]string{"https://cloud.google.com/security/best-practices"}
	}
}

// fallbackK8s is the category-aware guidance for Kubernetes rules.
func fallbackK8s(t string) (string, []string) {
	switch {
	case containsAny(t, []string{"encrypt", "kms", "sse"}):
		return "Enable encryption at rest. Encrypt Kubernetes Secrets at rest " +
				"(EncryptionConfiguration with a KMS provider) and use an external " +
				"secret manager (External Secrets Operator / Secrets Store CSI).",
			[]string{"https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/"}
	case containsAny(t, []string{"public", "open to the world", "0.0.0.0", "internet-facing", "exposure"}):
		return "Remove public exposure. Restrict Service/Ingress to known CIDRs, avoid " +
				"NodePort/LoadBalancer for internal workloads, and use NetworkPolicy to " +
				"deny by default.",
			[]string{"https://kubernetes.io/docs/concepts/services-networking/network-policies/"}
	case containsAny(t, []string{"iam", "policy", "privilege", "assume", "role"}):
		return "Apply least privilege. Bind minimal RBAC roles (no cluster-admin), scope " +
				"ServiceAccounts per workload, and enable audit logging.",
			[]string{"https://kubernetes.io/docs/reference/access-authn-authz/rbac/"}
	case containsAny(t, []string{"log", "trail", "audit", "monitor", "alarm", "metric"}):
		return "Enable audit logging. Turn on Kubernetes audit logs (audit policy) and " +
				"ship them to a SIEM; monitor with Falco / cloud audit logs.",
			[]string{"https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/"}
	case containsAny(t, []string{"secret", "password", "credential", "token", "hardcoded"}):
		return "Remove the hardcoded secret immediately and rotate it. Store secrets in " +
				"an external secrets manager (not plaintext in etcd); mount via Secrets " +
				"Store CSI / External Secrets Operator. Never commit secrets to version control.",
			[]string{"https://kubernetes.io/docs/concepts/configuration/secret/"}
	case containsAny(t, []string{"tls", "ssl", "https", "http", "plaintext"}):
		return "Enforce TLS 1.2+. Serve HTTPS via Ingress with cert-manager, set a TLS " +
				"1.2 minimum, and redirect HTTP→HTTPS.",
			[]string{"https://kubernetes.io/docs/concepts/services-networking/ingress/"}
	case containsAny(t, []string{"versioning", "backup", "retention", "pitr", "snapshot"}):
		return "Enable data protection. Back up etcd and PersistentVolumes (Velero) with " +
				"retention ≥ 7 days (30+ for production). Test restores regularly.",
			[]string{"https://velero.io/docs/"}
	case containsAny(t, []string{"deletion protection", "termination protection", "force_destroy"}):
		return "Protect critical workloads from accidental deletion: use " +
				"PodDisruptionBudgets, resource quotas, and admission policies " +
				"(OPA/Kyverno) to block destructive changes.",
			[]string{"https://kubernetes.io/docs/concepts/policy/"}
	case containsAny(t, []string{"waf"}):
		return "Front the service with a reverse proxy + WAF (ModSecurity via Ingress " +
				"annotation, or a cloud WAF in front of the cluster).",
			[]string{"https://kubernetes.io/docs/concepts/services-networking/ingress/"}
	case containsAny(t, []string{"rotation"}):
		return "Enable automatic rotation. Rotate ServiceAccount tokens, image pull " +
				"secrets, and TLS certificates (cert-manager auto-renewal). Prefer " +
				"short-lived bound tokens.",
			[]string{"https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"}
	case containsAny(t, []string{"mfa", "root"}):
		return "Require MFA / SSO for cluster access; never use the cluster-admin " +
				"kubeconfig for daily operations. Bind users to least-privilege RBAC.",
			[]string{"https://kubernetes.io/docs/reference/access-authn-authz/authentication/"}
	default:
		return "Review the flagged configuration against Kubernetes security best " +
				"practices and the CIS Kubernetes Benchmark. Apply the control the rule " +
				"describes, preferring restrictive defaults, encryption, and audit " +
				"logging. Validate with `aegis scan` after the change.",
			[]string{"https://kubernetes.io/docs/concepts/security/"}
	}
}

// fallbackContainer is the category-aware guidance for Docker/Compose rules.
func fallbackContainer(t string) (string, []string) {
	switch {
	case containsAny(t, []string{"encrypt", "kms", "sse"}):
		return "Enable encryption at rest for volumes and registries. Use encrypted " +
				"storage and a secret manager for sensitive data; never bake secrets " +
				"into images.",
			[]string{"https://docs.docker.com/engine/security/"}
	case containsAny(t, []string{"public", "open to the world", "0.0.0.0", "internet-facing", "exposure"}):
		return "Remove public exposure. Do not publish container ports to 0.0.0.0 " +
				"unless required; bind to localhost or specific interfaces and front " +
				"with a reverse proxy.",
			[]string{"https://docs.docker.com/engine/security/"}
	case containsAny(t, []string{"iam", "policy", "privilege", "assume", "role"}):
		return "Apply least privilege. Run containers as non-root, drop unneeded " +
				"capabilities, and scope registry / runtime permissions.",
			[]string{"https://docs.docker.com/engine/security/"}
	case containsAny(t, []string{"log", "trail", "audit", "monitor", "alarm", "metric"}):
		return "Enable audit logging. Use a logging driver (json-file with rotation, " +
				"or a remote driver) and ship container logs to a central store.",
			[]string{"https://docs.docker.com/engine/security/"}
	case containsAny(t, []string{"secret", "password", "credential", "token", "hardcoded"}):
		return "Remove the hardcoded secret immediately and rotate it. Use Docker " +
				"secrets / Compose secrets or a secrets manager; never bake secrets " +
				"into images or env files.",
			[]string{"https://docs.docker.com/engine/swarm/secrets/"}
	case containsAny(t, []string{"tls", "ssl", "https", "http", "plaintext"}):
		return "Enforce TLS 1.2+. Terminate TLS at a reverse proxy with a modern " +
				"config; redirect HTTP→HTTPS.",
			[]string{"https://docs.docker.com/engine/security/"}
	case containsAny(t, []string{"versioning", "backup", "retention", "pitr", "snapshot"}):
		return "Enable data protection. Back up named volumes regularly with retention " +
				"≥ 7 days (30+ for production). Test restores.",
			[]string{"https://docs.docker.com/storage/volumes/"}
	case containsAny(t, []string{"deletion protection", "termination protection", "force_destroy"}):
		return "Prevent accidental destruction: avoid `--rm` / `docker compose down -v` " +
				"on production data volumes; use explicit backups before destructive operations.",
			[]string{"https://docs.docker.com/storage/volumes/"}
	case containsAny(t, []string{"waf"}):
		return "Front the service with a reverse proxy + WAF (ModSecurity / cloud WAF) " +
				"and set the default action to block.",
			[]string{"https://docs.docker.com/engine/security/"}
	case containsAny(t, []string{"rotation"}):
		return "Rotate image pull secrets, registry credentials, and TLS certificates; " +
				"prefer short-lived credentials.",
			[]string{"https://docs.docker.com/engine/security/"}
	case containsAny(t, []string{"mfa", "root"}):
		return "Require MFA / SSO for registry and host access; never run containers " +
				"as root or use the root account for daily operations.",
			[]string{"https://docs.docker.com/engine/security/"}
	default:
		return "Review the flagged configuration against Docker and CIS Docker " +
				"Benchmark best practices. Apply the control the rule describes, " +
				"preferring restrictive defaults, least privilege, and audit logging. " +
				"Validate with `aegis scan` after the change.",
			[]string{"https://docs.docker.com/engine/security/"}
	}
}

// fallbackNeutral is the cloud-neutral guidance for Terraform-generic,
// Alibaba, OCI, supply-chain, and unknown-prefix rules: no cloud-specific
// service names, commands, or links.
func fallbackNeutral(t string) (string, []string) {
	cis := []string{"https://www.cisecurity.org/cis-benchmarks"}
	switch {
	case containsAny(t, []string{"encrypt", "kms", "sse"}):
		return "Enable encryption at rest. Add the service's encryption block and " +
			"prefer customer-managed keys with rotation.", cis
	case containsAny(t, []string{"public", "open to the world", "0.0.0.0", "internet-facing", "exposure"}):
		return "Remove public exposure. Restrict ingress to known CIDR ranges, move " +
			"the resource into private subnets, and front it with a load balancer " +
			"or API gateway if external access is required.", cis
	case containsAny(t, []string{"iam", "policy", "privilege", "assume", "role"}):
		return "Apply least privilege. Replace wildcard actions with the minimum " +
			"scoped permissions the workload needs.", cis
	case containsAny(t, []string{"log", "trail", "audit", "monitor", "alarm", "metric"}):
		return "Enable audit logging. Turn on the cloud provider's audit trail, flow " +
			"logs, and service access logs with locked retention.", cis
	case containsAny(t, []string{"secret", "password", "credential", "token", "hardcoded"}):
		return "Remove the hardcoded secret immediately and rotate it. Store secrets " +
			"in your cloud provider's secrets manager (Secrets Manager / Key Vault / " +
			"Secret Manager) and reference them via data sources. Never commit " +
			"secrets to version control — scan history with gitleaks if the value " +
			"was ever committed.", cis
	case containsAny(t, []string{"tls", "ssl", "https", "http", "plaintext"}):
		return "Enforce TLS 1.2+. Replace HTTP listeners with HTTPS, set a modern TLS " +
			"policy, and redirect HTTP→HTTPS. Disable weak ciphers and old protocol " +
			"versions.", cis
	case containsAny(t, []string{"versioning", "backup", "retention", "pitr", "snapshot"}):
		return "Enable data protection. Turn on versioning / point-in-time recovery / " +
			"automated backups with a retention period ≥ 7 days (30+ for production). " +
			"Test restores regularly — untested backups are not backups.", cis
	case containsAny(t, []string{"deletion protection", "termination protection", "force_destroy"}):
		return "Enable deletion protection to prevent accidental destruction " +
			"(`deletion_protection = true` / `disable_api_termination = true` / " +
			"remove `force_destroy`).", cis
	case containsAny(t, []string{"waf"}):
		return "Attach a WAF with managed rule groups to the load balancer / API / " +
			"distribution. Set the default action to block and monitor.", cis
	case containsAny(t, []string{"rotation"}):
		return "Enable automatic rotation for keys and secrets; rotate credentials " +
			"every 90 days and prefer short-lived credentials.", cis
	case containsAny(t, []string{"mfa", "root"}):
		return "Enable MFA on the account and restrict privileged/root usage. Use " +
			"individual accounts with least-privilege roles.", cis
	default:
		return "Review the flagged configuration against your cloud provider's " +
			"security best practices and the relevant CIS Benchmark. Apply the " +
			"control the rule describes, preferring restrictive defaults, " +
			"encryption, and audit logging. Validate with `aegis scan` after the " +
			"change.", cis
	}
}

// ruleTitle looks up a rule's title from the default registry for fallback text.
func ruleTitle(ruleID string) string {
	titleCacheOnce.Do(func() {
		titleCache = make(map[string]string, 600)
		for _, r := range DefaultRegistry().All() {
			titleCache[r.ID()] = r.Title()
		}
	})
	if t, ok := titleCache[ruleID]; ok {
		return t
	}
	return ""
}

var (
	titleCacheOnce sync.Once
	titleCache     map[string]string
)

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// remediationDB holds detailed fix steps for Critical rules and the
// highest-impact High rules. Keys are rule IDs.
var remediationDB = map[string]remediationEntry{
	"AEGIS-PQC-001": {
		fix:  "Record this endpoint in the cryptographic inventory. When the provider offers a hybrid ML-KEM TLS policy, adopt it and retest clients. Until then, prefer a TLS 1.3 policy and document the migration deadline (NIST deprecation after 2030).",
		refs: []string{"https://csrc.nist.gov/pubs/ir/8547/ipd"},
	},
	"AEGIS-PQC-002": {
		fix:  "Replace the TLS 1.2 ceiling policy with a TLS 1.3 capable policy, for example a TLS13-1-2 policy on load balancer listeners. TLS 1.3 is required for post-quantum hybrid key exchange.",
		refs: []string{"https://csrc.nist.gov/pubs/ir/8547/ipd"},
	},
	"AEGIS-PQC-003": {
		fix:  "Record the certificate key algorithm in the cryptographic inventory with owner and renewal path. Plan reissue under a post-quantum or hybrid signature scheme before the NIST 2030 deprecation deadline.",
		refs: []string{"https://csrc.nist.gov/pubs/ir/8547/ipd"},
	},
	"AEGIS-PQC-004": {
		fix:  "Record the asymmetric KMS key in the cryptographic inventory. Plan migration to a post-quantum key establishment scheme; asymmetric KMS keys cannot use automatic rotation, so plan explicit key replacement.",
		refs: []string{"https://csrc.nist.gov/pubs/ir/8547/ipd"},
	},
	"AEGIS-PQC-005": {
		fix:  "Remove classical-only KexAlgorithms pinning or add a hybrid group such as sntrup761x25519-sha512 or mlkem768x25519-sha256. Replace RSA or ECDSA authentication keys with Ed25519 or post-quantum ready keys.",
		refs: []string{"https://csrc.nist.gov/pubs/ir/8547/ipd"},
	},
	"AEGIS-PQC-006": {
		fix:  "Record the VPN tunnel DH groups in the cryptographic inventory. Prefer IKEv2 and adopt a post-quantum key exchange when the provider offers one for site-to-site VPN.",
		refs: []string{"https://csrc.nist.gov/pubs/ir/8547/ipd"},
	},
	"AEGIS-PQC-007": {
		fix:  "Record the signing profile algorithm in the cryptographic inventory and plan migration to a post-quantum signature scheme before the NIST 2030 deprecation deadline.",
		refs: []string{"https://csrc.nist.gov/pubs/ir/8547/ipd"},
	},
	// ------------------------------------------------------------------
	// CRITICAL
	// ------------------------------------------------------------------
	"AEGIS-AWS-003": {
		fix: "Remove the public principal from the bucket policy. Replace\n" +
			"`\"Principal\": \"*\"` with specific IAM ARNs, or delete the policy " +
			"statement entirely if public access was unintentional. Then enable all four\n" +
			"public-access-block settings:\n" +
			"resource \"aws_s3_bucket_public_access_block\" \"this\" {\n" +
			"  bucket                  = aws_s3_bucket.this.id\n" +
			"  block_public_acls       = true\n" +
			"  block_public_policy     = true\n" +
			"  ignore_public_acls      = true\n" +
			"  restrict_public_buckets = true\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
		},
	},
	"AEGIS-AWS-006": {
		fix: "Replace the wildcard policy with least-privilege statements. List only the\n" +
			"actions the workload needs on only the ARNs it touches:\n" +
			"policy = jsonencode({\n" +
			"  Version = \"2012-10-17\"\n" +
			"  Statement = [{\n" +
			"    Effect   = \"Allow\"\n" +
			"    Action   = [\"s3:GetObject\", \"s3:PutObject\"]\n" +
			"    Resource = [\"arn:aws:s3:::my-bucket/*\"]\n" +
			"  }]\n" +
			"})\n" +
			"Use IAM Access Analyzer policy generation from CloudTrail to derive the minimum set.",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
		},
	},
	"AEGIS-AWS-101": {
		fix: "Lock down the role trust policy. Replace the wildcard principal with the\n" +
			"specific IAM ARNs or federated providers allowed to assume the role, and add\n" +
			"a condition such as `aws:PrincipalOrgID` or `sts:ExternalId`:\n" +
			"assume_role_policy = jsonencode({\n" +
			"  Version = \"2012-10-17\"\n" +
			"  Statement = [{\n" +
			"    Effect    = \"Allow\"\n" +
			"    Principal = { AWS = \"arn:aws:iam::123456789012:role/DeployRole\" }\n" +
			"    Action    = \"sts:AssumeRole\"\n" +
			"    Condition = { StringEquals = { \"sts:ExternalId\" = \"unique-value\" } }\n" +
			"  }]\n" +
			"})",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_terms-and-concepts.html",
		},
	},
	"AEGIS-AWS-104": {
		fix: "Break the public S3 exfiltration path in this order:\n" +
			"1. CONTAIN (minutes): enable all four public-access-block settings on the bucket\n" +
			"(`block_public_acls`, `block_public_policy`, `ignore_public_acls`,\n" +
			"`restrict_public_buckets`), and delete the `Principal \"*\"` statement granting\n" +
			"`s3:GetObject` from the bucket policy named in the finding's path (or set the\n" +
			"bucket ACL to `private` if the grant came from an ACL).\n" +
			"2. AUDIT (same day): this is an active incident path — check CloudTrail for\n" +
			"`s3:GetObject` calls on this bucket and S3 access logs for anonymous reads, and\n" +
			"list what was read.\n" +
			"3. RECOVER: if sensitive objects were accessed, rotate any credentials or secrets\n" +
			"stored in the bucket and notify data owners.\n" +
			"4. VERIFY: re-run `aegis scan` and confirm AEGIS-AWS-104 is gone.",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
		},
	},
	"AEGIS-AWS-202": {
		fix: "Replace the HTTP listener with HTTPS. Create an ACM certificate and attach it:\n" +
			"resource \"aws_lb_listener\" \"https\" {\n" +
			"  load_balancer_arn = aws_lb.this.arn\n" +
			"  port              = 443\n" +
			"  protocol          = \"HTTPS\"\n" +
			"  ssl_policy        = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"\n" +
			"  certificate_arn   = aws_acm_certificate.this.arn\n" +
			"  default_action { type = \"forward\" target_group_arn = aws_lb_target_group.this.arn }\n" +
			"}\n" +
			"Add an HTTP listener that redirects to HTTPS (301).",
		refs: []string{
			"https://docs.aws.amazon.com/elasticloadbalancing/latest/application/create-https-listener.html",
		},
	},
	"AEGIS-AWS-501": {
		fix: "Split policy authoring from attachment (this combination is the classic privilege\n" +
			"escalation primitive). Remove `iam:CreatePolicy*` / `iam:Attach*Policy` from the\n" +
			"workload policy. Policy management belongs in a separate, human-gated CI/CD role —\n" +
			"never in an application runtime role.",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
		},
	},
	"AEGIS-AWS-502": {
		fix: "Scope `iam:PassRole` to the exact role ARNs the workload must pass, and only\n" +
			"together with the specific compute-launch action it needs:\n" +
			"{\n" +
			"  \"Effect\": \"Allow\",\n" +
			"  \"Action\": \"iam:PassRole\",\n" +
			"  \"Resource\": \"arn:aws:iam::123456789012:role/AppExecutionRole\"\n" +
			"}\n" +
			"Never grant `iam:PassRole` on `*` — it lets the holder escalate to any role.",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html",
		},
	},
	"AEGIS-AWS-534": {
		fix: "Remove secrets from user_data immediately and rotate every exposed value.\n" +
			"Pass secrets via instance tags + Secrets Manager lookup at boot, or use an IAM\n" +
			"instance profile so the instance fetches secrets at runtime:\n" +
			"user_data = base64encode(templatefile(\"bootstrap.sh\", {}))  # no secrets inside\n" +
			"Note: user_data is visible to anyone with EC2 DescribeInstances — treat any\n" +
			"secret ever placed there as compromised.",
		refs: []string{
			"https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html",
		},
	},
	"AEGIS-AWS-629": {
		fix: "Break the kill chain at the cheapest hop. Work through the hops in the finding's\n" +
			"path in order:\n" +
			"1. If the bridge is the NETWORK (the path runs through a security group or load\n" +
			"balancer): close the entry point — remove the `0.0.0.0/0` ingress rule from the\n" +
			"entry security group, or make the load balancer internal (`internal = true`).\n" +
			"2. If the bridge is IAM (the path shows an IAM-reachability hop and no network\n" +
			"edge): scope the policy first — replace the wildcard actions (`s3:*`, `*`) and\n" +
			"wildcard resources (`*`) on the named policy with the exact actions and ARNs the\n" +
			"workload needs, and remove `AdministratorAccess` from any workload role.\n" +
			"3. Move the data store to private subnets with no public route\n" +
			"(`publicly_accessible = false` for RDS).\n" +
			"4. Audit before closing: check CloudTrail for the role's data-plane calls\n" +
			"(`s3:GetObject`, `dynamodb:GetItem`, `rds-db:connect`) from unexpected IPs, and\n" +
			"rotate credentials the workload could have read.\n" +
			"Re-run `aegis scan --attack-paths` to confirm the chain is gone.",
		refs: []string{
			"https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html",
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
		},
	},
	"AEGIS-AWS-630": {
		fix: "Scope the privilege chain in this order:\n" +
			"1. Read the granted actions from the finding's path (role → policy → workload) —\n" +
			"those are the actions the workload inherits.\n" +
			"2. Replace wildcard and sensitive actions (`*`, `s3:*`, `iam:*`,\n" +
			"`sts:AssumeRole`, `iam:PassRole`) on the named policy with the exact actions and\n" +
			"ARNs the workload needs.\n" +
			"3. Split privilege: move `iam:PassRole` / `sts:AssumeRole` out of the runtime role\n" +
			"into a separate, human-gated deployment role, and scope `iam:PassRole` to the\n" +
			"single role ARN being passed.\n" +
			"4. Verify with IAM Access Analyzer policy generation from CloudTrail history, then\n" +
			"re-run `aegis scan` and confirm AEGIS-AWS-630 is gone.\n" +
			"5. Audit: check CloudTrail for the role's past use of the removed actions from\n" +
			"unexpected IPs.",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html",
		},
	},
	"AEGIS-GCP-001": {
		fix: "Remove `allUsers` / `allAuthenticatedUsers` from the bucket IAM policy. Grant\n" +
			"`roles/storage.objectViewer` only to specific service accounts or groups:\n" +
			"resource \"google_storage_bucket_iam_member\" \"viewer\" {\n" +
			"  bucket = google_storage_bucket.this.name\n" +
			"  role   = \"roles/storage.objectViewer\"\n" +
			"  member = \"serviceAccount:app@project.iam.gserviceaccount.com\"\n" +
			"}",
		refs: []string{
			"https://cloud.google.com/storage/docs/access-control/iam-roles",
		},
	},
	"AEGIS-GCP-148": {
		fix: "Remove primitive basic roles (roles/owner, roles/editor, roles/viewer) from the organization IAM policy. Replace with least-privilege predefined roles:\n" +
			"resource \"google_organization_iam_member\" \"least_priv\" {\n" +
			"  org_id = \"123456789\"\n" +
			"  role   = \"roles/resourcemanager.organizationViewer\"\n" +
			"  member = \"group:security@example.com\"\n" +
			"}",
		refs: []string{
			"https://cloud.google.com/iam/docs/understanding-roles#basic",
		},
	},
	"AEGIS-GCP-185": {
		fix: "Remove the public binding from the bucket IAM policy. Grant access only to specific principals:\n" +
			"resource \"google_storage_bucket_iam_member\" \"viewer\" {\n" +
			"  bucket = google_storage_bucket.this.name\n" +
			"  role   = \"roles/storage.objectViewer\"\n" +
			"  member = \"serviceAccount:app@project.iam.gserviceaccount.com\"\n" +
			"}",
		refs: []string{
			"https://cloud.google.com/storage/docs/access-control/iam-roles",
		},
	},
	"AEGIS-GCP-186": {
		fix: "Remove public entries from the default object ACL. Use uniform bucket-level access instead:\n" +
			"resource \"google_storage_bucket\" \"this\" {\n" +
			"  name                        = \"my-bucket\"\n" +
			"  uniform_bucket_level_access = true\n" +
			"}",
		refs: []string{
			"https://cloud.google.com/storage/docs/uniform-bucket-level-access",
		},
	},
	"AEGIS-GCP-190": {
		fix: "Remove public write bindings (roles/storage.objectCreator, roles/storage.admin) from the bucket IAM policy. Writing should require authentication:\n" +
			"resource \"google_storage_bucket_iam_member\" \"writer\" {\n" +
			"  bucket = google_storage_bucket.this.name\n" +
			"  role   = \"roles/storage.objectCreator\"\n" +
			"  member = \"serviceAccount:uploader@project.iam.gserviceaccount.com\"\n" +
			"}",
		refs: []string{
			"https://cloud.google.com/storage/docs/access-control/iam-roles",
		},
	},
	"AEGIS-GCP-192": {
		fix: "Remove public bindings from the table IAM policy. Grant BigQuery Data Viewer to specific principals:\n" +
			"resource \"google_bigquery_table_iam_member\" \"viewer\" {\n" +
			"  dataset_id = google_bigquery_dataset.this.dataset_id\n" +
			"  table_id   = google_bigquery_table.this.table_id\n" +
			"  role       = \"roles/bigquery.dataViewer\"\n" +
			"  member     = \"group:analysts@example.com\"\n" +
			"}",
		refs: []string{
			"https://cloud.google.com/bigquery/docs/access-control",
		},
	},
	"AEGIS-GCP-205": {
		fix: "Remove public bindings from the subscription IAM policy. Grant Pub/Sub Subscriber to specific service accounts:\n" +
			"resource \"google_pubsub_subscription_iam_member\" \"sub\" {\n" +
			"  subscription = google_pubsub_subscription.this.name\n" +
			"  role         = \"roles/pubsub.subscriber\"\n" +
			"  member       = \"serviceAccount:consumer@project.iam.gserviceaccount.com\"\n" +
			"}",
		refs: []string{
			"https://cloud.google.com/pubsub/docs/access-control",
		},
	},
	"AEGIS-GCP-226": {
		fix: "Remove public bindings from the secret IAM policy. Grant Secret Manager Secret Accessor to specific principals:\n" +
			"resource \"google_secret_manager_secret_iam_member\" \"accessor\" {\n" +
			"  secret_id = google_secret_manager_secret.this.secret_id\n" +
			"  role      = \"roles/secretmanager.secretAccessor\"\n" +
			"  member    = \"serviceAccount:app@project.iam.gserviceaccount.com\"\n" +
			"}",
		refs: []string{
			"https://cloud.google.com/secret-manager/docs/access-control",
		},
	},
	"AEGIS-GCP-260": {
		fix: "Remove public bindings from the repository IAM policy. Grant Artifact Registry Reader to specific principals:\n" +
			"resource \"google_artifact_registry_repository_iam_member\" \"reader\" {\n" +
			"  repository = google_artifact_registry_repository.this.name\n" +
			"  role       = \"roles/artifactregistry.reader\"\n" +
			"  member     = \"serviceAccount:ci@project.iam.gserviceaccount.com\"\n" +
			"}",
		refs: []string{
			"https://cloud.google.com/artifact-registry/docs/access-control",
		},
	},
	"AEGIS-K8S-001": {
		fix: "Drop privileged mode. Remove `securityContext.privileged: true` and use the\n" +
			"minimum Linux capabilities the container needs:\n" +
			"securityContext:\n" +
			"  allowPrivilegeEscalation: false\n" +
			"  runAsNonRoot: true\n" +
			"  capabilities:\n" +
			"    drop: [\"ALL\"]\n" +
			"Enforce with Pod Security Standards (restricted) or Kyverno/OPA policies.",
		refs: []string{
			"https://kubernetes.io/docs/concepts/security/pod-security-standards/",
		},
	},

	// ------------------------------------------------------------------
	// HIGH (highest impact)
	// ------------------------------------------------------------------
	"AEGIS-AWS-001": {
		fix: "Add a server_side_encryption_configuration block:\n" +
			"resource \"aws_s3_bucket_server_side_encryption_configuration\" \"this\" {\n" +
			"  bucket = aws_s3_bucket.this.id\n" +
			"  rule {\n" +
			"    apply_server_side_encryption_by_default {\n" +
			"      sse_algorithm = \"AES256\"  # or \"aws:kms\" with kms_master_key_id\n" +
			"    }\n" +
			"    bucket_key_enabled = true\n" +
			"  }\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html",
		},
	},
	"AEGIS-AWS-002": {
		fix: "Remove the public ACL grant. Set the bucket ACL to private and rely on bucket\n" +
			"policies for access control:\n" +
			"resource \"aws_s3_bucket_acl\" \"this\" {\n" +
			"  bucket = aws_s3_bucket.this.id\n" +
			"  acl    = \"private\"\n" +
			"}\n" +
			"Then enable all four public-access-block settings (see AEGIS-AWS-003 fix).",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html",
		},
	},
	"AEGIS-AWS-004": {
		fix: "Restrict the ingress CIDR to trusted ranges. Replace `0.0.0.0/0` with your\n" +
			"office/VPN CIDRs, or remove the rule and use SSM Session Manager (no inbound\n" +
			"SSH needed):\n" +
			"ingress {\n" +
			"  from_port   = 22\n" +
			"  to_port     = 22\n" +
			"  protocol    = \"tcp\"\n" +
			"  cidr_blocks = [\"203.0.113.0/24\"]  # your trusted range\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html",
		},
	},
	"AEGIS-AWS-007": {
		fix: "Enable storage encryption on the RDS instance:\n" +
			"resource \"aws_db_instance\" \"this\" {\n" +
			"  # ...\n" +
			"  storage_encrypted = true\n" +
			"  kms_key_id        = aws_kms_key.rds.arn  # optional CMK\n" +
			"}\n" +
			"Note: encryption cannot be enabled on an existing unencrypted instance —\n" +
			"take a snapshot, copy it with encryption, and restore.",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html",
		},
	},
	"AEGIS-AWS-011": {
		fix: "Set `publicly_accessible = false` and move the database to private subnets:\n" +
			"resource \"aws_db_instance\" \"this\" {\n" +
			"  # ...\n" +
			"  publicly_accessible = false\n" +
			"  db_subnet_group_name = aws_db_subnet_group.private.name\n" +
			"}\n" +
			"Access the database via a bastion host, VPN, or SSM port forwarding — never directly.",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.html",
		},
	},
	"AEGIS-AWS-103": {
		fix: "Break the public RDS path in this order:\n" +
			"1. Set `publicly_accessible = false` on the RDS instance in the finding and move\n" +
			"it to private subnets (`db_subnet_group_name` pointing at a subnet group with no\n" +
			"public route).\n" +
			"2. Remove the `0.0.0.0/0` ingress rule from the security group named in the\n" +
			"finding's path — restrict it to the application tier's security group or trusted\n" +
			"CIDRs.\n" +
			"3. Audit before closing the incident: check CloudTrail and the database logs for\n" +
			"connections from unexpected IPs, and rotate the database credentials if any\n" +
			"unknown connection succeeded.\n" +
			"4. Re-run `aegis scan` and confirm AEGIS-AWS-103 is gone; reach the database only\n" +
			"via a bastion host, VPN, or SSM port forwarding.",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.html",
			"https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html",
		},
	},
	"AEGIS-AWS-105": {
		fix: "Break the multi-hop path hop by hop, cheapest first:\n" +
			"1. Close the entry: remove the `0.0.0.0/0` ingress rule from the entry security\n" +
			"group named first in the finding's path.\n" +
			"2. Break the middle link: in the second security group, remove the ingress rule\n" +
			"whose source is the entry security group (or the EC2 stepping stone's group) — a\n" +
			"database tier must never accept traffic from a public-facing tier's group.\n" +
			"3. Isolate the stepping stone: if the path runs through an EC2 instance, remove\n" +
			"the shared security group, enforce IMDSv2 (`http_tokens = \"required\"`), and\n" +
			"patch the instance — assume it is compromised until proven otherwise.\n" +
			"4. Move the database: set `publicly_accessible = false` on the RDS instance and\n" +
			"place it in private subnets.\n" +
			"5. Audit: check VPC flow logs and CloudTrail for traffic along the reported hops,\n" +
			"and rotate database credentials if the path was ever reachable.\n" +
			"6. Re-run `aegis scan` and confirm AEGIS-AWS-105 is gone.",
		refs: []string{
			"https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html",
			"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.html",
		},
	},
	"AEGIS-AWS-102": {
		fix: "Replace the admin-managed policy attachment with scoped inline or customer-managed\n" +
			"policies (see AEGIS-AWS-006 fix). If break-glass admin access is required, gate it\n" +
			"behind a separate role with MFA condition and CloudTrail alerting:\n" +
			"Condition = { Bool = { \"aws:MultiFactorAuthPresent\" = \"true\" } }",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
		},
	},
	"AEGIS-AWS-201": {
		fix: "If the load balancer must be internet-facing, attach a WAFv2 Web ACL and keep\n" +
			"listeners on HTTPS only. Otherwise make it internal:\n" +
			"resource \"aws_lb\" \"this\" {\n" +
			"  internal = true\n" +
			"  # ...\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html",
		},
	},
	"AEGIS-AWS-204": {
		fix: "Enforce IMDSv2 on the instance / launch template:\n" +
			"metadata_options {\n" +
			"  http_endpoint = \"enabled\"\n" +
			"  http_tokens   = \"required\"   # IMDSv2 only\n" +
			"  http_put_response_hop_limit = 1\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html",
		},
	},
	"AEGIS-AWS-206": {
		fix: "Add the public access block resource (see AEGIS-AWS-003 fix). All four settings\n" +
			"must be true for full protection.",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
		},
	},
	"AEGIS-AWS-307": {
		fix: "Encrypt Lambda environment variables with a customer-managed KMS key:\n" +
			"resource \"aws_lambda_function\" \"this\" {\n" +
			"  # ...\n" +
			"  kms_key_arn = aws_kms_key.lambda.arn\n" +
			"}\n" +
			"Better: don't put secrets in env vars at all — fetch from Secrets Manager at runtime.",
		refs: []string{
			"https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars-encryption.html",
		},
	},
	"AEGIS-AWS-335": {
		fix: "Enable automatic annual rotation on the KMS key:\n" +
			"resource \"aws_kms_key\" \"this\" {\n" +
			"  enable_key_rotation = true\n" +
			"  # ...\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html",
		},
	},
	"AEGIS-AWS-336": {
		fix: "Enable CloudTrail in all regions with log file validation:\n" +
			"resource \"aws_cloudtrail\" \"this\" {\n" +
			"  is_multi_region_trail         = true\n" +
			"  enable_log_file_validation    = true\n" +
			"  kms_key_id                    = aws_kms_key.cloudtrail.arn\n" +
			"  s3_bucket_name                = aws_s3_bucket.trail.id\n" +
			"  include_global_service_events = true\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html",
		},
	},
	"AEGIS-AWS-338": {
		fix: "Convert the parameter to SecureString with a KMS key:\n" +
			"resource \"aws_ssm_parameter\" \"this\" {\n" +
			"  type   = \"SecureString\"\n" +
			"  key_id = aws_kms_key.ssm.arn\n" +
			"  value  = var.secret_value  # never hardcode\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-parameter-store.html",
		},
	},
	"AEGIS-AWS-339": {
		fix: "Remove the hardcoded credential and rotate it immediately — it is compromised.\n" +
			"Reference a Secrets Manager secret instead:\n" +
			"data \"aws_secretsmanager_secret_version\" \"db\" {\n" +
			"  secret_id = aws_secretsmanager_secret.db.id\n" +
			"}\n" +
			"# then: password = jsondecode(data.aws_secretsmanager_secret_version.db.secret_string)[\"password\"]\n" +
			"If the value was committed to git, purge it from history (BFG/truffleHog) and rotate.",
		refs: []string{
			"https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html",
		},
	},
	"AEGIS-AWS-341": {
		fix: "Encrypt the SNS topic with a customer-managed KMS key:\n" +
			"resource \"aws_sns_topic\" \"this\" {\n" +
			"  kms_master_key_id = aws_kms_key.sns.arn\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/sns/latest/dg/sns-server-side-encryption.html",
		},
	},
	"AEGIS-AWS-342": {
		fix: "Encrypt the SQS queue with a customer-managed KMS key:\n" +
			"resource \"aws_sqs_queue\" \"this\" {\n" +
			"  kms_master_key_id = aws_kms_key.sqs.arn\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-server-side-encryption.html",
		},
	},
	"AEGIS-AWS-333": {
		fix: "Move the inline admin policy to a scoped customer-managed policy (see\n" +
			"AEGIS-AWS-006 fix). Inline policies on identities are hard to audit — prefer\n" +
			"managed policies attached to groups/roles.",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
		},
	},
	"AEGIS-AWS-305": {
		fix: "Make the EKS API endpoint private:\n" +
			"resource \"aws_eks_cluster\" \"this\" {\n" +
			"  vpc_config {\n" +
			"    endpoint_private_access = true\n" +
			"    endpoint_public_access  = false\n" +
			"  }\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/eks/latest/userguide/cluster-endpoint.html",
		},
	},
	"AEGIS-AWS-325": {
		fix: "Redirect HTTP to HTTPS on the CloudFront distribution:\n" +
			"resource \"aws_cloudfront_distribution\" \"this\" {\n" +
			"  # ...\n" +
			"  default_cache_behavior {\n" +
			"    viewer_protocol_policy = \"redirect-to-https\"\n" +
			"    # ...\n" +
			"  }\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-https-viewers-to-cloudfront.html",
		},
	},
	"AEGIS-AWS-552": {
		fix: "Set pgp_key on the aws_iam_access_key to a PGP public key (e.g. a Keybase key)\n" +
			"so the secret access key is encrypted at creation instead of stored in plaintext\n" +
			"in Terraform state. Rotate the key after adding pgp_key, since the previously\n" +
			"created secret was already written to state in plaintext. Prefer short-lived\n" +
			"credentials (IAM Identity Center / SSO, instance profiles, ECS task roles)\n" +
			"instead of long-lived keys where possible.",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
		},
	},
	"AEGIS-AWS-553": {
		fix: "Replace `NotAction` + `Allow` with explicit `Action` lists. NotAction inverts\n" +
			"matching and is easy to misread — enumerate exactly what the identity may do\n" +
			"(see AEGIS-AWS-006 fix).",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html",
		},
	},
	"AEGIS-AWS-561": {
		fix: "Set a deletion window of 7–30 days so accidental key deletion is recoverable:\n" +
			"resource \"aws_kms_key\" \"this\" {\n" +
			"  deletion_window_in_days = 30\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html",
		},
	},
	"AEGIS-AWS-567": {
		fix: "Enable Security Hub with the CIS and FSBP standards:\n" +
			"resource \"aws_securityhub_account\" \"this\" {}\n" +
			"resource \"aws_securityhub_standards_subscription\" \"cis\" {\n" +
			"  standards_arn = \"arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.4.0\"\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-settingup.html",
		},
	},
	"AEGIS-AWS-568": {
		fix: "Encrypt CloudTrail logs with a KMS key (see AEGIS-AWS-336 fix):\n" +
			"resource \"aws_cloudtrail\" \"this\" {\n" +
			"  kms_key_id = aws_kms_key.cloudtrail.arn\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/encrypting-cloudtrail-log-files-with-aws-kms.html",
		},
	},
	// ------------------------------------------------------------------
	// Aurora coverage gaps (AEGIS-AWS-631..636)
	// ------------------------------------------------------------------
	"AEGIS-AWS-631": {
		fix: "Export audit logs from the cluster to CloudWatch Logs:\n" +
			"resource \"aws_rds_cluster\" \"this\" {\n" +
			"  enabled_cloudwatch_logs_exports = [\"audit\", \"error\"]\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/USER_LogAccess.html",
		},
	},
	"AEGIS-AWS-632": {
		fix: "Enable backtracking on the Aurora MySQL cluster (up to 259200 seconds):\n" +
			"resource \"aws_rds_cluster\" \"this\" {\n" +
			"  engine           = \"aurora-mysql\"\n" +
			"  backtrack_window = 86400\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraMySQL.Managing.Backtrack.html",
		},
	},
	"AEGIS-AWS-633": {
		fix: "Copy cluster tags to snapshots so cost and ownership metadata survive restores:\n" +
			"resource \"aws_rds_cluster\" \"this\" {\n" +
			"  copy_tags_to_snapshot = true\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/rds_cluster",
		},
	},
	"AEGIS-AWS-634": {
		fix: "Encrypt the cluster with a customer-managed KMS key (see AEGIS-AWS-359 fix):\n" +
			"resource \"aws_rds_cluster\" \"this\" {\n" +
			"  storage_encrypted = true\n" +
			"  kms_key_id        = aws_kms_key.rds.arn\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Overview.Encryption.html",
		},
	},
	"AEGIS-AWS-635": {
		fix: "Enable Performance Insights on the cluster:\n" +
			"resource \"aws_rds_cluster\" \"this\" {\n" +
			"  performance_insights_enabled = true\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_PerfInsights.html",
		},
	},
	"AEGIS-AWS-636": {
		fix: "Enable enhanced monitoring (1-60 second granularity; requires a monitoring role):\n" +
			"resource \"aws_rds_cluster\" \"this\" {\n" +
			"  monitoring_interval          = 60\n" +
			"  monitoring_role_arn          = aws_iam_role.rds_enhanced_monitoring.arn\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_Monitoring.OS.html",
		},
	},

	// ------------------------------------------------------------------
	// AZURE MSSQL (AEGIS-AZURE-101..108)
	// ------------------------------------------------------------------
	"AEGIS-AZURE-101": {
		fix: "Attach an extended auditing policy to the server:\n" +
			"resource \"azurerm_mssql_server_extended_auditing_policy\" \"audit\" {\n" +
			"  server_id                  = azurerm_mssql_server.db.id\n" +
			"  storage_endpoint           = azurerm_storage_account.audit.primary_blob_endpoint\n" +
			"  storage_account_access_key = azurerm_storage_account.audit.primary_access_key\n" +
			"  retention_in_days          = 90\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/mssql_server_extended_auditing_policy",
		},
	},
	"AEGIS-AZURE-102": {
		fix: "Raise the audit log retention on the extended auditing policy:\n" +
			"resource \"azurerm_mssql_server_extended_auditing_policy\" \"audit\" {\n" +
			"  retention_in_days = 90\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/mssql_server_extended_auditing_policy",
		},
	},
	"AEGIS-AZURE-103": {
		fix: "Enable the security alert policy and clear disabled_alerts so all\n" +
			"threat types are detected:\n" +
			"resource \"azurerm_mssql_server_security_alert_policy\" \"pol\" {\n" +
			"  resource_group_name  = azurerm_resource_group.rg.name\n" +
			"  server_name          = azurerm_mssql_server.db.name\n" +
			"  state                = \"Enabled\"\n" +
			"  disabled_alerts      = []\n" +
			"  email_account_admins = true\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/mssql_server_security_alert_policy",
		},
	},
	"AEGIS-AZURE-104": {
		fix: "Notify account admins on security alerts:\n" +
			"resource \"azurerm_mssql_server_security_alert_policy\" \"pol\" {\n" +
			"  email_account_admins = true\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/mssql_server_security_alert_policy",
		},
	},
	"AEGIS-AZURE-105": {
		fix: "Enforce TLS 1.2 on the server:\n" +
			"resource \"azurerm_mssql_server\" \"db\" {\n" +
			"  minimum_tls_version = \"1.2\"\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/mssql_server",
		},
	},
	"AEGIS-AZURE-106": {
		fix: "Disable public network access and front the server with a private endpoint:\n" +
			"resource \"azurerm_mssql_server\" \"db\" {\n" +
			"  public_network_access_enabled = false\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/mssql_server",
		},
	},
	"AEGIS-AZURE-107": {
		fix: "Add an Azure AD administrator to the server:\n" +
			"resource \"azurerm_mssql_server_azuread_administrator\" \"ad\" {\n" +
			"  server_id                   = azurerm_mssql_server.db.id\n" +
			"  login_username              = \"sql-admin\"\n" +
			"  object_id                   = data.azuread_user.admin.object_id\n" +
			"  tenant_id                   = data.azurerm_client_config.current.tenant_id\n" +
			"  azuread_authentication_only = true\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/mssql_server_azuread_administrator",
		},
	},
	"AEGIS-AZURE-108": {
		fix: "Create a private endpoint for the SQL server subresource:\n" +
			"resource \"azurerm_private_endpoint\" \"sql\" {\n" +
			"  subnet_id = azurerm_subnet.db.id\n" +
			"  private_service_connection {\n" +
			"    name                           = \"sql-privatelink\"\n" +
			"    private_connection_resource_id = azurerm_mssql_server.db.id\n" +
			"    subresource_names              = [\"sqlServer\"]\n" +
			"    is_manual_connection           = false\n" +
			"  }\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/private_endpoint",
		},
	},
	// ------------------------------------------------------------------
	// Targeted corrections (multi-cloud quality audit): rules whose
	// keyword-matched fallback guidance prescribed the wrong fix.
	// ------------------------------------------------------------------
	"AEGIS-AWS-310": {
		fix: "Enable detailed monitoring on the EC2 instance (1-minute CloudWatch metrics):\n" +
			"resource \"aws_instance\" \"this\" {\n" +
			"  # ...\n" +
			"  monitoring = true\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-cloudwatch-new.html",
		},
	},
	"AEGIS-AWS-311": {
		fix: "Enable IAM database authentication on the RDS instance so access is granted\n" +
			"via IAM instead of static passwords:\n" +
			"resource \"aws_db_instance\" \"this\" {\n" +
			"  # ...\n" +
			"  iam_database_authentication_enabled = true\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html",
		},
	},
	// AEGIS-AWS-540's remediation was identical to AEGIS-AWS-311's;
	// 540 was removed in Sprint 2 as a duplicate of 311.
	"AEGIS-AWS-546": {
		fix: "Copy resource tags to automated snapshots so they inherit ownership and\n" +
			"cost-allocation metadata:\n" +
			"resource \"aws_db_instance\" \"this\" {\n" +
			"  # ...\n" +
			"  copy_tags_to_snapshot = true\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance#copy_tags_to_snapshot",
		},
	},
	"AEGIS-AWS-605": {
		fix: "Enable Enhanced Monitoring on the RDS instance (1-second OS metrics):\n" +
			"resource \"aws_db_instance\" \"this\" {\n" +
			"  # ...\n" +
			"  monitoring_interval = 60\n" +
			"  monitoring_role_arn = aws_iam_role.rds_enhanced_monitoring.arn\n" +
			"}\n" +
			"monitoring_interval accepts 0, 1, 5, 10, 15, 30, or 60 (seconds); any\n" +
			"non-zero value requires a monitoring_role_arn with the\n" +
			"rds-monitoring-role trust policy.",
		refs: []string{
			"https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_Monitoring.OS.html",
		},
	},
	"AEGIS-AWS-667": {
		fix: "Attach a permissions boundary to the IAM role so its effective permissions\n" +
			"can never exceed the boundary policy, even if broader policies are attached later:\n" +
			"resource \"aws_iam_role\" \"this\" {\n" +
			"  # ...\n" +
			"  permissions_boundary = \"arn:aws:iam::aws:policy/YourBoundaryPolicy\"\n" +
			"}",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html",
		},
	},
	"AEGIS-AWS-673": {
		fix: "Add a description to the IAM role documenting its purpose and owner:\n" +
			"resource \"aws_iam_role\" \"this\" {\n" +
			"  # ...\n" +
			"  description = \"Application role for <workload>; owner: <team>\"\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role#description",
		},
	},
	"AEGIS-AWS-859": {
		fix: "Require MFA for the administrative grant by adding a Condition on\n" +
			"aws:MultiFactorAuthAge (or aws:MultiFactorAuthPresent) to the statement:\n" +
			"\"Condition\": {\n" +
			"  \"NumericLessThan\": { \"aws:MultiFactorAuthAge\": \"3600\" }\n" +
			"}\n" +
			"For a trust policy, also scope the Principal to specific accounts, roles,\n" +
			"or services instead of \"*\"; for a policy, scope the actions and resources\n" +
			"to least privilege. A grant that can be exercised with a single factor\n" +
			"should be the exception, not the default.",
		refs: []string{
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html",
			"https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_configure-api-require.html",
		},
	},
	"AEGIS-AZURE-046": {
		fix: "Enable the security alert policy and clear disabled_alerts so all\n" +
			"threat types are detected:\n" +
			"resource \"azurerm_mssql_server_security_alert_policy\" \"pol\" {\n" +
			"  resource_group_name  = azurerm_resource_group.rg.name\n" +
			"  server_name          = azurerm_mssql_server.db.name\n" +
			"  state                = \"Enabled\"\n" +
			"  disabled_alerts      = []\n" +
			"  email_account_admins = true\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/mssql_server_security_alert_policy",
		},
	},
	"AEGIS-AZURE-125": {
		fix: "Set a SAS expiry policy on the storage account so shared access signatures\n" +
			"cannot be minted without an expiration:\n" +
			"resource \"azurerm_storage_account\" \"this\" {\n" +
			"  # ...\n" +
			"  sas_policy {\n" +
			"    expiration_period = \"00.01:00:00\"\n" +
			"    expiration_action = \"Log\"\n" +
			"  }\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/storage_account#sas_policy",
		},
	},
	"AEGIS-AZURE-186": {
		fix: "Raise the Key Vault soft-delete retention to 90 days so deleted vaults\n" +
			"and their secrets remain recoverable:\n" +
			"resource \"azurerm_key_vault\" \"this\" {\n" +
			"  # ...\n" +
			"  soft_delete_retention_days = 90\n" +
			"}",
		refs: []string{
			"https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault#soft_delete_retention_days",
		},
	},
}
