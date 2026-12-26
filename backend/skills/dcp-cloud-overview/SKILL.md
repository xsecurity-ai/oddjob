---
name: "Cloud Hunter Skill Catalog"
description: "Cloud exploitation lane — AWS IAM privesc, S3 takeover, k8s RBAC abuse, Terraform state leaks, cloud metadata pivoting."
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Cloud Hunter Skill Catalog

## Playbooks
| Skill | Use for |
|---|---|
| get_skill("dcp-cloud-aws-iam-enum")      | IAM enumeration + privesc |
| get_skill("dcp-cloud-s3-takeover")       | Dangling bucket / subdomain takeover |
| get_skill("dcp-cloud-k8s-pivot")         | Pod escape, RBAC abuse, hostPath |
| get_skill("dcp-cloud-terraform-state-leak") | Exposed state file exploitation |
| get_skill("dcp-cloud-imds-pivot")        | SSRF → metadata → IAM role |

## Workflow (authenticated engagement)
1. `aws sts get-caller-identity`
2. `aws iam list-attached-user-policies --user-name <me>`
3. For each attached policy: fetch JSON and a manual policy/state review
4. Feed Terraform state via `aws s3 cp s3://bucket/terraform.tfstate -` → a manual policy/state review
5. `kubectl get pods -A -o json` → a manual policy/state review
6. Every privesc primitive → add_finding + chain edges

## Workflow (post-SSRF)
1. `metadata_endpoints("aws")` for the target cloud
2. Pivot URL one at a time via the SSRF vector
3. Confirmed creds → `credential` node + `leaks` edge from the SSRF vuln
4. `writing the chain into the finding` to see the full path
