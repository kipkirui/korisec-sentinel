# KoriSec Terraform reference modules (§17, §19.1)

Optional BYO-cloud infrastructure modules. These are reference implementations
for deploying KoriSec on AWS, GCP, or Azure; they are not required for the
Docker Compose or Helm paths.

## Structure

```
deploy/terraform/
├── aws/          # EKS + RDS + ElastiCache
├── gcp/          # GKE + Cloud SQL + Memorystore
├── azure/        # AKS + PostgreSQL + Azure Cache for Redis
└── modules/      # Shared modules (korisec-control-plane, korisec-agent)
```

## Provider requirements

- Terraform >= 1.5
- AWS/GCP/Azure provider >= 5.0

## Example (AWS EKS)

```hcl
module "korisec" {
  source = "./aws"

  cluster_name   = "korisec"
  namespace      = "korisec"
  postgres_password = var.korisec_postgres_password
  api_key        = var.korisec_api_key
}
```

Secrets should be provided via the cloud provider's secret manager (AWS
Secrets Manager, GCP Secret Manager, Azure Key Vault) — never in plain text
(§13.6).

## Status

Reference modules are a Phase 4 placeholder. Contributions welcome.