# Shared Terraform module: KoriSec components

Implements the §19.4 runtime process map as Kubernetes manifests (EKS/GKE/AKS).
Each component is a Deployment + Service managed by the cluster; Terraform only
provisions the cluster and databases.

```
modules/korisec-control-plane/
├── main.tf
├── variables.tf
├── outputs.tf
└── helm/           # Helm release manifests (reuses deploy/helm/korisec)
```

## Usage

```hcl
module "korisec_control_plane" {
  source = "modules/korisec-control-plane"

  release_name  = "korisec-control-plane"
  namespace     = "korisec"
  chart_path    = "deploy/helm/korisec"
  image_tag     = "0.1.0"
  postgres_host = "korisec-postgres"
  redis_host    = "korisec-redis"
}
```

Status: reference stub — Helm release wiring is Phase 4.