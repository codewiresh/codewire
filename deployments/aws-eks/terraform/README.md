# Self-hosted Codewire on Amazon EKS (Terraform)

Modular Terraform configuration for deploying a self-hosted Codewire platform
on Amazon EKS. Provisions the exact same AWS infrastructure and security
boundaries as the CloudFormation template in
[`../template.yaml`](../template.yaml) and shares [`../install.sh`](../install.sh),
[`../uninstall.sh`](../uninstall.sh), and
[`../values-eks.yaml.tmpl`](../values-eks.yaml.tmpl).

See [docs/SELF-HOSTING-EKS.md](../../../docs/SELF-HOSTING-EKS.md) for the
architecture overview and
[docs/journeys/self-hosted-aws-eks.md](../../../docs/journeys/self-hosted-aws-eks.md)
for the acceptance walk.

## Module layout

- `versions.tf` — Terraform and provider version constraints (`hashicorp/aws`,
  `hashicorp/random`).
- `variables.tf` — Validated input variables matching the CloudFormation
  parameters (`cluster_name`, `domain_name`, `hosted_zone_id`,
  `deployment_profile`, `sandbox_compute_mode`, `kvm_instance_type`,
  `allowed_api_cidrs`, `deletion_protection`, etc.).
- `locals.tf` — Derived feature flags, dynamic AL2023 SSM AMI path, and common
  tags.
- `kms.tf` — Dedicated AWS KMS CMK with auto-rotation encrypting EKS Secrets,
  RDS, EBS GP3 volumes, CloudWatch Logs, and Secrets Manager.
- `vpc.tf` — Optional 2-AZ VPC (`create_vpc = true`), public/private subnets,
  NAT Gateway(s), free S3 VPC Gateway Endpoint, and EKS/RDS security groups.
- `secrets.tf` — KMS-encrypted Secrets Manager secrets (`db-app`,
  `session-secret`, `idp-signing-keks`, `tenant-keks`, `admin-bootstrap`).
- `rds.tf` — Private RDS PostgreSQL 17 instance with GP3 KMS encryption,
  `rds.force_ssl = 1`, and `max_locks_per_transaction = 1024`.
- `eks.tf` — Amazon EKS 1.33+ cluster with KMS Secrets encryption, managed
  add-ons (`vpc-cni` with NetworkPolicy, `coredns`, `kube-proxy`,
  `eks-pod-identity-agent`, `aws-ebs-csi-driver`), and hardened system managed
  node group (IMDSv2 `http_put_response_hop_limit = 1`).
- `kvm_asg.tf` — Self-managed KVM sandbox EC2 Auto Scaling Group
  (`EksKvmStandard` default) using AWS Nitro nested virtualization (or `.metal`
  automatically omitting `cpu_options`), dynamic SSM AL2023 AMI, `NodeConfig`
  userdata (`device_ownership_from_security_context = true`), and EKS Access
  Entry (`EC2_LINUX`).
- `pod_identity.tf` — Least-privilege EKS Pod Identity roles and associations
  for `aws-ebs-csi-driver`, `external-secrets`, `cert-manager` (when
  `hosted_zone_id` is set), and `aws-load-balancer-controller`.
- `ssm.tf` — Non-secret SSM Parameter `/codewire/<cluster_name>/eks-outputs`
  consumed by `../install.sh`.
- `outputs.tf` — Cluster endpoints, KMS/RDS/Secrets outputs, and ready-to-run
  `install.sh` / `uninstall.sh` commands.

## Prerequisites

- Terraform `>= 1.6` (or OpenTofu)
- `aws` CLI v2, `kubectl`, `helm` v3, `jq`, `python3`
- Authenticated AWS session targeting your AWS account

## Quick start

1. Copy the example variables file and set your domain, region, and API CIDR:

   ```sh
   cd deployments/aws-eks/terraform
   cp terraform.tfvars.example terraform.tfvars
   ```

   Edit `terraform.tfvars` (set `domain_name`, `allowed_api_cidrs`, and
   optionally `hosted_zone_id` for automatic Route53 DNS-01 TLS).

2. Provision the AWS infrastructure:

   ```sh
   terraform init
   terraform plan -out=tfplan
   terraform apply tfplan
   ```

3. Bootstrap cluster controllers and deploy Codewire via Helm (pass a published
   GHCR release tag, or omit `--image-tag` in a git checkout to use the latest
   `v*` tag):

   ```sh
   ../install.sh \
     --cluster-name codewire \
     --region us-east-1 \
     --image-tag v0.4.103 \
     --acme-email ops@example.com \
     --admin-email admin@example.com
   ```

4. **DNS:** When `hosted_zone_id` is set, `install.sh` automatically upserts
   Route53 `A` Alias records for `<domain_name>` and `*.preview.<domain_name>`
   (plus `derp.<domain_name>` when `enable_direct_access = true`) pointing at
   the Envoy Gateway NLB. If you left `hosted_zone_id = ""`, point DNS at the
   Envoy Gateway NLB hostname printed by `install.sh`.

## Sign in (Web UI & CLI)

Codewire deploys with `IDP_SIGNUP=invite-only` and bootstraps a single initial
administrator account via `Job/codewire-admin-bootstrap`.

1. Retrieve the generated initial administrator password from AWS Secrets
   Manager — either by opening the direct `admin_password_console_url` output
   link (also printed by `install.sh`) in the AWS Console, or locally via CLI
   (do not paste or commit the output):

   ```sh
   aws secretsmanager get-secret-value \
     --region us-east-1 \
     --secret-id codewire/codewire/admin-bootstrap \
     --query SecretString --output text | jq -r .password
   ```

2. Open `https://<domain_name>` in your browser and sign in with your
   `--admin-email` and the password from step 1.
3. Create your first organization at `/organizations/new`. Invite teammates
   from the organization's **Members** page (or approve pending sign-ups under
   **Admin → Manage account access**).
4. Sign in with the `cw` CLI:

   ```sh
   cw login --server https://<domain_name>
   cw whoami
   ```

## Tear down

Always drain Kubernetes Gateways, LoadBalancer Services, and PVCs before
running `terraform destroy` so AWS NLB ENIs and EBS volumes do not stall VPC
deletion (for disposable clusters deployed with `deletion_protection = false`):

```sh
../uninstall.sh --cluster-name codewire --region us-east-1
terraform destroy
```
