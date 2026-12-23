# Self-hosted Codewire on Amazon EKS (CloudFormation & Terraform)

Official AWS CloudFormation template (`template.yaml`), modular Terraform
configuration ([`terraform/`](terraform/README.md)), and shared Helm bootstrap
for deploying a self-hosted Codewire platform on Amazon EKS (#6706).

See [docs/SELF-HOSTING-EKS.md](../../docs/SELF-HOSTING-EKS.md) for the
architecture overview and
[docs/journeys/self-hosted-aws-eks.md](../../docs/journeys/self-hosted-aws-eks.md)
for the acceptance walk.

## Files

- `template.yaml` — Single self-contained CloudFormation stack (< 51 KB;
  deploys directly without an S3 nested-template bucket). Provisions VPC (or
  uses an existing VPC), KMS CMK, Secrets Manager credentials/KEKs, RDS
  PostgreSQL 17, EKS 1.33+ with managed add-ons (`vpc-cni` with NetworkPolicy,
  `aws-ebs-csi-driver`, `eks-pod-identity-agent`), hardened Launch Templates
  (`IMDSv2` `HttpPutResponseHopLimit=1`), dynamic SSM Public Parameter AL2023
  AMI (zero hardcoded regional AMI IDs), system managed node group,
  self-managed KVM sandbox Auto Scaling Group (`EksKvmStandard` default,
  `1x m7i.4xlarge` with AWS Nitro `CpuOptions.NestedVirtualization: enabled`
  targeting ~$880–$940/mo total, upgradeable up to `.metal`), EKS Access Entry
  (`EC2_LINUX`), and least-privilege EKS Pod Identity associations.
- `install.sh` — Idempotent bootstrap script reading CloudFormation stack
  outputs, installing pinned cluster controllers (`aws-load-balancer-controller`,
  `external-secrets`, `cert-manager`, `envoy-gateway`), syncing stack secrets,
  and deploying the cloud-agnostic `deployments/helm/codewire` chart.
- `uninstall.sh` — Drains Gateways, LoadBalancer Services, and PVCs before
  deleting the CloudFormation stack so AWS NLB ENIs and EBS volumes do not
  orphan.
- `values-eks.yaml.tmpl` — EKS values overlay rendered by `install.sh` for
  `deployments/helm/codewire`.
- `terraform/` — Equivalent modular Terraform configuration sharing
  `install.sh`, `uninstall.sh`, and `values-eks.yaml.tmpl`. See
  [terraform/README.md](terraform/README.md).

## Quick start

1. Deploy the AWS infrastructure stack (default `EksKvmStandard` with
   `1x m7i.4xlarge` Nitro nested-KVM node + `Minimal` control plane,
   ~$880–$940/mo; pass `SandboxComputeMode=ControlPlaneOnly` for enrolled hosts
   only at ~$290–$320/mo):

   ```sh
   aws cloudformation deploy \
     --region us-east-1 \
     --stack-name codewire-eks \
     --template-file deployments/aws-eks/template.yaml \
     --capabilities CAPABILITY_IAM \
     --parameter-overrides \
       ClusterName=codewire \
       DomainName=codewire.example.com \
       HostedZoneId=Z0123456789ABCDEF \
       AllowedApiCidrs="$(curl -s https://checkip.amazonaws.com)/32"
   ```

2. Bootstrap cluster controllers and deploy Codewire (pass a published GHCR
   release tag, or omit `--image-tag` inside a git checkout to use the latest
   `v*` tag):

   ```sh
   ./deployments/aws-eks/install.sh \
     --stack-name codewire-eks \
     --region us-east-1 \
     --image-tag v0.4.42 \
     --acme-email ops@example.com \
     --admin-email admin@example.com
   ```

3. **DNS:** When `HostedZoneId` is set, `install.sh` automatically upserts
   Route53 `A` Alias records for `<DomainName>` and `*.preview.<DomainName>`
   (plus `derp.<DomainName>` when `EnableDirectAccess=true`) pointing at the
   Envoy Gateway NLB. If you omitted `HostedZoneId`, point your DNS records at
   the Envoy Gateway NLB hostname printed by `install.sh`.

4. Sign in as the bootstrapped administrator:

   - **Web UI:** Open `https://<DomainName>` and sign in with the `--admin-email`
     you passed to `install.sh` and the generated password stored in AWS Secrets
     Manager (`codewire/<ClusterName>/admin-bootstrap`). Open the direct
     `AdminPasswordConsoleUrl` link printed by `install.sh` (or CloudFormation
     Outputs) to view it in the AWS Console, or fetch it via CLI:

     ```sh
     aws secretsmanager get-secret-value \
       --region us-east-1 \
       --secret-id codewire/codewire/admin-bootstrap \
       --query SecretString --output text | jq -r .password
     ```

     After signing in, create your first organization at `/organizations/new`.
     Sign-up is `invite-only` by default; invite teammates from your
     organization's **Members** page or approve pending requests under
     **Admin → Manage account access**.

   - **CLI:** Authenticate `cw` against your cluster:

     ```sh
     cw login --server https://<DomainName>
     cw whoami
     ```

5. Scale or upgrade KVM sandbox capacity at any time via stack update
   (`m7i.xlarge` for 8-vCPU dev quotas → `m7i.2xlarge` →
   `m7i.4xlarge`/`m8i.4xlarge` → `m8i.8xlarge`/`m8i.16xlarge` →
   `c7i.metal-24xl`/`m7i.metal-24xl`; `.metal` automatically omits
   `CpuOptions.NestedVirtualization`):

   ```sh
   aws cloudformation deploy \
     --region us-east-1 \
     --stack-name codewire-eks \
     --template-file deployments/aws-eks/template.yaml \
     --capabilities CAPABILITY_IAM \
     --parameter-overrides \
       ClusterName=codewire \
       DomainName=codewire.example.com \
       HostedZoneId=Z0123456789ABCDEF \
       AllowedApiCidrs="$(curl -s https://checkip.amazonaws.com)/32" \
       KvmInstanceType=m8i.8xlarge \
       KvmDesiredSize=2
   ```

6. Tear down safely (when `DeletionProtection=false`):

   ```sh
   ./deployments/aws-eks/uninstall.sh \
     --stack-name codewire-eks \
     --region us-east-1 \
     --delete-stack
   ```
