data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = var.aws_region
  azs        = slice(data.aws_availability_zones.available.names, 0, 2)

  is_ha                       = var.deployment_profile == "HA"
  create_second_nat           = var.create_vpc && local.is_ha
  enable_public_api           = length(var.allowed_api_cidrs) > 0
  has_hosted_zone             = var.hosted_zone_id != ""
  enable_kvm_pool             = var.sandbox_compute_mode == "EksKvmStandard"
  is_kvm_metal                = endswith(var.kvm_instance_type, ".metal-24xl")
  enable_secrets_manager_keks = var.secret_kek_mode == "SecretsManagerLocalKeyring"

  ami_ssm_parameter = var.eks_al2023_ami_ssm_parameter != "" ? var.eks_al2023_ami_ssm_parameter : (
    "/aws/service/eks/optimized-ami/${var.kubernetes_version}/amazon-linux-2023/x86_64/standard/recommended/image_id"
  )

  vpc_id = var.create_vpc ? aws_vpc.this[0].id : var.existing_vpc_id
  private_subnet_ids = var.create_vpc ? [
    aws_subnet.private_a[0].id,
    aws_subnet.private_b[0].id,
  ] : var.existing_private_subnet_ids
  public_subnet_ids = var.create_vpc ? [
    aws_subnet.public_a[0].id,
    aws_subnet.public_b[0].id,
  ] : var.existing_public_subnet_ids

  common_tags = merge(
    {
      "app.kubernetes.io/part-of" = "codewire"
      "codewire.sh/cluster"       = var.cluster_name
      "ManagedBy"                 = "terraform"
    },
    var.tags,
  )
}
