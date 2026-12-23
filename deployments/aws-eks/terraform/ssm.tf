# Non-secret SSM Parameter consumed by ../install.sh --cluster-name <name>
resource "aws_ssm_parameter" "eks_outputs" {
  name        = "/codewire/${var.cluster_name}/eks-outputs"
  description = "Non-secret EKS deployment metadata for ${var.cluster_name}"
  type        = "String"

  value = jsonencode({
    clusterName        = aws_eks_cluster.this.name
    region             = local.region
    vpcId              = local.vpc_id
    domainName         = var.domain_name
    hostedZoneId       = var.hosted_zone_id
    rdsEndpoint        = aws_db_instance.this.address
    kmsKeyArn          = aws_kms_key.codewire.arn
    secretsPrefix      = "codewire/${var.cluster_name}"
    deploymentProfile  = var.deployment_profile
    sandboxComputeMode = var.sandbox_compute_mode
    kvmInstanceType    = var.kvm_instance_type
    secretKekMode      = var.secret_kek_mode
    temporalMode       = var.temporal_mode
    enableDirectAccess = tostring(var.enable_direct_access)
  })
}
