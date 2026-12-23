output "cluster_name" {
  description = "Amazon EKS cluster name."
  value       = aws_eks_cluster.this.name
}

output "cluster_endpoint" {
  description = "Amazon EKS Kubernetes API server endpoint."
  value       = aws_eks_cluster.this.endpoint
}

output "vpc_id" {
  description = "VPC ID hosting the EKS cluster and RDS instance."
  value       = local.vpc_id
}

output "rds_endpoint" {
  description = "Private RDS PostgreSQL 17 endpoint hostname."
  value       = aws_db_instance.this.address
}

output "kms_key_arn" {
  description = "Dedicated AWS KMS CMK ARN encrypting EKS, RDS, EBS, and Secrets Manager."
  value       = aws_kms_key.codewire.arn
}

output "secrets_prefix" {
  description = "Secrets Manager prefix holding stack-generated credentials and KEKs."
  value       = "codewire/${var.cluster_name}"
}

output "admin_password_console_url" {
  description = "Direct AWS Console link to retrieve the generated initial administrator password."
  value       = "https://${local.region}.console.aws.amazon.com/secretsmanager/secret?name=codewire%2F${var.cluster_name}%2Fadmin-bootstrap&region=${local.region}"
}

output "values_parameter_name" {
  description = "SSM Parameter storing non-secret EKS deployment metadata."
  value       = aws_ssm_parameter.eks_outputs.name
}

output "update_kubeconfig_command" {
  description = "Command to configure kubectl for this EKS cluster."
  value       = "aws eks update-kubeconfig --region ${local.region} --name ${aws_eks_cluster.this.name}"
}

output "install_command" {
  description = "Bootstrap cluster controllers and deploy Codewire via Helm."
  value       = "../install.sh --cluster-name ${aws_eks_cluster.this.name} --region ${local.region}"
}

output "uninstall_command" {
  description = "Safely drain LoadBalancers/PVCs before running terraform destroy."
  value       = "../uninstall.sh --cluster-name ${aws_eks_cluster.this.name} --region ${local.region}"
}
