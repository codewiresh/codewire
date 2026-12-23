variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region in which to deploy the Codewire EKS stack."
}

variable "cluster_name" {
  type        = string
  default     = "codewire"
  description = "Prefix for the EKS cluster and supporting AWS resources (lowercase alphanumeric and hyphens, 3-32 chars)."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}[a-z0-9]$", var.cluster_name))
    error_message = "cluster_name must be 3-32 characters of lowercase alphanumeric and hyphens, starting with a letter."
  }
}

variable "domain_name" {
  type        = string
  description = "Primary HTTPS origin hostname for Codewire (for example codewire.example.com)."

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", var.domain_name))
    error_message = "domain_name must be a valid DNS hostname."
  }
}

variable "hosted_zone_id" {
  type        = string
  default     = ""
  description = "Optional Route53 Hosted Zone ID for automatic ACME DNS-01 certificates (including *.preview.<domain_name>). Leave empty for BYO TLS and DNS."

  validation {
    condition     = var.hosted_zone_id == "" || can(regex("^[A-Z0-9]{10,32}$", var.hosted_zone_id))
    error_message = "hosted_zone_id must be empty or a valid Route53 Hosted Zone ID."
  }
}

variable "deployment_profile" {
  type        = string
  default     = "Minimal"
  description = "Minimal (1 NAT GW, Single-AZ db.t4g.medium, 2 system nodes) or HA (NAT GW per AZ, Multi-AZ db.m7g.large, 3 system nodes)."

  validation {
    condition     = contains(["Minimal", "HA"], var.deployment_profile)
    error_message = "deployment_profile must be Minimal or HA."
  }
}

variable "kubernetes_version" {
  type        = string
  default     = "1.33"
  description = "Amazon EKS Kubernetes version (1.33+ required for ImageVolume)."

  validation {
    condition     = contains(["1.33", "1.34"], var.kubernetes_version)
    error_message = "kubernetes_version must be 1.33 or 1.34."
  }
}

variable "eks_al2023_ami_ssm_parameter" {
  type        = string
  default     = ""
  description = "Optional override for the SSM Public Parameter resolving the regional EKS-optimized AL2023 x86_64 AMI. Defaults to the recommended AMI for kubernetes_version."
}

variable "system_instance_type" {
  type        = string
  default     = "t3.large"
  description = "x86_64 instance type for the control-plane EKS managed node group."

  validation {
    condition     = contains(["t3.large", "t3.xlarge", "m7i-flex.large", "m7i-flex.xlarge", "m7i.large", "m7i.xlarge"], var.system_instance_type)
    error_message = "system_instance_type must be a supported x86_64 control-plane instance type."
  }
}

variable "sandbox_compute_mode" {
  type        = string
  default     = "EksKvmStandard"
  description = "EksKvmStandard (default) provisions a self-managed KVM sandbox ASG using AWS Nitro nested virtualization. ControlPlaneOnly runs sandboxes on enrolled hosts (cw host run)."

  validation {
    condition     = contains(["EksKvmStandard", "ControlPlaneOnly"], var.sandbox_compute_mode)
    error_message = "sandbox_compute_mode must be EksKvmStandard or ControlPlaneOnly."
  }
}

variable "kvm_instance_type" {
  type        = string
  default     = "m7i.4xlarge"
  description = "x86_64 instance type for the KVM sandbox ASG. Non-.metal Intel 7th/8th-gen instances enable AWS Nitro NestedVirtualization automatically."

  validation {
    condition = contains([
      "m7i.xlarge", "m8i.xlarge", "c7i.xlarge", "c8i.xlarge",
      "m7i.2xlarge", "m8i.2xlarge", "c7i.2xlarge", "c8i.2xlarge",
      "m7i.4xlarge", "m8i.4xlarge", "c7i.4xlarge", "c8i.4xlarge", "r7i.4xlarge", "r8i.4xlarge",
      "m7i.8xlarge", "m8i.8xlarge", "c7i.8xlarge", "c8i.8xlarge",
      "m7i.16xlarge", "m8i.16xlarge",
      "c7i.metal-24xl", "m7i.metal-24xl", "c8i.metal-24xl", "m8i.metal-24xl",
    ], var.kvm_instance_type)
    error_message = "kvm_instance_type must be a supported Nitro nested-KVM or bare-metal instance type."
  }
}

variable "kvm_min_size" {
  type        = number
  default     = 1
  description = "Minimum KVM sandbox nodes when sandbox_compute_mode = EksKvmStandard."

  validation {
    condition     = var.kvm_min_size >= 0 && var.kvm_min_size <= 20
    error_message = "kvm_min_size must be between 0 and 20."
  }
}

variable "kvm_desired_size" {
  type        = number
  default     = 1
  description = "Desired KVM sandbox nodes when sandbox_compute_mode = EksKvmStandard."

  validation {
    condition     = var.kvm_desired_size >= 0 && var.kvm_desired_size <= 20
    error_message = "kvm_desired_size must be between 0 and 20."
  }
}

variable "kvm_max_size" {
  type        = number
  default     = 4
  description = "Maximum KVM sandbox nodes when sandbox_compute_mode = EksKvmStandard."

  validation {
    condition     = var.kvm_max_size >= 0 && var.kvm_max_size <= 20
    error_message = "kvm_max_size must be between 0 and 20."
  }
}

variable "create_vpc" {
  type        = bool
  default     = true
  description = "Create a new 2-AZ VPC with public and private subnets, or use existing VPC and subnets."
}

variable "vpc_cidr" {
  type        = string
  default     = "10.20.0.0/16"
  description = "/16 CIDR block for the created VPC (ignored when create_vpc = false)."

  validation {
    condition     = can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/16$", var.vpc_cidr))
    error_message = "vpc_cidr must be an IPv4 /16 CIDR block."
  }
}

variable "existing_vpc_id" {
  type        = string
  default     = ""
  description = "Existing VPC ID when create_vpc = false."
}

variable "existing_private_subnet_ids" {
  type        = list(string)
  default     = []
  description = "At least two private subnet IDs when create_vpc = false."
}

variable "existing_public_subnet_ids" {
  type        = list(string)
  default     = []
  description = "At least two public subnet IDs when create_vpc = false."
}

variable "allowed_api_cidrs" {
  type        = list(string)
  description = "IPv4 CIDR allowlist for the EKS public Kubernetes API endpoint. Pass an empty list [] to disable public API access (private-only)."

  validation {
    condition = alltrue([
      for cidr in var.allowed_api_cidrs : can(cidrhost(cidr, 0))
    ])
    error_message = "Every entry in allowed_api_cidrs must be a valid IPv4 CIDR block."
  }
}

variable "secret_kek_mode" {
  type        = string
  default     = "SecretsManagerLocalKeyring"
  description = "Tenant-secret KEK mode. Phase 1 uses SecretsManagerLocalKeyring (KMS-backed Secrets Manager synced via ESO)."

  validation {
    condition     = contains(["SecretsManagerLocalKeyring", "AwsKms", "ExternalOpenBao"], var.secret_kek_mode)
    error_message = "secret_kek_mode must be SecretsManagerLocalKeyring, AwsKms, or ExternalOpenBao."
  }
}

variable "temporal_mode" {
  type        = string
  default     = "InCluster"
  description = "Run Temporal in-cluster backed by RDS (InCluster) or use external Temporal Cloud (External)."

  validation {
    condition     = contains(["InCluster", "External"], var.temporal_mode)
    error_message = "temporal_mode must be InCluster or External."
  }
}

variable "enable_direct_access" {
  type        = bool
  default     = false
  description = "Enable coordinator, DERP (STUN 3478/UDP), and UDP relay (41641/UDP)."
}

variable "deletion_protection" {
  type        = bool
  default     = true
  description = "Enable RDS DeletionProtection, final snapshots, and 30-day Secrets Manager recovery windows. Set false only for disposable stacks."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Additional AWS tags merged onto all created resources."
}
