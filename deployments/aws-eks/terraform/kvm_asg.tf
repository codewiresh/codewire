data "aws_ssm_parameter" "eks_al2023_ami" {
  count = local.enable_kvm_pool ? 1 : 0
  name  = local.ami_ssm_parameter
}

resource "aws_iam_role" "kvm_node" {
  count              = local.enable_kvm_pool ? 1 : 0
  name               = "${var.cluster_name}-kvm-node-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_node_assume.json
}

resource "aws_iam_role_policy_attachment" "kvm_node_worker" {
  count      = local.enable_kvm_pool ? 1 : 0
  role       = aws_iam_role.kvm_node[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonEKSWorkerNodePolicy"
}

resource "aws_iam_role_policy_attachment" "kvm_node_cni" {
  count      = local.enable_kvm_pool ? 1 : 0
  role       = aws_iam_role.kvm_node[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonEKS_CNI_Policy"
}

resource "aws_iam_role_policy_attachment" "kvm_node_ecr" {
  count      = local.enable_kvm_pool ? 1 : 0
  role       = aws_iam_role.kvm_node[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
}

resource "aws_iam_instance_profile" "kvm_node" {
  count = local.enable_kvm_pool ? 1 : 0
  name  = "${var.cluster_name}-kvm-node-profile"
  role  = aws_iam_role.kvm_node[0].name
}

resource "aws_eks_access_entry" "kvm_node" {
  count         = local.enable_kvm_pool ? 1 : 0
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.kvm_node[0].arn
  type          = "EC2_LINUX"
}

locals {
  kvm_node_userdata = <<-EOT
    MIME-Version: 1.0
    Content-Type: multipart/mixed; boundary="BOUNDARY"

    --BOUNDARY
    Content-Type: application/node.eks.aws

    ---
    apiVersion: node.eks.aws/v1alpha1
    kind: NodeConfig
    spec:
      cluster:
        name: ${aws_eks_cluster.this.name}
        apiServerEndpoint: ${aws_eks_cluster.this.endpoint}
        certificateAuthority: ${aws_eks_cluster.this.certificate_authority[0].data}
        cidr: 172.20.0.0/16
      kubelet:
        flags:
          - --node-labels=node.codewire.sh/purpose=sandbox-runtime,codewire.sh/node-pool=kvm-sandbox
          - --register-with-taints=node.codewire.sh/runtime-candidate=true:NoSchedule
      containerd:
        config: |
          [plugins."io.containerd.cri.v1.runtime"]
            device_ownership_from_security_context = true
    --BOUNDARY--
  EOT
}

# EKS Managed Node Groups can strip CpuOptions.NestedVirtualization, so KVM
# sandbox nodes join via a self-managed EC2 ASG + AL2023 NodeConfig + AccessEntry.
resource "aws_launch_template" "kvm_node" {
  count = local.enable_kvm_pool ? 1 : 0

  name          = "${var.cluster_name}-kvm-sandbox-lt"
  image_id      = data.aws_ssm_parameter.eks_al2023_ami[0].value
  instance_type = var.kvm_instance_type
  user_data     = base64encode(local.kvm_node_userdata)

  iam_instance_profile {
    arn = aws_iam_instance_profile.kvm_node[0].arn
  }

  vpc_security_group_ids = [
    aws_eks_cluster.this.vpc_config[0].cluster_security_group_id,
    aws_security_group.eks_cluster.id,
  ]

  dynamic "cpu_options" {
    for_each = local.is_kvm_metal ? [] : [1]
    content {
      nested_virtualization = "enabled"
    }
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size           = 100
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = aws_kms_key.codewire.arn
      delete_on_termination = true
    }
  }
}

resource "aws_autoscaling_group" "kvm_node" {
  count = local.enable_kvm_pool ? 1 : 0

  name                = "${var.cluster_name}-kvm-sandbox-asg"
  min_size            = var.kvm_min_size
  desired_capacity    = var.kvm_desired_size
  max_size            = var.kvm_max_size
  vpc_zone_identifier = local.private_subnet_ids

  launch_template {
    id      = aws_launch_template.kvm_node[0].id
    version = "$Latest"
  }

  instance_maintenance_policy {
    min_healthy_percentage = 100
    max_healthy_percentage = 200
  }

  tag {
    key                 = "Name"
    value               = "${var.cluster_name}-kvm-sandbox"
    propagate_at_launch = true
  }

  tag {
    key                 = "kubernetes.io/cluster/${var.cluster_name}"
    value               = "owned"
    propagate_at_launch = true
  }

  tag {
    key                 = "codewire.sh/node-pool"
    value               = "kvm-sandbox"
    propagate_at_launch = true
  }

  depends_on = [
    aws_eks_addon.vpc_cni,
    aws_eks_access_entry.kvm_node,
    aws_iam_role_policy_attachment.kvm_node_worker,
    aws_iam_role_policy_attachment.kvm_node_cni,
    aws_iam_role_policy_attachment.kvm_node_ecr,
  ]
}
