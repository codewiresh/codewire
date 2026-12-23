resource "aws_db_subnet_group" "this" {
  name        = "${var.cluster_name}-rds-subnets"
  description = "Private subnets for Codewire RDS (${var.cluster_name})"
  subnet_ids  = local.private_subnet_ids
}

resource "aws_db_parameter_group" "this" {
  name        = "${var.cluster_name}-pg17"
  family      = "postgres17"
  description = "Codewire PostgreSQL 17 parameters for ${var.cluster_name}"

  parameter {
    name         = "max_locks_per_transaction"
    value        = "1024"
    apply_method = "pending-reboot"
  }

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "aws_db_instance" "this" {
  identifier                 = "${var.cluster_name}-postgres"
  engine                     = "postgres"
  engine_version             = "17"
  instance_class             = local.is_ha ? "db.m7g.large" : "db.t4g.medium"
  allocated_storage          = 50
  max_allocated_storage      = 500
  storage_type               = "gp3"
  storage_encrypted          = true
  kms_key_id                 = aws_kms_key.codewire.arn
  multi_az                   = local.is_ha
  publicly_accessible        = false
  db_name                    = "codewire"
  username                   = "codewire"
  password                   = random_password.db_app.result
  db_subnet_group_name       = aws_db_subnet_group.this.name
  parameter_group_name       = aws_db_parameter_group.this.name
  vpc_security_group_ids     = [aws_security_group.rds.id]
  backup_retention_period    = local.is_ha ? 14 : 7
  deletion_protection        = var.deletion_protection
  skip_final_snapshot        = !var.deletion_protection
  final_snapshot_identifier  = var.deletion_protection ? "${var.cluster_name}-postgres-final" : null
  auto_minor_version_upgrade = true
  copy_tags_to_snapshot      = true
}
