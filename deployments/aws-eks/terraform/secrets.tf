resource "random_password" "db_app" {
  length           = 32
  special          = true
  override_special = "!#$%&*()-_=+[]{}<>:?"
}

resource "aws_secretsmanager_secret" "db_app" {
  name                    = "codewire/${var.cluster_name}/db-app"
  description             = "RDS PostgreSQL application credentials for ${var.cluster_name}"
  kms_key_id              = aws_kms_key.codewire.arn
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "db_app" {
  secret_id = aws_secretsmanager_secret.db_app.id
  secret_string = jsonencode({
    username = "codewire"
    password = random_password.db_app.result
  })
}

resource "random_password" "session_secret" {
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret" "session_secret" {
  name                    = "codewire/${var.cluster_name}/session-secret"
  description             = "Codewire SESSION_SECRET for ${var.cluster_name}"
  kms_key_id              = aws_kms_key.codewire.arn
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "session_secret" {
  secret_id = aws_secretsmanager_secret.session_secret.id
  secret_string = jsonencode({
    SESSION_SECRET = random_password.session_secret.result
  })
}

resource "random_id" "idp_signing_kek" {
  byte_length = 32
}

resource "aws_secretsmanager_secret" "idp_signing_keks" {
  name                    = "codewire/${var.cluster_name}/idp-signing-keks"
  description             = "IdP OIDC signing KEK v1 for ${var.cluster_name} (retain for backup)"
  kms_key_id              = aws_kms_key.codewire.arn
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "idp_signing_keks" {
  secret_id = aws_secretsmanager_secret.idp_signing_keks.id
  secret_string = jsonencode({
    v1 = random_id.idp_signing_kek.hex
  })
}

resource "random_id" "tenant_kek" {
  count       = local.enable_secrets_manager_keks ? 1 : 0
  byte_length = 32
}

resource "aws_secretsmanager_secret" "tenant_keks" {
  count = local.enable_secrets_manager_keks ? 1 : 0

  name                    = "codewire/${var.cluster_name}/tenant-keks"
  description             = "Tenant secret local-keyring KEK v1 for ${var.cluster_name} (losing this loses tenant secrets)"
  kms_key_id              = aws_kms_key.codewire.arn
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "tenant_keks" {
  count = local.enable_secrets_manager_keks ? 1 : 0

  secret_id = aws_secretsmanager_secret.tenant_keks[0].id
  secret_string = jsonencode({
    v1 = random_id.tenant_kek[0].hex
  })
}

resource "random_password" "admin_bootstrap" {
  length           = 24
  min_lower        = 2
  min_upper        = 2
  min_numeric      = 2
  min_special      = 2
  override_special = "!#$%&*()-_=+[]{}<>:?"
}

resource "aws_secretsmanager_secret" "admin_bootstrap" {
  name                    = "codewire/${var.cluster_name}/admin-bootstrap"
  description             = "Generated initial administrator password for ${var.cluster_name}"
  kms_key_id              = aws_kms_key.codewire.arn
  recovery_window_in_days = var.deletion_protection ? 30 : 0
}

resource "aws_secretsmanager_secret_version" "admin_bootstrap" {
  secret_id = aws_secretsmanager_secret.admin_bootstrap.id
  secret_string = jsonencode({
    password = random_password.admin_bootstrap.result
  })
}
