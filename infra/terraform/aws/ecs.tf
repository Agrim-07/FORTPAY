# FortPay on ECS Fargate (AWS runs the servers; we give it container images). Each task runs two containers:
# the app and the risk model as a "sidecar" (part 5), which the app reaches on localhost:8000, so the model has no
# network address anyone else could call.

resource "aws_ecs_cluster" "main" {
  name = var.name
  setting {
    name  = "containerInsights"
    value = "enhanced"
  }
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/${var.name}/app"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.logs.arn
}

locals {
  secret_env = {
    FORTPAY_JWT_KEY     = aws_secretsmanager_secret.app["jwt-key"].arn
    FORTPAY_OTP_PEPPER  = aws_secretsmanager_secret.app["otp-pepper"].arn
    FORTPAY_TOTP_KEY    = aws_secretsmanager_secret.app["totp-encryption-key"].arn
    FORTPAY_WEBHOOK_KEY = aws_secretsmanager_secret.app["webhook-key"].arn
    STRIPE_SECRET_KEY   = aws_secretsmanager_secret.app["gateway-api-key"].arn
    # RDS's own secret is JSON {"username": ..., "password": ...}: ":password::" picks the one field
    DB_PASSWORD            = "${aws_db_instance.main.master_user_secret[0].secret_arn}:password::"
    FORTPAY_REDIS_PASSWORD = aws_secretsmanager_secret.redis.arn
  }

  # Settings shared by both containers: nothing can write to the image's files, no root, no extra Linux powers.
  hardened = {
    readonlyRootFilesystem = true
    privileged             = false
    linuxParameters        = { capabilities = { drop = ["ALL"] }, initProcessEnabled = true }
  }

  app_container = merge(local.hardened, {
    name         = "app"
    image        = var.app_image
    essential    = true
    user         = "10001" # the non-root user made in the Dockerfile
    portMappings = [{ containerPort = 8080, protocol = "tcp" }]
    environment = [
      { name = "SPRING_PROFILES_ACTIVE", value = "prod" },
      # require = always encrypted (and rds.force_ssl refuses anything else). verify-full would also check the
      # server's certificate, which needs Amazon's RDS CA bundle inside the image: ISSUE-016.
      { name = "DB_URL", value = "jdbc:postgresql://${aws_db_instance.main.endpoint}/fortpay?sslmode=require" },
      { name = "DB_USER", value = aws_db_instance.main.username },
      { name = "FORTPAY_GATEWAY", value = "stripe" },
      { name = "FORTPAY_RATE_STORE", value = "redis" },
      { name = "FORTPAY_REDIS_URL", value = "rediss://${aws_elasticache_replication_group.rate_limits.primary_endpoint_address}:6379" },
      { name = "FORTPAY_FRAUD_SCORER_URL", value = "http://localhost:8000" },
      { name = "FORTPAY_AUDIT_LOG", value = "/tmp/audit.json" }, # the only writable place (a tmpfs, see mountPoints)
    ]
    secrets     = [for name, arn in local.secret_env : { name = name, valueFrom = arn }]
    mountPoints = [{ sourceVolume = "tmp", containerPath = "/tmp", readOnly = false }]
    dependsOn   = [{ containerName = "risk-model", condition = "HEALTHY" }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.app.name
        awslogs-region        = var.region
        awslogs-stream-prefix = "app"
      }
    }
  })

  model_container = merge(local.hardened, {
    name      = "risk-model"
    image     = var.model_image
    essential = true
    user      = "10002"
    healthCheck = {
      command  = ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=2)"]
      interval = 10
      retries  = 5
    }
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.app.name
        awslogs-region        = var.region
        awslogs-stream-prefix = "risk-model"
      }
    }
  })
}

resource "aws_ecs_task_definition" "app" {
  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 2048
  execution_role_arn       = aws_iam_role.execution.arn # used by ECS to pull images and read secrets at start
  task_role_arn            = aws_iam_role.task.arn      # used by the running app: deliberately allowed nothing
  container_definitions    = jsonencode([local.app_container, local.model_container])

  volume {
    name = "tmp" # an in-memory scratch disk, gone when the task stops
  }

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
}

resource "aws_ecs_service" "app" {
  name                   = var.name
  cluster                = aws_ecs_cluster.main.id
  task_definition        = aws_ecs_task_definition.app.arn
  desired_count          = var.app_count
  launch_type            = "FARGATE"
  platform_version       = "LATEST"
  enable_execute_command = false # no shell into running payment tasks; debugging goes through logs

  network_configuration {
    subnets          = aws_subnet.app[*].id
    security_groups  = [aws_security_group.app.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.app.arn
    container_name   = "app"
    container_port   = 8080
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true # a release that fails its health checks is rolled back by itself
  }

  depends_on = [aws_lb_listener.https]
}

# ---------------------------------------------------------------- ECR: where the images live
resource "aws_ecr_repository" "images" {
  for_each             = toset(["app", "risk-model"])
  name                 = "${var.name}/${each.key}"
  image_tag_mutability = "IMMUTABLE" # a tag can't be moved to a different image later

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.data.arn
  }
}

resource "aws_ecr_lifecycle_policy" "images" {
  for_each   = aws_ecr_repository.images
  repository = each.value.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the last 30 images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 30 }
      action       = { type = "expire" }
    }]
  })
}
