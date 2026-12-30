output "api_dns_name" {
  description = "Point the API's domain name (a CNAME or Route 53 alias) here."
  value       = aws_lb.api.dns_name
}

output "ecr_repositories" {
  description = "Push the two images here (then pin them by digest in app_image / model_image)."
  value       = { for k, repo in aws_ecr_repository.images : k => repo.repository_url }
}

output "secrets_to_fill" {
  description = "Secrets an operator must fill once (aws secretsmanager put-secret-value), before the first deploy."
  value       = [for s in aws_secretsmanager_secret.app : s.name]
}
