terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "region" {
  default = "us-east-1"
}

variable "korisec_postgres_password" {
  type      = string
  sensitive = true
}

variable "korisec_api_key" {
  type      = string
  sensitive = true
}

output "control_plane_endpoint" {
  value = "https://${aws_lb.control_plane.dns_name}"
}
