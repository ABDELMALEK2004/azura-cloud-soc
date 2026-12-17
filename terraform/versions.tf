terraform {
  required_version = ">= 1.6"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.60" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
  }
  # Décommentez pour un état distant (recommandé en équipe)
  # backend "s3" {
  #   bucket         = "soclab-tfstate-<suffix>"
  #   key            = "azura-cloud-soc/terraform.tfstate"
  #   region         = "eu-north-1"
  #   dynamodb_table = "soclab-tflock"
  #   encrypt        = true
  # }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project   = var.project
      Owner     = "Azura Groupe - SOC"
      ManagedBy = "Terraform"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
