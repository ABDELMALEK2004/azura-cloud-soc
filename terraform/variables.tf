variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "project" {
  type    = string
  default = "soclab"
}

variable "vpc_cidr" {
  type    = string
  default = "10.0.0.0/16"
}

variable "admin_cidr" {
  description = "Votre IP publique en /32, seule autorisée en SSH sur le bastion"
  type        = string
  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr doit être un CIDR valide et différent de 0.0.0.0/0."
  }
}

variable "ssh_public_key" {
  description = "Clé publique SSH (contenu de ~/.ssh/id_ed25519.pub)"
  type        = string
}

variable "alert_email" {
  description = "Adresse qui reçoit les alertes GuardDuty (confirmation SNS requise)"
  type        = string
}

variable "instance_type" {
  type    = string
  default = "t3.micro"
}

variable "min_alert_severity" {
  description = "Sévérité GuardDuty minimale déclenchant une alerte (1-8.9)"
  type        = number
  default     = 4
}

variable "enable_attacker" {
  description = "Déploie une 3e instance (soclab-attacker) dans son propre sous-réseau"
  type        = bool
  default     = true
}

variable "log_retention_days" {
  type    = number
  default = 90
}
