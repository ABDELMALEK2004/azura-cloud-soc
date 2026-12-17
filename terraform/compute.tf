data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-*-x86_64"]
  }
}

resource "aws_key_pair" "lab" {
  key_name   = "${var.project}-key"
  public_key = var.ssh_public_key
}

resource "aws_iam_role" "ec2_ssm" {
  name = "${var.project}-ec2-ssm"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.ec2_ssm.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "ec2" {
  name = "${var.project}-ec2-profile"
  role = aws_iam_role.ec2_ssm.name
}

locals {
  hardened_root = {
    volume_type = "gp3"
    volume_size = 8
    encrypted   = true
  }
}

resource "aws_instance" "bastion" {
  ami                         = data.aws_ami.al2023.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.bastion.id]
  key_name                    = aws_key_pair.lab.key_name
  iam_instance_profile        = aws_iam_instance_profile.ec2.name
  associate_public_ip_address = true
  monitoring                  = true

  metadata_options {
    http_tokens   = "required" # IMDSv2 obligatoire
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type = local.hardened_root.volume_type
    volume_size = local.hardened_root.volume_size
    encrypted   = local.hardened_root.encrypted
  }

  tags = { Name = "${var.project}-bastion", Role = "bastion" }
}

resource "aws_eip" "bastion" {
  instance = aws_instance.bastion.id
  domain   = "vpc"
  tags     = { Name = "${var.project}-bastion-eip" }
}

resource "aws_instance" "target" {
  ami                    = data.aws_ami.al2023.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.private.id
  vpc_security_group_ids = [aws_security_group.target.id]
  key_name               = aws_key_pair.lab.key_name
  iam_instance_profile   = aws_iam_instance_profile.ec2.name
  monitoring             = true

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type = local.hardened_root.volume_type
    volume_size = local.hardened_root.volume_size
    encrypted   = local.hardened_root.encrypted
  }

  tags = { Name = "${var.project}-target", Role = "target" }
}

resource "aws_instance" "attacker" {
  count                       = var.enable_attacker ? 1 : 0
  ami                         = data.aws_ami.al2023.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.attacker.id
  vpc_security_group_ids      = [aws_security_group.attacker.id]
  key_name                    = aws_key_pair.lab.key_name
  iam_instance_profile        = aws_iam_instance_profile.ec2.name
  associate_public_ip_address = true

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    volume_type = local.hardened_root.volume_type
    volume_size = local.hardened_root.volume_size
    encrypted   = local.hardened_root.encrypted
  }

  user_data = <<-EOT
    #!/bin/bash
    dnf install -y nmap git python3-pip awscli
    pip3 install paramiko
  EOT

  tags = { Name = "${var.project}-attacker", Role = "attacker" }
}
