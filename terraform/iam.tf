# Utilisateur de test à faibles privilèges, en lecture seule (tests de détection).
resource "aws_iam_user" "test" {
  name          = "${var.project}-test-user"
  force_destroy = true
  tags          = { Purpose = "detection-testing" }
}

resource "aws_iam_user_policy" "test" {
  name = "${var.project}-test-user-policy"
  user = aws_iam_user.test.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadOnly"
        Effect   = "Allow"
        Action   = ["s3:ListAllMyBuckets", "s3:GetBucketAcl", "s3:GetBucketPolicy", "ec2:Describe*", "iam:List*", "iam:Get*", "sts:GetCallerIdentity"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_access_key" "test" {
  user = aws_iam_user.test.name
}

# Access Analyzer : détection des ressources partagées hors du compte
resource "aws_accessanalyzer_analyzer" "account" {
  analyzer_name = "${var.project}-analyzer"
  type          = "ACCOUNT"
}
