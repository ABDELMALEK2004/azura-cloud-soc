# ---------- GuardDuty ----------
resource "aws_guardduty_detector" "main" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "s3" {
  detector_id = aws_guardduty_detector.main.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "runtime" {
  detector_id = aws_guardduty_detector.main.id
  name        = "RUNTIME_MONITORING"
  status      = "ENABLED"
  additional_configuration {
    name   = "EC2_AGENT_MANAGEMENT"
    status = "ENABLED"
  }
}

# ---------- Security Hub (agrégation + CIS / FSBP) ----------
resource "aws_securityhub_account" "main" {
  enable_default_standards = false
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main]
}

resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${var.region}::standards/cis-aws-foundations-benchmark/v/3.0.0"
  depends_on    = [aws_securityhub_account.main]
}

# ---------- Alerting : EventBridge -> Lambda -> SNS ----------
resource "aws_sns_topic" "alerts" {
  name              = "${var.project}-alerts"
  kms_master_key_id = aws_kms_key.logs.id
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "archive_file" "formatter" {
  type        = "zip"
  source_dir  = "${path.module}/../lambda/alert_formatter"
  output_path = "${path.module}/build/alert_formatter.zip"
  excludes    = ["__pycache__"]
}

resource "aws_iam_role" "formatter" {
  name = "${var.project}-alert-formatter"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "formatter_logs" {
  role       = aws_iam_role.formatter.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "formatter" {
  role = aws_iam_role.formatter.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "sns:Publish", Resource = aws_sns_topic.alerts.arn },
      { Effect = "Allow", Action = ["kms:GenerateDataKey*", "kms:Decrypt"], Resource = aws_kms_key.logs.arn }
    ]
  })
}

resource "aws_cloudwatch_log_group" "formatter" {
  name              = "/aws/lambda/${var.project}-alert-formatter"
  retention_in_days = 30
}

resource "aws_lambda_function" "formatter" {
  function_name    = "${var.project}-alert-formatter"
  role             = aws_iam_role.formatter.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.formatter.output_path
  source_code_hash = data.archive_file.formatter.output_base64sha256
  timeout          = 15
  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
      MIN_SEVERITY  = tostring(var.min_alert_severity)
    }
  }
  depends_on = [aws_cloudwatch_log_group.formatter]
}

resource "aws_cloudwatch_event_rule" "guardduty" {
  name        = "${var.project}-guardduty-findings"
  description = "Findings GuardDuty >= sévérité minimale"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", var.min_alert_severity] }] }
  })
}

resource "aws_cloudwatch_event_target" "guardduty" {
  rule = aws_cloudwatch_event_rule.guardduty.name
  arn  = aws_lambda_function.formatter.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.formatter.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty.arn
}

# Règle temps réel (sans attendre GuardDuty) : rendu public d'un bucket S3
resource "aws_cloudwatch_event_rule" "s3_public" {
  name        = "${var.project}-s3-public-change"
  description = "Changement de policy/ACL/Public Access Block S3"
  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = ["PutBucketPolicy", "PutBucketAcl", "DeletePublicAccessBlock", "PutPublicAccessBlock"]
    }
  })
}

resource "aws_cloudwatch_event_target" "s3_public" {
  rule = aws_cloudwatch_event_rule.s3_public.name
  arn  = aws_lambda_function.formatter.arn
}

resource "aws_lambda_permission" "events_s3" {
  statement_id  = "AllowEventBridgeS3"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.formatter.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.s3_public.arn
}

# Règle temps réel : escalade de privilèges IAM
resource "aws_cloudwatch_event_rule" "iam_privesc" {
  name        = "${var.project}-iam-privesc"
  description = "Attachement de policy / création de clés d'accès"
  event_pattern = jsonencode({
    source        = ["aws.iam"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = ["AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy", "CreateAccessKey", "CreatePolicyVersion", "AddUserToGroup", "UpdateAssumeRolePolicy"]
    }
  })
}

resource "aws_cloudwatch_event_target" "iam_privesc" {
  rule = aws_cloudwatch_event_rule.iam_privesc.name
  arn  = aws_lambda_function.formatter.arn
}

resource "aws_lambda_permission" "events_iam" {
  statement_id  = "AllowEventBridgeIAM"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.formatter.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.iam_privesc.arn
}

# ---------- Alarmes CloudWatch (CIS 4.x) via metric filters ----------
locals {
  cis_filters = {
    root-usage       = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
    console-no-mfa   = "{ ($.eventName = \"ConsoleLogin\") && ($.additionalEventData.MFAUsed != \"Yes\") && ($.responseElements.ConsoleLogin = \"Success\") }"
    unauthorized-api = "{ ($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\") }"
    cloudtrail-tamper = "{ ($.eventName = StopLogging) || ($.eventName = DeleteTrail) || ($.eventName = UpdateTrail) }"
    sg-changes       = "{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) }"
  }
  cis_thresholds = {
    root-usage        = 1
    console-no-mfa    = 1
    unauthorized-api  = 5
    cloudtrail-tamper = 1
    sg-changes        = 1
  }
}

resource "aws_cloudwatch_log_metric_filter" "cis" {
  for_each       = local.cis_filters
  name           = "${var.project}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = each.value
  metric_transformation {
    name      = each.key
    namespace = "${var.project}/CIS"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "cis" {
  for_each            = local.cis_filters
  alarm_name          = "${var.project}-${each.key}"
  namespace           = "${var.project}/CIS"
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = local.cis_thresholds[each.key]
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  depends_on          = [aws_cloudwatch_log_metric_filter.cis]
}

# ---------- Dashboard SOC ----------
resource "aws_cloudwatch_dashboard" "soc" {
  dashboard_name = "${var.project}-soc"
  dashboard_body = jsonencode({
    widgets = [
      {
        type = "metric", x = 0, y = 0, width = 12, height = 6
        properties = {
          title  = "Alarmes CIS (5 min)"
          region = var.region
          stat   = "Sum"
          period = 300
          metrics = [for k in keys(local.cis_filters) : ["${var.project}/CIS", k]]
        }
      },
      {
        type = "log", x = 12, y = 0, width = 12, height = 6
        properties = {
          title  = "Top IP rejetées (Flow Logs)"
          region = var.region
          query  = "SOURCE '${aws_cloudwatch_log_group.flow.name}' | filter action = 'REJECT' | stats count(*) as hits by srcAddr | sort hits desc | limit 10"
        }
      },
      {
        type = "log", x = 0, y = 6, width = 24, height = 6
        properties = {
          title  = "Erreurs AccessDenied par utilisateur"
          region = var.region
          query  = "SOURCE '${aws_cloudwatch_log_group.trail.name}' | filter errorCode like /AccessDenied|Unauthorized/ | stats count(*) as n by userIdentity.arn, eventName | sort n desc | limit 20"
        }
      }
    ]
  })
}
