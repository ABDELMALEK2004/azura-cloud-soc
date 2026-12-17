output "account_id" { value = data.aws_caller_identity.current.account_id }
output "bastion_public_ip" { value = aws_eip.bastion.public_ip }
output "target_private_ip" { value = aws_instance.target.private_ip }
output "attacker_public_ip" { value = try(aws_instance.attacker[0].public_ip, null) }
output "data_bucket" { value = aws_s3_bucket.data.id }
output "trail_bucket" { value = aws_s3_bucket.trail.id }
output "guardduty_detector_id" { value = aws_guardduty_detector.main.id }
output "sns_topic_arn" { value = aws_sns_topic.alerts.arn }
output "flowlogs_group" { value = aws_cloudwatch_log_group.flow.name }
output "cloudtrail_group" { value = aws_cloudwatch_log_group.trail.name }
output "test_user_access_key_id" { value = aws_iam_access_key.test.id }
output "test_user_secret_access_key" {
  value     = aws_iam_access_key.test.secret
  sensitive = true
}
