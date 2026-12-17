variable "alert_email" {
  description = "Email address for security notifications"
  type        = string
  sensitive   = true
}

resource "aws_cloudwatch_log_metric_filter" "rejected" {
  name           = "Cloud5hield-Rejected-Flows"
  log_group_name = aws_cloudwatch_log_group.flow.name

  pattern = "[version, accountid, interfaceid, srcaddr, dstaddr, srcport, dstport, protocol, packets, bytes, start, end, action = REJECT, logstatus]"

  metric_transformation {
    name          = "RejectedFlows"
    namespace     = "Cloud5hield/IaC"
    value         = "1"
    default_value = 0
  }
}

resource "aws_sns_topic" "alerts" {
  name_prefix = "Cloud5hield-Security-Alerts-"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "sns:*"
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Effect = "Allow"
        Principal = {
          Service = "cloudwatch.amazonaws.com"
        }
        Action   = "sns:Publish"
        Resource = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
          ArnEquals = {
            "aws:SourceArn" = "arn:aws:cloudwatch:us-east-2:${data.aws_caller_identity.current.account_id}:alarm:Cloud5hield-IaC-High-Rejected-Traffic"
          }
        }
      }
    ]
  })
}

resource "aws_cloudwatch_metric_alarm" "rejected" {
  alarm_name          = "Cloud5hield-IaC-High-Rejected-Traffic"
  alarm_description   = "Alerts when rejected flow records reach 50 in five minutes."
  namespace           = "Cloud5hield/IaC"
  metric_name         = "RejectedFlows"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  datapoints_to_alarm = 1
  period              = 300
  statistic           = "Sum"
  threshold           = 50
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]

  depends_on = [
    aws_cloudwatch_log_metric_filter.rejected,
    aws_sns_topic_policy.alerts
  ]
}
