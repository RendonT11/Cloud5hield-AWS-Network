output "vpc_id" {
  value = aws_vpc.main.id
}

output "web_url" {
  value = "http://${aws_instance.web.public_ip}"
}

output "application_url" {
  value = "http://${aws_instance.web.public_ip}/app/"
}

output "private_app_ip" {
  value = aws_instance.app.private_ip
}

output "flow_log_group" {
  value = aws_cloudwatch_log_group.flow.name
}

output "dashboard_name" {
  value = aws_cloudwatch_dashboard.network.dashboard_name
}
