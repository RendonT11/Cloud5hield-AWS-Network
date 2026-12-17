# Cloud5hield - Infrastructure as Code

Terraform configuration for a two-tier AWS network in
the us-east-2 region.

## Infrastructure
- VPC and public/private subnets
- Internet and NAT gateways
- Route tables
- Security groups and network ACL
- EC2 web and application servers
- IAM roles and Session Manager
- VPC Flow Logs
- CloudWatch dashboard and metric alarm
- Amazon SNS email notifications

## Validation Results
- Terraform version: 1.14.5
- AWS provider version: 6.75.0
- Terraform validate: Successful
- Terraform plan: 32 to add, 0 to change, 0 to destroy

## Variables
- allowed_web_cidr: Trusted public IPv4 address with /32
- alert_email: Security notification email address

## Usage
Run terraform init, terraform validate, and terraform plan.
Provide your own trusted IP address and notification email.

## Limitations
This is a single-Availability-Zone educational lab.
The web application uses HTTP rather than HTTPS.
The Terraform configuration was validated and planned,
but not deployed separately to avoid duplicate AWS costs.

The automated version uses a metric filter and metric
alarm rather than the manually configured log alarm.

## Cost Warning
Review AWS charges before deploying. NAT gateways,
EC2 instances, public IPv4 addresses, and monitoring
services may incur ongoing charges.
