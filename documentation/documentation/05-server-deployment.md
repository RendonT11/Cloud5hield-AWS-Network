# Server Deployment

## Objective
Deploy and connect public and private EC2 instances
within the Cloud5hield VPC.

## Server Configuration

| Setting | Web Server | App Server |
|---|---|---|
| Name | Cloud5hield-Web | Cloud5hield-App |
| OS | Amazon Linux 2023 | Amazon Linux 2023 |
| Instance Type | t3.micro | t3.micro |
| Private IP | 10.0.1.38 | 10.0.2.109 |
| Public IP Enabled | Yes | No |
| Software | NGINX | Python HTTP Server |
| Port | 80 | 8080 |

## Security
- Encrypted EBS storage
- IMDSv2 required
- IAM-based access through SSM Session Manager
- Separate security groups
- No inbound SSH access

## Connectivity Tests

| Test | Result |
|---|---|
| Public server internet access | Passed |
| Private server NAT connectivity | Passed |
| Web to App on port 8080 | Passed |
| Web to App on port 80 | Blocked as expected |
| NGINX reverse proxy connection | Passed |

## Results
Successfully deployed a two tier cloud architecture.
The public NGINX server forwards application requests
to the private server through the internal VPC network.

HTTP is used for controlled lab testing.
