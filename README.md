# Cloud5hield | AWS Network Security Infrastructure

A hands-on cloud networking and security project designed to
simulate a two-tier application environment using Amazon Web
Services (AWS).

Cloud5hield demonstrates network segmentation, secure server
access, traffic monitoring, automated security notifications,
and infrastructure as code.

## Architecture

```mermaid
flowchart TD
    Client[Trusted Web Client]
    Internet[Internet]
    subgraph VPC["Cloud5hield VPC - 10.0.0.0/16"]
        IGW[Internet Gateway]
        subgraph Public["Public Subnet - 10.0.1.0/24"]
            Web[EC2 Web Server - NGINX]
            NAT[NAT Gateway]
        end
        subgraph Private["Private Subnet - 10.0.2.0/24"]
            App[EC2 Application Server - Python]
        end

        IGW --> Web
        Web -->|TCP 8080| App
        App -->|Outbound Internet Access| NAT
        NAT --> IGW
    end

    Client -->|HTTP 80| IGW
    IGW --> Internet
    Web -.-> Logs[VPC Flow Logs]
    App -.-> Logs
    Logs --> CW[Amazon CloudWatch]
    CW --> Dashboard[Monitoring Dashboard]
    CW --> Alarm[Traffic Alarm]
    Alarm --> SNS[Amazon SNS]
    SNS --> Email[Email Notification]
```

## Technologies

- Amazon Web Services
- Amazon VPC
- Amazon EC2
- AWS IAM
- AWS Systems Manager
- Amazon CloudWatch
- Amazon SNS
- Terraform
- Linux
- NGINX
- Python
- Git and GitHub

## Network Configuration

| Component | Configuration |
|---|---|
| AWS Region | us-east-2 |
| VPC | 10.0.0.0/16 |
| Public Subnet | 10.0.1.0/24 |
| Private Subnet | 10.0.2.0/24 |
| Web Server | Amazon Linux 2023, NGINX |
| Application Server | Amazon Linux 2023, Python |
| Instance Type | t3.micro |
| Server Management | AWS Session Manager |

## Security Implementation

- Restricted public HTTP access to a trusted IPv4 address.
- Isolated the application server in a private subnet.
- Allowed application traffic only from the web server security group.
- Blocked inbound SSH access.
- Configured a private subnet network ACL.
- Enabled encrypted EC2 storage and IMDSv2.
- Used IAM roles for AWS Systems Manager access.
- Monitored accepted and rejected traffic with VPC Flow Logs.

## Security Testing Results

| Test | Result |
|---|---|
| Public web server accessibility | Passed |
| Web-to-application connectivity on TCP 8080 | Passed |
| Web-to-application connectivity blocked on TCP 80 | Passed |
| External SSH connectivity blocked | Passed |
| Private subnet outbound internet connectivity | Passed |
| NGINX reverse proxy to private application | Passed |
| VPC Flow Logs collection | Passed |
| CloudWatch alarm detection | Passed |
| Controlled SNS email notification test | Passed |

## Network Monitoring

Created a CloudWatch dashboard containing four visualizations:

1. Accepted vs rejected traffic
2. Most targeted TCP ports
3. Top rejected source IP addresses
4. Rejected traffic over time

A sample monitoring query recorded 493 accepted and 115 rejected
flow records. Rejected records indicate blocked traffic, not
necessarily confirmed cyberattacks.

An alarm was configured to notify administrators through Amazon
SNS when the rejected traffic threshold was reached.

## Infrastructure as Code

Created a reusable Terraform configuration for the network,
security groups, EC2 servers, applications, logging,
dashboard, and notification system.

Terraform validation and planning completed successfully.

| Terraform Plan | Resources |
|---|---:|
| To add | 32 |
| To change | 0 |
| To destroy | 0 |

The Terraform configuration was not separately deployed to
avoid unnecessary AWS resource duplication and costs.

The Terraform implementation uses a metric filter and metric
alarm as an alternative to the original scheduled log alarm.

View the [Terraform configuration](terraform/).

## Project Documentation

1. [VPC Setup](documentation/01-vpc-setup.md)
2. [Subnet Configuration](documentation/02-subnet-configuration.md)
3. [Routing and Gateways](documentation/03-routing-and-gateways.md)
4. [Network Security](documentation/04-network-security.md)
5. [Server Deployment](documentation/05-server-deployment.md)
6. [Traffic Monitoring](documentation/06-traffic-monitoring.md)
7. [Security Alerts](documentation/07-security-alerts.md)

## Project Screenshots

### Private Application Server

Successful connection to the private application through
the public NGINX reverse proxy.

![Private Application](screenshots/Screenshot%202026-12-17%20041315.png)

### Network Monitoring Dashboard

Live visualization of accepted and rejected network traffic,
targeted TCP ports, and rejected traffic patterns.

![CloudWatch Dashboard](screenshots/cloudwatchdashboard01.webp.png)

![Traffic Analysis](screenshots/cloudwatchdashboard02.webp.png)

### Terraform Validation

Successful infrastructure plan containing 32 resources.

![Terraform Plan](screenshots/terraformplan.png)

## Limitations

Cloud5hield is an educational lab, not a production environment.
It uses a single Availability Zone, HTTP rather than HTTPS,
a demonstration Python application, and a test alert threshold.

Future improvements include HTTPS, multi-AZ infrastructure,
more restrictive outbound access, and refined security alerts.

## Author

Thomas Rendon

Computer Science Student | IT and Network Engineering
