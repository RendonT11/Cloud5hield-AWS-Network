# Cloud5hield | AWS Security and Network Intelligence

Cloud5hield is a cloud networking and cybersecurity project that
combines secure AWS infrastructure, network monitoring, machine
learning, AI security analysis, and local network device discovery.

The project demonstrates practical skills in cloud computing,
network engineering, cybersecurity, software development,
and infrastructure as code.

## AWS Architecture

```mermaid
flowchart TD
    Client[Trusted Web Client]
    Internet[Internet]

    subgraph VPC["Cloud5hield VPC | 10.0.0.0/16"]
        IGW[Internet Gateway]

        subgraph Public["Public Subnet | 10.0.1.0/24"]
            Web["EC2 Web Server | NGINX"]
            NAT[Optional NAT Gateway]
        end

        subgraph Private["Private Subnet | 10.0.2.0/24"]
            App["EC2 Application Server | Python"]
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
    CW --> Dashboard[CloudWatch Dashboard]
    CW --> Alarm[Traffic Alarm]
    Alarm --> SNS[Amazon SNS]
    SNS --> Email[Email Notification]
    CW --> Analyzer[Python Traffic Analyzer]
    Analyzer --> ML[Isolation Forest]
    Analyzer --> AI[Local Qwen3 Security Analyst]
    ML --> Live[Cloud5hield Dashboard]
    AI --> Live
```

## Technologies

| Category | Technologies |
| --- | --- |
| Cloud | AWS, EC2, VPC, IAM |
| Networking | Subnets, routing, NAT, security groups |
| Monitoring | CloudWatch, VPC Flow Logs, SNS |
| Infrastructure | Terraform |
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| Machine Learning | Scikit-learn, Isolation Forest |
| Artificial Intelligence | Ollama, Qwen3 8B |
| Operating Systems | Linux, Windows, PowerShell |
| Version Control | Git, GitHub |

## Network Configuration

| Component | Configuration |
| --- | --- |
| AWS Region | us-east-2 |
| VPC | 10.0.0.0/16 |
| Public Subnet | 10.0.1.0/24 |
| Private Subnet | 10.0.2.0/24 |
| Web Server | Amazon Linux 2023, NGINX |
| Application Server | Amazon Linux 2023, Python |
| Instance Type | t3.micro |
| Server Management | AWS Session Manager |

## Security Implementation

1. Restricted public HTTP access to a trusted IPv4 address.
2. Isolated the application server in a private subnet.
3. Restricted application traffic to the web server security group.
4. Blocked inbound SSH access.
5. Configured a private subnet network ACL.
6. Enabled encrypted EC2 storage and IMDSv2.
7. Used IAM roles for AWS Systems Manager access.
8. Enabled network traffic logging with VPC Flow Logs.

## Network Monitoring

Implemented a CloudWatch dashboard containing four visualizations:

1. Accepted and rejected traffic.
2. Most frequently rejected TCP destination ports.
3. Top rejected source IP addresses.
4. Rejected traffic over time.

An initial monitoring query recorded 493 accepted and
115 rejected flow records.

Amazon SNS was configured to send email notifications
when the rejected traffic threshold was reached.

## Python Traffic Analyzer

Developed a Python application that retrieves AWS network
logs and analyzes traffic activity.

### Sample Analysis Results

| Metric | Result |
| --- | ---: |
| Retrieved records | 10,000 |
| Accepted records | 6,626 |
| Rejected records | 1,780 |
| Skipped records | 1,594 |
| Anomalous time windows | 5 |

These results represent a historical traffic analysis sample.
Rejected traffic and statistical anomalies do not necessarily
indicate cyberattacks.

## Machine Learning Detection

Implemented an Isolation Forest model using Scikit-learn
to identify unusual patterns in network activity.

The model analyzes traffic volume, rejection rates,
destination ports, and traffic sources.

## Local AI Security Analyst

![AI Security Analyst](Screenshots/ai_security_analyst.png)

Integrated Qwen3 8B through Ollama to interpret network
findings and generate readable security reports.

AI reports help identify activity that requires further
investigation and recommend additional security checks.

The AI model runs locally and does not automatically
modify network infrastructure.

## Live Monitoring Dashboard

![Cloud5hield Live Dashboard](Screenshots/live_dashboard.png)

Developed a web application that combines network traffic,
machine learning findings, and AI security reports.

### Features

1. Automatic AWS log collection every 60 seconds.
2. Dashboard refresh every 10 seconds.
3. Accepted and rejected traffic statistics.
4. Frequently rejected destination ports.
5. Possible port probing detection.
6. Machine learning anomaly detection.
7. AI generated security reports.

## Home Network Monitoring

Expanded Cloud5hield to include local network device discovery.

### Features

1. Automatic device discovery.
2. IP and MAC address identification.
3. Custom device names.
4. Recognized and unrecognized device classification.
5. Device activity history.
6. IP address change detection.

The initial prototype discovered six devices on an
authorized home network.

Device recognition does not automatically block devices
or determine whether they are malicious.

## Security Testing Results

| Test | Result |
| --- | --- |
| Authorized public web access | Passed |
| Application connectivity on TCP 8080 | Passed |
| Application connectivity blocked on TCP 80 | Passed |
| External SSH access blocked | Passed |
| Private subnet outbound connectivity | Passed |
| NGINX reverse proxy | Passed |
| VPC Flow Logs collection | Passed |
| CloudWatch alarm detection | Passed |
| SNS email notification | Passed |
| Controlled port probing detection | Passed |
| Automated detection tests | 3 of 3 passed |
| Live dashboard updates | Passed |
| AI report generation | Passed |

## Infrastructure as Code

Created a reusable Terraform configuration for the network,
security groups, EC2 servers, applications, logging,
dashboard, and notification system.

| Terraform Plan | Resources |
| --- | ---: |
| To add | 32 |
| To change | 0 |
| To destroy | 0 |

Terraform validation and planning completed successfully.

The Terraform configuration was not separately deployed
to avoid unnecessary resource duplication and costs.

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
8. [Python Traffic Analyzer](documentation/08-python-analyzer.md)
9. [Machine Learning](documentation/09-machine-learning.md)
10. [AI Integration](documentation/10-ai-integration.md)
11. [Live Monitoring Dashboard](documentation/11-live-dashboard.md)
12. [Security Testing](documentation/12-security-testing.md)
13. [Home Network Monitoring](documentation/13-home-network-monitoring.md)

## Source Code and Installation

View the [Python source code and setup guide](ai/).

## Project Screenshots

### Private Application Server

![Private Application](Screenshots/Screenshot%202026-12-17%20044245.png)

### CloudWatch Monitoring Dashboard

![CloudWatch Dashboard](Screenshots/cloudwatchdashboard01.webp.png)

![Traffic Analysis](Screenshots/cloudwatchdashboard02.webp.png)

### Terraform Validation

![Terraform Plan](Screenshots/terraformplan.png)

## Limitations

Cloud5hield is an educational lab and not a production
security platform. The AWS environment uses a single
Availability Zone and HTTP rather than HTTPS.

The NAT gateway was removed after testing to reduce costs.

Machine learning findings and AI reports require human
review. Local network discovery cannot detect every
connected device or inspect external router firewall logs.

## Future Improvements

1. Unified cloud and home network dashboard.
2. HTTPS implementation.
3. Infrastructure across multiple Availability Zones.
4. Historical security event database.
5. External threat intelligence integration.
6. Improved automated security notifications.

## Author

**Thomas Rendon**

Computer Science Student | Information Technology