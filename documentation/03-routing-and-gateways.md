# Routing and Gateways

## Objective
Configure network routing and internet connectivity
for the public and private subnets.

## Internet Gateway
- Name: Cloud5hield-IGW
- Attached to Cloud5hield-VPC
- Provides direct internet connectivity for
  properly configured public resources.

## NAT Gateway
- Name: Cloud5hield-NAT
- Availability Mode: Zonal
- Subnet: Cloud5hield-Public
- Connectivity Type: Public
- Elastic IP: Allocated

The NAT gateway allows private servers to initiate
internet connections without accepting unsolicited
inbound internet connections.

## Public Route Table

| Destination | Target |
|---|---|
| 10.0.0.0/16 | Local |
| 0.0.0.0/0 | Cloud5hield-IGW |

## Private Route Table

| Destination | Target |
|---|---|
| 10.0.0.0/16 | Local |
| 0.0.0.0/0 | Cloud5hield-NAT |

## Results
Both subnets have separate route tables.
The public subnet has a direct internet route 
while the private subnet routes external traffic
through the NAT gateway.

Connectivity testing will be performed after
deploying the EC2 instances.
