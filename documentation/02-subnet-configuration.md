# Subnet Configuration

## Objective
Divide the VPC into two separate network segments
for public and private cloud resources.

## Configuration

| Subnet | CIDR Block | Availability Zone |
|---|---|---|
| Cloud5hield-Public | 10.0.1.0/24 | us-east-2a |
| Cloud5hield-Private | 10.0.2.0/24 | us-east-2a |

## Implementation
Created two subnets within the custom VPC using
separate, non-overlapping IP address ranges.

## Results
Both subnets were successfully created. Routing
and internet connectivity will be configured next.
