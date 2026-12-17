# Routing and Internet Gateway

## Objective
Configure separate routing tables for the public
and private subnets.

## Internet Gateway
Created Cloud5hield-IGW and attached it to the VPC.

## Public Route Table

| Destination | Target |
|---|---|
| 10.0.0.0/16 | Local |
| 0.0.0.0/0 | Internet Gateway |

## Private Route Table

| Destination | Target |
|---|---|
| 10.0.0.0/16 | Local |

## Results
The public subnet has a route to the internet,
while the private subnet remains isolated from
direct internet access.
