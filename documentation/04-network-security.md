# Network Security

## Objective
Implement multiple layers of network security
using Security Groups and Network ACLs.

## Public Security Group
Name: Cloud5hield-Web-SG

| Protocol | Port | Source |
|---|---|---|
| TCP | 80 | Authorized public IP address |

## Private Security Group
Name: Cloud5hield-App-SG

| Protocol | Port | Source |
|---|---|---|
| TCP | 8080 | Cloud5hield-Web-SG |

## Private Network ACL
Name: Cloud5hield-Private-NACL

| Direction | Rule | Traffic | Action |
|---|---|---|---|
| Inbound | 90 | SSH | Deny |
| Inbound | 100 | All remaining traffic | Allow |
| Outbound | 100 | All traffic | Allow |

## Results
Configured subnet level and server level security.
The private application server's security group
permits new inbound application connections only
from the web server's security group.

Outbound traffic remains unrestricted during
initial deployment and testing.
