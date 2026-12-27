# Cloud permissions

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · **Cloud permissions (AWS, GCP, Azure, DigitalOcean)** · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Oddjob can launch and remove Ghosts in your cloud account. It needs a credential
with the permissions below and no more. How the launched Ghosts behave is in
[Cloud Ghosts](cloud-ghosts.md).

1. Create the credential for your provider: [AWS](#aws),
   [Google Cloud](#google-cloud), [Azure](#azure) or
   [DigitalOcean](#digitalocean).
2. Enter it under **Site Config → Cloud accounts** for every project, or
   **Project settings → Cloud accounts** for one.
3. Press **Test access**, then deploy one Ghost and terminate it.

The secret is sealed with `ODDJOB_SECRET`. No API or MCP call returns it.

> The AWS policy is checked against the code by a test. The other three lists
> come from the calls Oddjob makes and the providers' documentation, and have
> not been tried against real accounts. If a call is refused, the error names
> the missing permission.

## AWS

Create an IAM user for Oddjob with this policy, and give Oddjob its access key.
**Site Config → Cloud accounts** shows the same policy.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "Ghosts", "Effect": "Allow",
     "Action": [
       "ec2:RunInstances",
       "ec2:DescribeInstances",
       "ec2:DescribeImages",
       "ec2:DescribeVpcs",
       "ec2:DescribeSubnets",
       "ec2:DescribeSecurityGroups",
       "ec2:DescribeAddresses",
       "ec2:DescribeNetworkInterfaces",
       "ec2:DescribeRegions",
       "ec2:DescribeInstanceTypeOfferings",
       "ec2:AllocateAddress",
       "ec2:AssociateAddress",
       "ec2:DisassociateAddress",
       "ec2:ReleaseAddress"],
     "Resource": "*"},
    {"Sid": "TagOnCreateOnly", "Effect": "Allow",
     "Action": "ec2:CreateTags",
     "Resource": "*",
     "Condition": {"StringEquals": {"ec2:CreateAction": ["RunInstances", "AllocateAddress", "CreateSecurityGroup"]}}},
    {"Sid": "RemoveOnlyOurs", "Effect": "Allow",
     "Action": [
       "ec2:TerminateInstances",
       "ec2:DeleteNetworkInterface"],
     "Resource": "*",
     "Condition": {"StringEquals": {"ec2:ResourceTag/oddjob": "ghost"}}},
    {"Sid": "CreateOurSecurityGroup", "Effect": "Allow",
     "Action": "ec2:CreateSecurityGroup",
     "Resource": "arn:aws:ec2:*:*:security-group/*",
     "Condition": {"StringEquals": {"aws:RequestTag/oddjob": "ghost"}}},
    {"Sid": "SecurityGroupInAVpc", "Effect": "Allow",
     "Action": "ec2:CreateSecurityGroup",
     "Resource": "arn:aws:ec2:*:*:vpc/*"},
    {"Sid": "OpenOnlyOurSecurityGroup", "Effect": "Allow",
     "Action": "ec2:AuthorizeSecurityGroupIngress",
     "Resource": "*",
     "Condition": {"StringEquals": {"ec2:ResourceTag/oddjob": "ghost"}}},
    {"Sid": "DefaultVpcWhereMissing", "Effect": "Allow",
     "Action": "ec2:CreateDefaultVpc",
     "Resource": "*"},
    {"Sid": "ElasticIpQuota", "Effect": "Allow",
     "Action": [
       "servicequotas:GetServiceQuota",
       "servicequotas:GetAWSDefaultServiceQuota",
       "servicequotas:ListRequestedServiceQuotaChangeHistoryByQuota",
       "servicequotas:RequestServiceQuotaIncrease"],
     "Resource": "*"},
    {"Sid": "QuotaServiceRole", "Effect": "Allow",
     "Action": "iam:CreateServiceLinkedRole",
     "Resource": "*",
     "Condition": {"StringEquals": {"iam:AWSServiceName": "servicequotas.amazonaws.com"}}},
    {"Sid": "LatestAmazonLinux", "Effect": "Allow",
     "Action": "ssm:GetParameter",
     "Resource": "arn:aws:ssm:*::parameter/aws/service/ami-amazon-linux-latest/*"}
  ]
}
```

What the conditions do:

- Oddjob can tag a resource only while creating it.
- It can terminate, delete or open ports on only what carries `oddjob=ghost`.
- `CreateDefaultVpc` and the quota actions are used on a region's first launch.
  Without the quota actions, Oddjob assumes the AWS default of five Elastic IPs.
- Without `ec2:DescribeRegions`, only the account's default region is offered.

**Test access** uses `sts:GetCallerIdentity`, which needs no permission.

### AWS: IPv6

Only if **Give new ghosts IPv6 as well** is on, and the account names no subnet
of its own. Add this as a second policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "FindOurIpv6Network", "Effect": "Allow",
     "Action": [
       "ec2:DescribeInternetGateways",
       "ec2:DescribeRouteTables"],
     "Resource": "*"},
    {"Sid": "MakeOurIpv6Network", "Effect": "Allow",
     "Action": [
       "ec2:CreateVpc",
       "ec2:CreateSubnet",
       "ec2:CreateInternetGateway",
       "ec2:CreateRouteTable"],
     "Resource": [
       "arn:aws:ec2:*:*:vpc/*",
       "arn:aws:ec2:*:*:subnet/*",
       "arn:aws:ec2:*:*:internet-gateway/*",
       "arn:aws:ec2:*:*:route-table/*"],
     "Condition": {"StringEquals": {"aws:RequestTag/oddjob": "ghost"}}},
    {"Sid": "BuildOnlyInOurIpv6Network", "Effect": "Allow",
     "Action": [
       "ec2:CreateSubnet",
       "ec2:CreateRouteTable",
       "ec2:AttachInternetGateway",
       "ec2:CreateRoute",
       "ec2:AssociateRouteTable"],
     "Resource": "*",
     "Condition": {"StringEquals": {"ec2:ResourceTag/oddjob": "ghost"}}},
    {"Sid": "TagOurIpv6NetworkOnCreate", "Effect": "Allow",
     "Action": "ec2:CreateTags",
     "Resource": "*",
     "Condition": {"StringEquals": {"ec2:CreateAction": ["CreateVpc", "CreateSubnet", "CreateInternetGateway", "CreateRouteTable"]}}}
  ]
}
```

It creates one VPC per region, called `oddjob-ghost-ipv6`, with its own gateway,
route table and subnets. Oddjob can add subnets and routes only to that one. A
VPC, subnet, gateway or route table costs nothing and is not deleted.

## Google Cloud

1. Enable the Compute Engine API in the project.
2. Save this as `oddjob-role.yaml`, then create the role, a service account and
   its key:

```yaml
title: Oddjob Ghosts
stage: GA
includedPermissions:
  - compute.disks.create
  - compute.disks.setLabels
  - compute.firewalls.create
  - compute.firewalls.get
  - compute.firewalls.update
  - compute.globalOperations.get
  - compute.images.useReadOnly
  - compute.instances.addAccessConfig
  - compute.instances.create
  - compute.instances.delete
  - compute.instances.deleteAccessConfig
  - compute.instances.get
  - compute.instances.setLabels
  - compute.instances.setMetadata
  - compute.instances.setTags
  - compute.machineTypes.list
  - compute.networks.create
  - compute.networks.get
  - compute.networks.updatePolicy
  - compute.projects.get
  - compute.regions.get
  - compute.regions.list
  - compute.subnetworks.get
  - compute.subnetworks.use
  - compute.subnetworks.useExternalIp
  - compute.zoneOperations.get
```

```bash
gcloud iam roles create oddjobGhosts --project PROJECT --file oddjob-role.yaml
gcloud iam service-accounts create oddjob --project PROJECT
gcloud projects add-iam-policy-binding PROJECT \
  --member serviceAccount:oddjob@PROJECT.iam.gserviceaccount.com \
  --role projects/PROJECT/roles/oddjobGhosts
gcloud iam service-accounts keys create oddjob-key.json \
  --iam-account oddjob@PROJECT.iam.gserviceaccount.com
```

Paste the contents of `oddjob-key.json` into Oddjob, then delete the file.

**For IPv6**, add these. They are for a second network, `oddjob-<id>-v6`:

```yaml
  - compute.regionOperations.get
  - compute.subnetworks.create
```

## Azure

Save this as `oddjob-role.json` with your subscription ID in it:

```json
{
  "Name": "Oddjob Ghosts",
  "Description": "Launch and remove Oddjob Ghosts",
  "AssignableScopes": ["/subscriptions/SUBSCRIPTION"],
  "Actions": [
    "Microsoft.Resources/subscriptions/read",
    "Microsoft.Resources/subscriptions/locations/read",
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.Resources/subscriptions/resourceGroups/write",
    "Microsoft.Compute/virtualMachines/read",
    "Microsoft.Compute/virtualMachines/write",
    "Microsoft.Compute/virtualMachines/delete",
    "Microsoft.Compute/disks/read",
    "Microsoft.Compute/disks/write",
    "Microsoft.Compute/disks/delete",
    "Microsoft.Compute/locations/usages/read",
    "Microsoft.Compute/locations/vmSizes/read",
    "Microsoft.Compute/locations/operations/read",
    "Microsoft.Network/virtualNetworks/read",
    "Microsoft.Network/virtualNetworks/write",
    "Microsoft.Network/virtualNetworks/subnets/join/action",
    "Microsoft.Network/networkSecurityGroups/read",
    "Microsoft.Network/networkSecurityGroups/write",
    "Microsoft.Network/networkSecurityGroups/join/action",
    "Microsoft.Network/networkInterfaces/read",
    "Microsoft.Network/networkInterfaces/write",
    "Microsoft.Network/networkInterfaces/delete",
    "Microsoft.Network/networkInterfaces/join/action",
    "Microsoft.Network/publicIPAddresses/read",
    "Microsoft.Network/publicIPAddresses/write",
    "Microsoft.Network/publicIPAddresses/delete",
    "Microsoft.Network/publicIPAddresses/join/action",
    "Microsoft.Network/locations/usages/read",
    "Microsoft.Network/locations/operations/read"
  ]
}
```

```bash
az role definition create --role-definition oddjob-role.json
az ad sp create-for-rbac --name oddjob --role "Oddjob Ghosts" \
  --scopes /subscriptions/SUBSCRIPTION
```

**For IPv6** on a subnet of your own, add
`Microsoft.Network/virtualNetworks/subnets/read`. Oddjob's own network needs
nothing more.

Enter the tenant, subscription and client (`appId`) IDs in Oddjob, with the
`password` as the client secret.

## DigitalOcean

Under **API → Tokens**, create a token with custom scopes:

| Resource | Scopes |
|---|---|
| `account`, `regions`, `sizes`, `actions`, `image`, `vpc`, `ssh_key` | `read` |
| `droplet` | `create`, `read`, `delete` |
| `reserved_ip` | `create`, `read`, `update`, `delete` |
| `firewall` | `create`, `read`, `update` |
| `project`, `tag` | `create`, `read` |

IPv6 needs nothing more.
