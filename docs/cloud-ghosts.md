# Cloud Ghosts

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · **Cloud Ghosts** |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Oddjob can launch Ghosts on AWS, Google Cloud, Azure and DigitalOcean, change
their addresses and terminate them. Set up an account first:
[Cloud permissions](cloud-permissions.md).

> The Google Cloud, Azure and DigitalOcean support is tested against fake APIs
> only. Before you rely on one, try a launch, an address cycle and a terminate,
> and check the provider's console.

## Launch one

**Ghosts → Deploy a Ghost → Deploy to the cloud**. Choose the provider, region
and count. The project's own account is used if it has one, otherwise the site's.

Oddjob refuses before launching anything if:

- it cannot reach the server URL the Ghosts would dial, or that URL's
  certificate does not verify while **Ghosts skip TLS verification** is off;
- the count is more than the free addresses in the region.

A Ghost that has not connected ten minutes after launch is marked "never
connected".

## What you can do with it

- **Cycle its address** on demand, when a target blocks it, or on a schedule.
- **Autoscale** between a floor and a ceiling, over one or several clouds, under
  each account's instance cap. See [Autoscaling](#autoscaling). Autoscaled Ghosts that fall a minor release behind
  are replaced, unless you turn that off.
- **Kill it.** That terminates the instance and releases its address.
- **Run your own commands after launch**, as root on the instance, with the
  project's post-install hook.
- **Limit its memory** with **Ghost memory limit (MiB)** on the account. Blank
  sizes it from the instance.

A Ghost keeps the account and region it was launched with, so changing an account
later does not strand it.

## Autoscaling

**Ghosts → Autoscaling** has one policy for the project's whole fleet: minimum,
maximum, hours of work, and which clouds to use. Site config has a default for
projects with neither a policy nor a cloud account of their own. Each cloud uses
the project's account, else the site's, and can have its own cap, regions and
instance type.

- **Automatic** picks a cloud for each launch: one that serves a region the
  queued work names (region routing only), else the one with the fewest Ghosts,
  then the lower estimated price, then the most free addresses. A cloud whose
  launch failed is left alone for 5 minutes, doubling up to an hour.
- **Manual split** follows percentages that sum to 100, set with the markers on
  one bar. What a cloud cannot take goes to the others in proportion, and comes
  back as Ghosts are launched and replaced. No Ghost is stopped to match a new
  split. Scale-down and recycling take idle Ghosts of the cloud furthest over its
  share first.

Each decision is listed with its reason. A policy never raises an account's
instance cap or passes its address quota. Prices are estimates from the table in
`backend/app/fleets/prices.py`.

Until you save a policy, each account keeps its own autoscale settings, so an
upgrade changes no fleet. A cloud account added later shows as "available, not
enabled" and launches nothing until you enable it.

With or without a policy, a launch that fails, or a Ghost that never connects, is
not counted as a Ghost. The next try waits 5 minutes, doubling up to an hour, so
a broken account cannot launch in a loop. Saving changed account settings, or an
access test that passes, ends the wait. **Try now** beside the wait makes one try
at once, at most once a minute, and only if the fleet needs a Ghost and is under
its maximum. If it fails, the next wait is longer. Only a signed-in person can do
any of these; an API key or a model that saves or tests the account leaves the
wait as it is.

## What Oddjob creates

| | AWS | Google Cloud | Azure | DigitalOcean |
|---|---|---|---|---|
| Instance | EC2, Amazon Linux | Ubuntu 24.04 | Ubuntu 24.04 | Droplet, Ubuntu 24.04 |
| Default region | the account's | `us-central1` | `eastus` | `nyc3` |
| Default size | the account's | `e2-medium` | `Standard_B2s` | `s-2vcpu-2gb` |
| Address | Elastic IP | ephemeral external IP | static public IP | Reserved IP |
| Marked by | tag `oddjob=ghost` | labels and VPC `oddjob-<id>` | resource group `oddjob-<id>` | tag and project `oddjob-<id>` |

`<id>` is derived from `ODDJOB_SECRET`. Oddjob deletes only what carries its
mark, so changing that secret orphans what it made on those three providers.

**Inbound ports 80, 443, 8000, 8080, 8443, 9443 and 10000 are open to the
internet** on every cloud Ghost, for callbacks and a decoy page. Oddjob adds no
rule for SSH. If you supply your own network or security group, keep it at least
that narrow.

## IPv6

Off by default. Turn on **Give new ghosts IPv6 as well** on the cloud account
and add the [extra permissions](cloud-permissions.md). It applies to Ghosts
launched from then on.

| | What a launch adds |
|---|---|
| AWS | A VPC `oddjob-ghost-ipv6` in the region, and one IPv6 address on the instance |
| Google Cloud | A network `oddjob-<id>-v6` with a subnet in the region, and an external IPv6 address |
| Azure | A virtual network `oj-<id>-<region>-v6`, and a second public IP, which counts against the quota |
| DigitalOcean | IPv6 on the Droplet |

- **Your networks are not changed.** A subnet named on the account is used if it
  has IPv6 already. If not, the Ghost launches with IPv4 only.
- **A launch does not fail for want of IPv6.** The Ghost starts with IPv4 only and
  its card says why.
- **Inbound IPv6 opens the same ports as IPv4**, and no others.
- **An IP cycle changes only the IPv4 address.** Relaunch the Ghost for a new IPv6
  one.
- Azure gives a public IPv6 address of its own. It is deleted with the Ghost.

These calls are tested against stand-ins, not against real accounts.

## Provider notes

**AWS**

- On the first launch in a region, Oddjob creates the default VPC if there is
  none, and a security group called `oddjob-ghost-inbound`. If the Elastic IP
  quota is under 20 and nobody has asked for more, it asks for 20. AWS approves
  that in its own time.
- An account's subnet, security group, key pair and AMI apply only in its default
  region. Elsewhere a Ghost gets the default VPC, no key pair and the current
  Amazon Linux image.
- If you make the security group yourself, tag it `oddjob=ghost`, so that Oddjob
  can add ports to it.
- Every ten minutes, Oddjob releases tagged addresses and deletes tagged
  interfaces that nothing uses. It never touches an untagged one.

**Google Cloud**

- A cycle replaces the external address, so nothing is reserved.
- Instances get no service account.
- An account's project cannot change while it has live Ghosts.

**Azure**

- Operations are slower, so a scheduled rotation covers fewer Ghosts per pass.
- Each VM gets a generated SSH key that is thrown away.
- An account's subscription cannot change while it has live Ghosts.

**DigitalOcean**

- A Reserved IP changes only inbound traffic, so a small service on the Droplet
  sends outbound traffic through it too. After your first launch, check that the
  address a target sees changes on a cycle.
- The Droplet's metadata service answers without a special header, and holds the
  user-data. Anything on the Droplet can read it.

Only AWS asks for a quota increase. The others refuse a count above their limit.
