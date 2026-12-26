# Oddjob

**Authorized penetration testing and red teaming only.** Nation-state
actors and criminal hacking groups, as defined under US law, are not
authorized to use this toolset. See [Authorized use](#authorized-use).

---

## What is this

Oddjob is where an engagement's data lives: projects, targets, services,
findings, credentials, captured web traffic and the reports that come out
of it. One place where "what do we know about this host" has one answer.

It owes its shape to [**lair-framework**](https://github.com/lair-framework/lair),
which got the important idea right years ago, that a team needs a shared
datastore for an engagement, not a folder of everyone's scan output. Lair
is where this starts from. What Oddjob adds is the rest: the parts of
every collaboration platform that were worth keeping, taken honestly and
put in one place: Faraday's importer breadth, Dradis's reporting,
Ghostwriter's engagement structure, the proxy-history handling you only
get from living in Burp... plus the things none of them do, like an agent
that can read and write the engagement, and Ghosts.

**You can use it two ways, and the second is optional:**

| | what you run | what you get |
|---|---|---|
| **As a reporter** | Oddjob alone | Import what your tools already produced. Triage, deduplicate, merge, write findings, author and export the report. Nothing of yours ever touches the target. |
| **As an active engagement** | Oddjob **+ Ghosts** | The above, plus enumeration you drive from the UI. Ghosts run the scanners, on your infrastructure, and the results import themselves. |

If you only ever import files, you never need a Ghost. The whole agent
side is additive and there is no degraded mode, no nagging, and no feature
that stops working because you did not deploy one.

### How the pieces fit

```
                      ┌───────────────────────────────┐
                      │            ODDJOB             │
                      │  ───────────────────────────  │
   you ──browser────► │  projects · targets · scope   │
                      │  findings · creds · web       │
                      │  reports · Slack · agent      │
                      │  the task queue               │
                      └───────────────┬───────────────┘
                                      │
                 ┌────────────────────┼────────────────────┐
                 │                    │                    │
            ┌────┴────┐          ┌────┴────┐          ┌────┴────┐
            │ GHOST 1 │          │ GHOST 2 │          │ GHOST 3 │
            │ us-east │          │   eu    │          │  japan  │
            └────┬────┘          └────┬────┘          └────┬────┘
                 │                    │                    │
            nmap masscan         nmap masscan         nmap masscan
            amass nuclei         amass nuclei         amass nuclei
            gobuster httpx       gobuster httpx       gobuster httpx
                 │                    │                    │
                 ▼                    ▼                    ▼
            ── the client's estate, from the egress you chose ──
```

Oddjob holds the queue. Ghosts ask for work, run it, and send results
back, which import themselves into the project. A Ghost **dials out**,
nothing listens on the internet, and nothing needs to be exposed to add
one.

Ghosts are **tied to a project**. A Ghost enrolled on ACME takes tasking
from ACME, and everything it finds lands in ACME. It cannot be borrowed
by another engagement.

→ **[Ghosts have their own README](ghost/README.md)** which includes what they are,
how to deploy one safely, and the rules about where they may be
installed.

---

## Authorized use

This is offensive tooling. It scans, enumerates, captures traffic and
stores credentials.

**Permitted:** authorized penetration testing, red team engagements,
security research on systems you own or have written permission to test,
and CTFs.

**Not permitted:** use by nation-state actors or criminal hacking groups,
and any activity that violates the Computer Fraud and Abuse Act or the
equivalent law in your jurisdiction. Running this against infrastructure
you have no written authorization to test is a crime in most countries,
and scope exists in this tool precisely because "I thought it was in
scope" is not a defence.

The project's scope lists are enforced, not advisory: a Ghost will refuse
a target outside them, and the refusal is recorded.

---

## Setup

### Docker (Recommended way)

Everything, including PostgreSQL and the migrations, in one command.

```bash
git clone https://github.com/xsecurity-ai/oddjob && cd oddjob
cp .env.example .env            # set POSTGRES_PASSWORD
docker compose up -d            # app + database, migrations applied on boot
open http://127.0.0.1:8000
```

First run creates the admin account. Everything after that needs a
session.

That is the whole install. You get PostgreSQL, the UI already built, and
the Ghost binaries for every platform built and ready to hand out.

### From a checkout, if you must

Useful for working *on* Oddjob; more moving parts than you want on an
engagement.

Oddjob runs on PostgreSQL only. Start the compose file's database and
point the backend at it:

```bash
cp .env.example .env            # set POSTGRES_PASSWORD
docker compose up -d db         # Postgres on 127.0.0.1:5433
export ODDJOB_DATABASE_URL=postgresql://oddjob:<password>@127.0.0.1:5433/oddjob

# API, which also serves the built UI; migrations are applied on startup
cd backend && uv run uvicorn app.main:app --reload

# UI in dev mode, hot reload, /api proxied to the backend
cd frontend && npm install && npm run dev
```

Without `ODDJOB_DATABASE_URL` the backend refuses to start and says how
to get a database. See [Running on PostgreSQL](#running-on-postgresql).

### Hooks

```bash
uv tool install pre-commit   # or: pipx install pre-commit
pre-commit install
```

Runs the same four linters CI runs — ruff, golangci-lint, ESLint,
hadolint — out of the same configs, plus TruffleHog and a check that
no credential or database is being committed. Each linter only wakes
up when a file in its language changed, so most commits touch two or
three of them.

A hook that disagrees with CI is worse than no hook, so these call the
same commands rather than a pre-commit mirror of each tool. That means
you need `uv`, Go, Node and Docker to commit in those areas — already
true of anyone who can run the tests.

```bash
pre-commit run --all-files   # the whole tree, not just what is staged
SKIP=go-lint git commit …    # skip one deliberately
```

### Before you expose it

Both ports bind to loopback. There is no rate limiting and no
brute-force lockout so put this behind a reverse proxy (e.g., nginx)
before changing that. It holds findings, credentials and captured
traffic including session cookies. Read [SECURITY.md](SECURITY.md).

---

## Ghosts

A Ghost is the **forward-deployed enumeration** half: a single static
binary that runs on *your* attack infrastructure, takes tasking from
Oddjob, runs the scanners, and sends the results home to import
themselves.

```bash
# In Oddjob: Ghosts → Deploy a Ghost. Copy the enrollment token, then:
docker run -d --name ghost --restart unless-stopped \
  --network host \
  --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN \
  --cap-add=NET_BIND_SERVICE --cap-add=SETUID --cap-add=SETGID \
  -e GHOST_SERVER=https://oddjob.internal \
  -e GHOST_ENROLL_TOKEN=ghost_... \
  -v ghost-state:/var/lib/ghost/work ghost-agent \
  run --name edge-01 --workdir /var/lib/ghost/work
```

**`--network host` is not decoration.** Leave it off and the Ghost sits on
a private bridge network: it cannot receive a reverse shell, an SSRF
callback or any other inbound connection, it reports an address that
appears in nobody's logs, and it cannot reach the other networks the host
is on. Scanning still works. Catching anything does not. The trade-off —
`NET_ADMIN` then applies to the host's network stack — is written out in
the [Ghost README](ghost/README.md).

**Ghosts go on infrastructure you control and nowhere else.** Never on a
host you have compromised. The reasoning, the deployment modes, the
routing policies and region configuration are all in the
**[Ghost README](ghost/README.md)** read it before deploying one.

### Standing-order nmap is `-sV -O -A`

The **nmap new hosts** standing order (`auto_nmap`, Top 100 or Full TCP)
queues each TCP scan with `aggressive: true`, so a new host gets OS
detection, traceroute and nmap's `default` scripts on top of the version
scan — alongside Oddjob's own curated `--script` set, not instead of it.
The Full profile's UDP pass is not aggressive; it sweeps nmap's top 100
UDP ports (a top list, not a full `-sU` sweep — nmap rate-limits UDP
against ICMP unreachables, so a hundred costs minutes per host, not
hours). Manual nmap tasks are unchanged unless they pass `aggressive`.
Per project, *Standing orders → OS detection* (`nmap_aggressive`, on by
default) turns it off.

### Agentic testing sessions

*Standing orders → Agentic testing* (`agentic_testing`, off by default, not
part of the kitchen sink). Once a host's scans are over — a port scan, and for
a web host a web scan and nuclei, with nothing still queued or owed — Oddjob
opens a session in which its own agent tests that one host further. Sessions
are listed under **AI → Sessions**; anything they wait for is under
**AI → Waiting Approvals**, where it can be approved or denied one at a time
or in bulk.

* Everything a session sends goes through a Ghost. With none online it waits
  and says so.
* Starting a session, hand-written requests, nuclei and fuzzing runs wait for
  a person, unless *Auto-approve agentic testing* (`agentic_auto_approve`,
  off by default) is on. Auto-approval does not widen scope, rules of
  engagement, deny rules or budgets, and a host shared with another project
  still asks.
* One session per host for each port scan, two running at a time per project.
* A Ghost with two or more slots always keeps one that scans may not fill, for
  AI work. A one-slot Ghost cannot: AI work goes first when the slot frees.

### Which NSE scripts a version scan runs

Every nmap task with `-sV` carries an NSE script set, chosen by the
task's `scripts` argument: `curated` (the default — Oddjob's set,
including `vuln` and the MySQL/MSSQL empty-password login checks),
`none` (no `--script` at all) or `banner` (`--script banner` only). On an
engagement whose rules say "version / banner only", queue with
`scripts: none` or `banner` — from the nmap dialog, `task_ghost`'s
`args`, or the API. With either, `aggressive` and an `extra` naming
`--script`, `-sC` or `-A` are refused before the task queues. Details in
the [Ghost README](ghost/README.md#nmap-which-nse-scripts-run); Ghosts
older than this ignore the argument and run the curated set.

`-O` needs raw sockets: an unprivileged Ghost runs `-sV -sC` and says OS
detection was skipped. **Ghosts need the current image for this** — an
older build ignores the flag and runs a plain `-sV` scan.

### Cloud Ghosts on AWS

Oddjob can launch Ghosts itself on AWS, or on DigitalOcean, Google Cloud
or Azure (see [below](#cloud-ghosts-on-digitalocean-google-cloud-and-azure)).
This section is AWS. There are two places to set an account: **Site Config →
Cloud accounts** (site admin), used by every project, and **Project
settings → Cloud accounts** (project admin), which overrides the site
account for that one engagement. Ghosts → Deploy a Ghost → Deploy to the
cloud launches on whichever applies; with neither set it
says where to configure one. A Ghost keeps the account it was launched
on, so changing or removing an override later does not strand it. The
instance ceiling is per account: the site account's is shared by every
project using it. Killing a cloud Ghost terminates its instance and
releases its address. Each instance gets a tagged
Elastic IP, which can be cycled on demand, on a block, or on a schedule.
Oddjob waits for an instance to be `running` before binding its address,
and terminates any instance that does not reach that point or cannot be
given one. On terminate it detaches the address, then releases it, with a
short retry. An address EC2 still refuses to release is recorded on the
Ghost (`cloud_eip_leaked`). A sweep every ten minutes retries those
addresses. It also releases unassociated addresses tagged `oddjob=ghost`
that no Ghost holds. It never touches an address tagged otherwise, or
one with no tags.

**Region.** The deploy dialog lists every region the account
can launch in (`ec2:DescribeRegions`, enabled or opted in), each with
its free Elastic IPs, and launches in the one chosen; the default is the
account's region. A Ghost records the region it was launched in, and its
IP cycles and its terminate go there. The account's subnet, security
group, key pair and pinned AMI are ids in its default region, so a Ghost
launched anywhere else gets that region's default VPC, no key pair, and
that region's current Amazon Linux image. A key without
`ec2:DescribeRegions` is offered only the default region, and the dialog
says why.

**First launch in a region.** Nothing has to be prepared there by hand.
Oddjob creates the default VPC if the region has none, creates the
`oddjob-ghost-inbound` security group (TCP 80, 443, 8000, 8080, 8443,
9443 and 10000 **open to the internet**, for the decoy page and
callbacks) and, if the Elastic IP quota is under 20 and none was ever
requested there, asks AWS for 20. AWS approves that on its own schedule.
Anything Oddjob could not do is noted on the Ghost. If you make the group
yourself, tag it `oddjob=ghost` so Oddjob can add ports to it.

**One Ghost, one Elastic IP: the count is capped at the free addresses
in the region.** Provision re-reads the quota and the addresses in use
when it is asked, under the region's lock, and refuses (409) a count
past the room ("only K Elastic IPs available in <region>; request fewer
or raise the quota") before anything is launched. If the quota cannot be
read, the AWS default of 5 is assumed and the refusal says so; if the
addresses cannot be counted at all, it refuses rather than guess.

Each instance is launched with an explicit primary network interface
(`DeleteOnTermination`, tagged `oddjob=ghost`), so terminating it removes
the interface too. After a terminate, Oddjob waits up to a minute for the
instance to reach `terminated` and deletes any interface of it still
`available`. The sweep deletes `available` interfaces tagged
`oddjob=ghost`, and never an untagged one or one in use.

**Provision refuses (409) before launching anything** if this server
cannot reach the Server URL the Ghosts would dial, or if that URL is
https with a certificate that does not verify while "Ghosts skip TLS
verification" is off. A Ghost that cannot connect cannot be fixed in
place. One that has still not made first contact ten minutes after launch
is flagged in the Ghost list ("never connected").

**Test access** in the dialog runs `sts:GetCallerIdentity`, which needs no
permission. If the policy also allows `servicequotas:GetServiceQuota`
(and `GetAWSDefaultServiceQuota`), it shows how much Elastic IP quota is
left as well.

Create an IAM user for Oddjob with this policy and nothing more:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Ghosts",
      "Effect": "Allow",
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
        "ec2:ReleaseAddress"
      ],
      "Resource": "*"
    },
    {
      "Sid": "TagOnCreateOnly",
      "Effect": "Allow",
      "Action": "ec2:CreateTags",
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "ec2:CreateAction": [
            "RunInstances",
            "AllocateAddress",
            "CreateSecurityGroup"
          ]
        }
      }
    },
    {
      "Sid": "RemoveOnlyOurs",
      "Effect": "Allow",
      "Action": [
        "ec2:TerminateInstances",
        "ec2:DeleteNetworkInterface"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "ec2:ResourceTag/oddjob": "ghost"
        }
      }
    },
    {
      "Sid": "CreateOurSecurityGroup",
      "Effect": "Allow",
      "Action": "ec2:CreateSecurityGroup",
      "Resource": "arn:aws:ec2:*:*:security-group/*",
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/oddjob": "ghost"
        }
      }
    },
    {
      "Sid": "SecurityGroupInAVpc",
      "Effect": "Allow",
      "Action": "ec2:CreateSecurityGroup",
      "Resource": "arn:aws:ec2:*:*:vpc/*"
    },
    {
      "Sid": "OpenOnlyOurSecurityGroup",
      "Effect": "Allow",
      "Action": "ec2:AuthorizeSecurityGroupIngress",
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "ec2:ResourceTag/oddjob": "ghost"
        }
      }
    },
    {
      "Sid": "DefaultVpcWhereMissing",
      "Effect": "Allow",
      "Action": "ec2:CreateDefaultVpc",
      "Resource": "*"
    },
    {
      "Sid": "ElasticIpQuota",
      "Effect": "Allow",
      "Action": [
        "servicequotas:GetServiceQuota",
        "servicequotas:GetAWSDefaultServiceQuota",
        "servicequotas:ListRequestedServiceQuotaChangeHistoryByQuota",
        "servicequotas:RequestServiceQuotaIncrease"
      ],
      "Resource": "*"
    },
    {
      "Sid": "QuotaServiceRole",
      "Effect": "Allow",
      "Action": "iam:CreateServiceLinkedRole",
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "iam:AWSServiceName": "servicequotas.amazonaws.com"
        }
      }
    },
    {
      "Sid": "LatestAmazonLinux",
      "Effect": "Allow",
      "Action": "ssm:GetParameter",
      "Resource": "arn:aws:ssm:*::parameter/aws/service/ami-amazon-linux-latest/*"
    }
  ]
}
```

`CreateTags` is limited to tags applied in the same call that creates the
resource, so the key cannot retag anything that already exists.
`TerminateInstances` and `DeleteNetworkInterface` only work on instances
and interfaces Oddjob tagged when it launched them. A key on the older
policy (without the two network-interface actions) still provisions and
terminates; only the interface check and sweep are skipped, with a log
line saying so.

### Cloud Ghosts on DigitalOcean, Google Cloud and Azure

These work like AWS: an account per provider, site-wide or per project,
pick the provider and region when deploying, cycle a Ghost's address on
demand, on a block or on a schedule, terminate, autoscale between a floor
and a ceiling under the account's instance cap, and a post-install hook. A
project can use several at once; each has its own autoscaling settings,
floor and cap. Deploys use AWS first when no provider is named. In the API
and MCP tools this is the `provider` argument (`aws`, `digitalocean`,
`gcp`, `azure`).

The secret (API token, key file or client secret) is sealed on the server
like the AWS secret key. No read returns it.

**They have been tested against fake APIs only, not against real
accounts.** Try one Ghost, one IP cycle and one terminate, and check the
provider's console, before relying on a provider.

**What Oddjob will touch.** Each install derives an 8-character id from
`ODDJOB_SECRET`. Everything it creates on these three carries it, and it
only deletes what does. Changing `ODDJOB_SECRET` orphans those resources.
(AWS is unchanged and uses the tag `oddjob=ghost`.)

**Inbound** is the same TCP ports as AWS, open to the internet, and nothing
else is added for SSH.

| | DigitalOcean | Google Cloud | Azure |
|---|---|---|---|
| Instance | Droplet, Ubuntu 24.04 | instance, Ubuntu 24.04 | VM, Ubuntu 24.04 |
| Default region / size | `nyc3` / `s-2vcpu-2gb` | `us-central1` / `e2-medium` | `eastus` / `Standard_B2s` |
| Address | Reserved IP | ephemeral external IP | Standard static public IP |
| Kept together by | tag and project `oddjob-<id>` | labels, own VPC `oddjob-<id>` | resource group `oddjob-<id>` |
| Optional overrides | image, VPC UUID, SSH key | image, subnetwork, extra network tag | image, subnet, security group |

An override you supply replaces what Oddjob would have made, including its
firewall rules where it names a network or security group: keep those no
wider than the defaults.

Differences from AWS:

- No automatic quota increase. Provision refuses a count past the room
  the provider reports.
- The size list is a short fixed list per provider.
- **DigitalOcean:** a Reserved IP only changes inbound traffic, so a small
  service on the Droplet routes outbound through it too. Check after the
  first deploy that the address a target sees changes on a cycle. The
  Droplet's metadata service (which holds user-data) needs no header.
- **Google Cloud:** a cycle removes and re-adds the access config, so there
  is nothing to release and no reserved address. Instances get no service
  account.
- **Azure:** operations are slower, so a scheduled rotation pass covers
  fewer Ghosts. Each VM gets a generated SSH key that is thrown away.
- The Google Cloud project or Azure subscription of an account cannot be
  changed while it has live Ghosts.

#### DigitalOcean permissions

```
Custom-scoped API token:
  account:read, regions:read, sizes:read, actions:read
  droplet:create, droplet:read, droplet:delete
  reserved_ip:create, reserved_ip:read, reserved_ip:update, reserved_ip:delete
  firewall:create, firewall:read, firewall:update
  project:create, project:read, tag:create, tag:read
  image:read, vpc:read, ssh_key:read
```

#### Google Cloud permissions

Enable the Compute Engine API, create a service account with a custom role,
and paste its JSON key.

```
Custom role for the service account:
  compute.instances.create/get/delete/setLabels/setTags/setMetadata
  compute.instances.addAccessConfig/deleteAccessConfig
  compute.disks.create/setLabels, compute.images.useReadOnly
  compute.networks.create/get/updatePolicy
  compute.subnetworks.get/use/useExternalIp
  compute.firewalls.create/get/update
  compute.projects.get, compute.regions.get/list, compute.machineTypes.list
  compute.zoneOperations.get, compute.globalOperations.get
```

#### Azure permissions

Register an application, give it a client secret, and assign it a custom
role. Enter the tenant, subscription and client IDs with the secret.

```
Custom role for the app registration, at subscription scope:
  Microsoft.Resources/subscriptions/read, .../locations/read
  Microsoft.Resources/subscriptions/resourceGroups/read, write
  Microsoft.Compute/virtualMachines/read, write, delete
  Microsoft.Compute/disks/read, write, delete
  Microsoft.Compute/locations/usages/read, vmSizes/read, operations/read
  Microsoft.Network/virtualNetworks/read, write, subnets/join/action
  Microsoft.Network/networkSecurityGroups/read, write, join/action
  Microsoft.Network/networkInterfaces/read, write, delete, join/action
  Microsoft.Network/publicIPAddresses/read, write, delete, join/action
  Microsoft.Network/locations/usages/read, operations/read
```

These lists come from the calls Oddjob makes and the providers'
documentation; they have not been tried against real accounts. If a call is
refused, the error names the missing permission.

---

## Browsing through a Ghost: the SOCKS proxy

A Ghost can carry your browser's traffic. You point the browser at
Oddjob, Oddjob hands the stream to the Ghost over the tunnel it
already holds open, and the Ghost makes the connection — so the
request arrives **from inside the estate, at the address the client
already sees you at**, instead of from your laptop.

**It is off, and it stays off until three separate things are done.**
That is deliberate: this is a proxy *into* a client's network, and
every one of the three is somebody deciding, not a default.

### 1. Turn the listener on

**Site Config → SOCKS5 proxy through ghosts.** It binds `127.0.0.1`
on port **8443**.

**`proxy.bind` is inside the container, and it reads backwards.**
`127.0.0.1` there is the *container's* loopback, and Docker forwards
a published port to the container's bridge address — so it finds
nothing listening and every connection is reset. The port looks open
on the host, `ss` shows it `LISTEN`, and nothing answers. Leave it
`0.0.0.0`; that publishes nothing by itself.

**What the outside can reach is the `ports:` mapping**, which binds
the host's `127.0.0.1` unless you set `PROXY_BIND_ADDRESS`. That is
where the "only reachable locally" property actually comes from.

On loopback it is reached with a tunnel, and whoever set that up has
already proved who they are:

```bash
ssh -N -L 8443:127.0.0.1:8443 you@oddjob-host
```

**It is 8443 and cannot be 443.** A browser pointed at a SOCKS proxy
speaks raw SOCKS5 — first byte `0x05`, no TLS, no SNI — and nginx
routes 443 by SNI. There is nothing for it to match on, so the two
cannot share a port without a first-byte demuxer nginx does not have.

**The port has to be published.** `docker-compose.yml` maps it
alongside the app; if you run your own compose, map `8443` or the
listener binds inside the container and nothing outside can reach
it. Worth knowing that `ssh -N -L 8443:...` succeeds whether or not
anything is listening on the far side, so the tunnel coming up is
not evidence the proxy is there. Check it:

```bash
# on the Oddjob host
ss -ltn | grep 8443
```

### 2. Enable it for one Ghost — in Oddjob and on the Ghost

**Ghosts → pick one → Proxy.** Per agent, and off by default. A Ghost
that has not been told to proxy is refused *even with a valid
credential*, so enabling it is a decision made in Oddjob rather than
something an agent can arrange for itself.

**And the Ghost has to have been started with `--proxy` (or
`GHOST_PROXY=1`).** That is the other half of the same rule: Oddjob
alone cannot make an agent a proxy either, so a compromised server
cannot turn the fleet into routes into the networks it sits on. If the
flag is missing, switching proxying on answers with a `warning` saying
so, and the Proxy dialog says which half is missing. See
[Carrying the SOCKS proxy](ghost/README.md#carrying-the-socks-proxy).

With both on, the Ghost dials the tunnel out on its next heartbeat and
holds it open; `proxy_connected` turns true. There is no inbound
listener on the Ghost and no way to ask for one.

### 3. Issue a credential

**Ghosts → that Ghost → Proxy → New credential.** You get a username
and password **once**; only a hash is stored.

The credential is bound to that one Ghost. It is not an Oddjob login
and must never be one — SOCKS5 sends the password in clear text on
every connection, so it has to be a secret worth exactly this one
capability, which you can revoke without touching an account.

### Without a tunnel: point the browser at the host

The same port also answers **HTTP CONNECT inside TLS**, so the
browser goes straight at `your-oddjob-host:8443` with the
credential — no SSH tunnel.

**This is the only form that is safe to publish.** SOCKS5 sends the
username and password as plaintext bytes (RFC 1929) and everything
after the handshake is the raw stream, so a SOCKS port on `0.0.0.0`
puts the credential *and* all your traffic to the client's estate in
the clear, on a route into their network that anyone can reach.
Inside TLS, the credential is a `Proxy-Authorization` header in an
encrypted session.

Two ports, and the split is forced rather than chosen:

| port | speaks | for |
|---|---|---|
| `proxy.port` (8443) | SOCKS5, **or** plain CONNECT | a tunnel, or a TLS terminator in front |
| `proxy.tls_port` (8444) | CONNECT **inside TLS** | a browser, pointed straight at the host |

**Check the host port is free before publishing it.** A bind failure
stops the container starting *at all* — that takes Oddjob down, not
just the proxy. On one shared host 8444 was already held by another
service's rootless-networking helper, and the published port had to
move while the container side stayed 8444. `ss -ltn | grep 8444`
first.

8443 tells SOCKS from plain CONNECT by the first byte — `0x05` for a
SOCKS5 greeting, `A`–`Z` for an HTTP verb. TLS cannot join them:
classifying means *reading* that first byte, and a TLS handshake
cannot survive having its first byte read by anything else. The
ClientHello arrives incomplete and the handshake hangs for ever.
(Observed, before this was split out: `openssl s_client` printing
`Connecting to 127.0.0.1` and nothing more.) On its own port asyncio
wraps the socket from byte zero, which works.

Both ports end in the same handler after the credential check — same
grants, same scope gate, same audit row.

#### Prefer: let nginx hold the certificate

If you already run nginx in front of Oddjob, give it the TLS and
leave Oddjob the proxying. Copy `deploy/nginx/oddjob-connect.conf`
into your **`stream { }`** context — not `http { }` — and point it
at the certificate nginx already renews. Oddjob then sees a plain
`CONNECT` on 8443 and needs no certificate of its own.

Better for three reasons that are not about performance: the
certificate is already there and already renewing; a certificate the
application never sees is one it cannot mishandle; and nginx's is
trusted by every browser already.

What nginx **cannot** do is be the proxy — it has no CONNECT
support, and the per-ghost grant, the scope gate, the audit row and
the tunnel to the right agent all live in Oddjob and must not be
duplicated. It does the one part it is good at.

#### Or: let Oddjob terminate it

Set **`proxy.tls_cert`** and **`proxy.tls_key`** to paths inside the
container. For a deployment with no reverse proxy this is the right
answer.

**A self-signed certificate works, but not for free.** A browser
offers no click-through for a *proxy* certificate the way it does
for a page — the connection simply fails, with no interstitial to
accept. So a self-signed one has to be imported into the trust store
of every browser that will use it. That is fine for one laptop and
tedious for a team, which is why the nginx route above is the
default advice.

A certificate that fails to load turns TLS off and leaves SOCKS
running, rather than taking down the path people are already using.

Firefox has no "HTTPS proxy" option — its dropdown offers HTTP,
SOCKS4 and SOCKS5, none of which is a TLS-wrapped proxy. A PAC file
is the supported way to say it, and Oddjob serves one:

**Settings → Network Settings → Automatic proxy configuration URL**

```
https://your-oddjob-host/api/ghosts/proxy.pac
```

Verify it before trusting it — the handshake, not the log line:

```bash
openssl s_client -connect your-oddjob-host:8444 -servername your-oddjob-host
#   Verify return code: 0 (ok)     <- a browser will accept this

printf 'CONNECT example.com:443 HTTP/1.1\r\n\r\n' | \
  openssl s_client -quiet -connect your-oddjob-host:8444 \
                   -servername your-oddjob-host
#   HTTP/1.1 407 Proxy Authentication Required
```

That PAC deliberately has **no `DIRECT` fallback**. A PAC that says
`HTTPS host:port; DIRECT` sends traffic straight at the client's
estate from your own address the moment the proxy is unreachable —
silently, from the wrong egress. Failing closed is the only correct
behaviour for a proxy whose entire purpose is where the packet comes
from.

With `curl`:

```bash
curl --proxy https://user:pass@your-oddjob-host:8443 \
     https://intranet.acme.example/
```

### Or through a tunnel: point the browser at localhost

Firefox, which has real per-browser proxy settings (Chrome uses the
system ones, so prefer Firefox unless you want it machine-wide):

**Settings → Network Settings → Manual proxy configuration**

| | |
|---|---|
| SOCKS Host | `127.0.0.1` |
| Port | `8443` |
| | SOCKS v5 |
| | ✅ Proxy DNS when using SOCKS v5 |

Then browse. Firefox will ask for the username and password on the
first request.

**Tick "Proxy DNS".** Without it Firefox resolves the hostname on
*your* machine and sends Oddjob an address, which defeats the point:
split-horizon DNS inside an estate is the normal case, and the name
you typed is the one the Ghost should resolve where it sits. It is
also the name the scope gate rules on.

With `curl`, for the same reason, use `socks5h` and not `socks5` —
the `h` is what makes the remote end resolve:

```bash
curl --proxy socks5h://user:pass@127.0.0.1:8443 https://intranet.acme.example/
```

### What it will refuse, and why

| | |
|---|---|
| No credential | SOCKS5 offers a "no authentication" method and every browser will use it happily. Accepting it would make this an open proxy, so it is answered with `0xFF`. |
| SOCKS4 | No authentication at all. |
| BIND, UDP ASSOCIATE | Both need the proxy to listen or relay datagrams — a second inbound surface. CONNECT is what a browser uses. |
| Out of scope | **Every destination goes through the same scope gate a task does**, on the host as you typed it. The proxy cannot reach what a scan could not. |
| A Ghost that is not connected | Reported as network-unreachable, separately from a refusal, because "that Ghost is not here" and "you may not go there" send you to different places. |

### Everything is recorded

Every connection is written down — **accepted and refused alike**.
A proxy that logged only what it allowed could not answer *"did
anybody try to reach that"*, which is the question this feature gets
asked afterwards.

What is stored is the decision, the destination and which credential
was used. **No bodies and no byte contents**: the traffic is the
client's and does not belong in this database.

### If a credential leaks

Revoke it. **Ghosts → that Ghost → Proxy → Revoke**, and it stops
working on the next connection. Revocation is a timestamp rather than
a delete, so the audit trail still has something to point at.

Grants can also carry an expiry, and should: a proxy credential that
lives for ever is one nobody remembers to take away.

---

## Software and agent handoffs

Software lists product, reported version, target and vendor. Select a product
name to review the established version, documentation and evidence. **More**
opens related links, Nuclei templates and files. Use **Columns** to show
established versions and documentation status in the inventory. Summary links
still work with `?tab=catalog`, `?tab=byversion`, `?tab=bytarget` or `?tab=exposure`.
Documentation status does not establish a version. A star marks the exact
stored template revision behind the displayed version. Confidence is an
independent agent assessment. Version knowledge can be a family, range,
exact version, or separate candidates; a missing match establishes none.

**Template execution is not connected in this increment.** Attaching YAML
stores the template and its interpretation; it does not queue a scan or
change the version. Local review fixtures are explicitly synthetic and
are never loaded at startup or into deployed installations.

Agents can use the HTTP API, MCP, or the in-product assistant. Start with
`software_guide`, then `list_known_software` and `get_software_intel`.
The latter returns `README.md`, the current assessment, and indexes of files,
templates, imported evidence, and runs. Use `read_software_artifact` to read
individual records, including the original observations and run output.
`register_software` adds a product deployment and `import_software_inventory` imports existing
observations. `update_software_intel` applies one typed change with a
revision guard; a 409 means reread and merge the intended change.

### Exposure: what to look at first

The **Exposure** tab (default) groups the same inventory by product and
version across the whole project, so nmap's "Apache httpd", httpx's
"Apache HTTP Server" and a `Server: Apache/2.4.49` header are one row
listing every host that runs it. Each row carries:

- **version confidence** — established (a researcher's assessment),
  reported (a scanner's banner), family (`2.4.x`), distro build (a
  packager's suffix such as `-6ubuntu14`, where fixes are routinely
  backported) or unknown;
- **CVEs in range** from the local NVD/KEV/EPSS/Exploit-DB corpus. A CVE
  counts only when the reported version is inside the range NVD recorded
  (`versionStart…`/`versionEnd…` bounds, kept since this release). A
  product-wide CPE, a bound that cannot be compared (`1.0.2k` against
  `1.0.2.5`) or a row with no version is shown for what it is and never
  scored as vulnerable;
- a **0–100 priority** with its reasons in words (KEV, CVSS, public
  exploit, EPSS, host spread; weighted by version confidence, halved for
  client-side libraries);
- a one-click **nuclei confirmation**: `nuclei_confirm` with `-id` naming
  only the CVEs in range, queued through the normal task route so the
  scope gate and rules of engagement apply.

Version-less generic labels are hidden by default. Agents get the same
list from `software_exposure` (MCP and in-product). After upgrading, the
next NVD sync re-fetches the corpus once to fill in the version ranges;
until it finishes, wildcard CPEs count as product-level only.

### Where inventory comes from, and keeping it current

Software is filled from observations already in the database:
service products (nmap, nuclei), web technology labels (httpx), web
assets (JavaScript libraries), **Oddjob's own fingerprint rules**, and
**nuclei technology-template matches**. Every one is recorded as an
observation with its source; a version a scanner or rule reports is
evidence, never a verified version.

It refreshes itself. Imports, Ghost task results, bulk writes and proxy
captures mark their project dirty; after `ODDJOB_SOFTWARE_REFRESH`
seconds of quiet (default 20, `0` = off) the server evaluates the
fingerprint rules over exchanges it has not read yet and then runs the
same merge as **Import inventory**. A conflict with somebody's
concurrent dossier edit is retried once and otherwise left for the next
refresh; it never fails the import that triggered it.

**Fingerprint rules** live in
[`backend/app/fingerprints/rules.yaml`](backend/app/fingerprints/rules.yaml):
product, vendor, a `strong`/`weak` tier, `all`/`any` regex matchers over
the title, body, headers, Set-Cookie names, the exchange's own path and the
asset URLs its body references, and optional version extractors (a
derived fact such as a build date from an epoch is recorded beside the
version, never as it). A match is written onto the exchange as a
`Product:version` technology label with the rule id and matched snippets
in its `extra`, which is what the Software observation quotes.

To add a rule: append it to `rules.yaml` with an id that will never be
reused, a one-sentence description of what it reads, and a test in
`backend/tests/fingerprinttest.py` with a positive response and at least
one near-miss (placeholders only: `*.acme.example`). Only add a rule
you can point at a real response for. The file is validated when the
server starts; a changed file changes the ruleset revision and every
exchange is read again. `GET /api/software/fingerprints` lists the rules;
`POST /api/software/fingerprints/run?project=ACME&dry_run=true` previews
matches, `dry_run=false` applies them.

The shipped [oddjob-software skill](backend/skills/oddjob-software/SKILL.md)
contains the workflow and API examples. MCP exposes that same text through
`software_guide`, so installed agents do not depend on finding a checkout.
To install the skill in a Codex client's normal skill directory, copy
`backend/skills/oddjob-software` to `~/.codex/skills/oddjob-software`.

## Driving it from outside: the MCP server

Oddjob ships an MCP server, so a model in Claude Code, Claude Desktop or
anything else that speaks MCP can read and write the engagement
directly — "what do we know about web01", "file this finding", "import
this nmap XML" — without a human copying data between windows.

```bash
# Mint a key in the UI (Profile → API keys), or:
curl -X POST 'http://127.0.0.1:8000/api/auth/keys?name=mcp' \
     -H "Authorization: Bearer <jwt>"

# Register it with Claude Code — over HTTP, served by the app itself, so
# there is no checkout to point at and nothing to keep in step with a
# deployment. The key rides in the Authorization header and the server
# applies its ACL exactly as it does for the browser.
claude mcp add --transport http oddjob https://your-oddjob-host/mcp \
    --header "Authorization: Bearer msk_..."

# Or run the same server locally over stdio, against a checkout:
claude mcp add oddjob --env ODDJOB_API_KEY=msk_... -- \
    uv --directory /path/to/oddjob/backend run python oddjob_mcp.py
```

**It is a thin client over the HTTP API, not a second way into the
database.** Every call carries the API key, so the server applies
exactly the same per-project ACL it applies to the browser. An MCP
server talking straight to the database would silently bypass the whole
authorisation model — which is the obvious way to build one, and wrong.

The key's ACL is the boundary. A key with `readonly` on one engagement
can read that engagement and nothing else, whatever the model is asked
to do. A key holding no role at all on a project gets a **404, not a
403** — the API will not confirm that a project code exists to someone
who cannot see it — so the tools attach a note saying that "no such
project" may mean "not yours".

| | |
|---|---|
| **Engagements** | `list_projects` `create_project` `stats` `overview` `usage_series` `whoami` `list_categories` `create_category` `edit_category` `delete_categories` `set_project_categories` `list_engagement_templates` `create_engagement_template` `edit_engagement_template` `delete_engagement_templates` `list_contacts` `add_contact` `edit_contact` `delete_contacts` `get_project` `edit_project` `set_engagement_rules` `clear_engagement_dates` `set_standing_orders` `set_ghost_startup_script` `set_target_color_legend` `delete_project` `get_project_llm` `edit_project_llm` `clear_project_llm_token` `list_project_llm_profiles` `set_project_llm_profiles` `get_project_slack` `edit_project_slack` `clear_project_slack_token` |
| **AI Tasks** | `list_missions` `get_mission` `stop_mission` |
| **Agentic testing** | `list_agentic_sessions` `get_agentic_session` `list_waiting_approvals` `start_agentic_session` `stop_agentic_session` `set_agentic_testing` `check_approval` (no tool approves or denies, or turns an approval off) |
| **Scope** | `list_scope` `add_scope` `scope_violations` `list_collateral` `edit_scope_entry` `delete_scope_entries` |
| **Targets** | `list_targets` `get_target` `target_dossier` `add_target` `set_target_flags` `rank_targets` `find_by_technology` `target_timeline` `project_timeline` `add_target_note` `edit_target` `merge_targets` `delete_targets` `edit_timeline_entry` `delete_timeline_entries` |
| **WAF evidence** | `list_waf_observations` `add_waf_observation` `edit_waf_observation` `delete_waf_observation` |
| **Log book** | `add_logbook_entry` `list_logbook` `logbook_check` `edit_logbook_entry` `delete_logbook_entries` |
| **Target intel** | `intel_ls` `intel_find` `intel_grep` `intel_read` `intel_change` `delete_intel_files` |
| **Ports & services** | `list_ports` `list_services` `port_summary` `scan_coverage` `explore` `edit_service` `add_service` `delete_services` |
| **Findings & web** | `list_vulns` `get_vuln` `triage_vulns` `set_vuln_severity` `add_finding` `edit_finding` `add_secret_finding` `validate_finding_secret` `list_web_addresses` `list_web_urls` `mark_login_page` `get_web_packet` `get_web_headers` `search_web_headers` `list_credentials` `reset_finding_severity` `set_finding_secret` `delete_findings` `add_web_page` `edit_web_page` `delete_web_pages` `list_takeovers` `edit_takeover` `add_credential` `edit_credential` `set_target_credentials` `delete_credentials` |
| **Provisioned accounts** | `list_test_accounts` `get_test_session` `retire_test_account` `delete_test_accounts` |
| **Recordings** | `list_test_recordings` `get_test_recording` `save_test_signin_flow` |
| **Proof & record** | `list_pocs` `create_poc` `edit_poc` `run_poc_template` `poc_status` `list_actions` `request_poc` `run_poc` `delete_pocs` |
| **Reports** | `pack_index` `pack_read` `pack_create` `pack_edit` `pack_delete` `reports_list` `report_read` `report_create` `report_push` `report_lint` `report_save` `report_attach` `reports_guide` `archive_report` `unarchive_report` `restore_report_revision` `delete_reports` `delete_report_file` |
| **Skills** | `list_skills` `get_skill` `run_skill` `create_skill` `edit_skill` `set_skill_visibility` `delete_skill` |
| **Working memory** | `read_facts` `record_fact` `edit_fact` `delete_facts` |
| **Orchestration** | `plan_campaign` `fanout_campaign` `run_campaign` `confirm_campaign` |
| **Software** | `software_guide` `list_known_software` `get_software_intel` `read_software_artifact` `register_software` `import_software_inventory` `update_software_intel` `list_fingerprint_rules` `run_fingerprints` `software_exposure` `delete_software` |
| **Static assets** | `search_web_assets` `list_web_assets` `get_web_asset` |
| **Importing** | `import_formats` `import_report` `import_nmap` `bulk_import` `resume_import` `discard_held_import` |
| **Ghost — fleet** | `list_ghosts` `enroll_ghost` `kill_ghost` `kill_ghosts` `ghost_routing` `set_ghost_routing` `set_ghost_parallel` `set_ghost_kind_limit` `ghost_task_kinds` `cloud_status` `set_cloud_ghost_memory_limit` `edit_ghost` `pause_ghost` `resume_ghost` `delete_ghosts` |
| **Ghost — cloud** | `cloud_regions` `deploy_cloud_ghosts` `cycle_ghost_ip` `set_cloud_autoscale` `terminate_cloud_ghost` |
| **Ghost — proxy** | `ghost_proxy_status` `set_ghost_proxy` `create_proxy_grant` `revoke_proxy_grant` `list_proxy_connections` `traffic_targets` `traffic_search` `traffic_get` |
| **Ghost — work** | `task_ghost` `replay_request` `replay_status` `enumerate_ghosts` `ghost_queue` `list_ghost_tasks` `ghost_task_status` `set_ghost_task_priority` `move_ghost_task` `retry_ghost_task` `retry_ghost_tasks` `cancel_ghost_task` `cancel_ghost_tasks` `import_ghost_task` |
| **Domains** | `domain_roots` `enumerate_domains` `domain_candidates` `promote_domain_candidates` `reject_domain_candidates` |
| **Lookups** | `pending_lookups` `apply_lookups` |
| **Tags** | `list_tags` `tagged_items` `tag_items` `untag_items` |
| **Exploits** | `search_exploits` `service_leads` `exploit_leads` `get_cve` `feed_status` `web_research` |
| **Browsers & shells** | `list_browser_sessions` `close_browser_sessions` `list_listeners` `edit_listener` `delete_listeners` `list_shell_sessions` `label_shell_session` `close_shell_session` |
| **Access** | `list_project_access` `grant_project_access` `revoke_project_access` `list_users` `invite_user` `resend_invite` `edit_user` `delete_users` `list_groups` `create_group` `add_group_member` `remove_group_member` `delete_groups` `list_api_keys` `revoke_api_keys` |
| **Site Config** | `get_site_settings` `edit_site_settings` `test_site_settings` `reset_site_settings` |
| **Cloud accounts** | `get_cloud_account` `set_cloud_account` `test_cloud_account` `delete_cloud_account` `get_site_cloud_account` `set_site_cloud_account` `test_site_cloud_account` `delete_site_cloud_account` |
| **Deployment** | `site_health` |

### Require Approval

Every tool that changes something has a **Require Approval** switch on the
Tools page, which a site admin sets. It starts on for deletes, bulk changes,
credentials, wider scope, skills, launching or stopping Ghosts, users and
access, and project and site settings. With it
on, the call waits under **AI → Waiting Approvals** for a person who holds the
role the change needs. The built-in agent carries on once it is approved. An
MCP client gets `approval_required` and an `approval_id`: it reads
`check_approval` and, once approved, repeats the same call, which runs once.

A delete takes two calls. The first deletes nothing and answers with what
would go, what goes with it, and a `confirm_token`. The second repeats the
call with the token, which works once, for that person, project and list, and
is refused if any of it changed meanwhile. A list holds at most 50 ids.

Three switches skip the wait, **deletes and admin changes included**: Turbo on
a chat, auto-approve on a project's agentic sessions, and **Skip approvals** on
an API key (Profile → API keys, off until its owner turns it on). They never
skip the preview, the caller's role or the project boundary, and the audit log
records which switch it was. No tool and no API key can throw them, decide an
approval, or change Require Approval.

Users, groups and Site Config are for site admins' models only. A secret can be
stored but is never returned: it reads as `[withheld]` in results, approvals
and the audit log. The last active site admin cannot be deleted, turned off or
taken out of `site-admins`. A model cannot set a password, create an API key,
or change the settings that limit it: letting the agent change data, scope
enforcement, which projects Slack may change, and how long the audit log is
kept.

Require Approval covers tools. A script calling the HTTP API with a key is
held to that key's role only.

Set **Ghost memory limit (MiB)** under the project or site **Cloud accounts**
settings. It is a Go soft limit for that account's new Ghosts; blank uses automatic
sizing. `cloud_status` (or `GET /api/ghosts/cloud/effective?project=CODE`)
shows the effective `ghost_memory_limit_mib`. A project admin can update
their own cloud account with `set_cloud_ghost_memory_limit` or
`PUT /api/ghosts/cloud/memory-limit?project=CODE` with
`{"ghost_memory_limit_mib": 1024}`. Pass `null` as the value to restore
automatic sizing. This does not modify an inherited site account.

`deploy_cloud_ghosts`, `cycle_ghost_ip` and `set_cloud_autoscale` work on the
account a person configured; `kill_ghost` terminates a cloud Ghost. Cloud
credentials can be stored with `set_cloud_account` and are never returned, and `set_cloud_autoscale`
will not raise the account's instance cap. AI Tasks can be listed, read and
stopped over MCP; starting one is left to a person (the UI or the HTTP API).
The same operations are under `/api/ghosts/cloud`, `/api/agent/missions` and
`/api/overview`.

`replay_request` sends a hand-built request from a Ghost, addressed by a
captured exchange's `web_id` (the `id` that `list_web_urls` and
`list_web_addresses` return) or by a `url` on a host the project already
has — never one it would have to create. Either way the Host header is
held to the engagement's targets, its out-of-scope list and its rules of
engagement, by the same server code the UI's replay uses. `callback`
holds an out-of-band listener open on the Ghost and `{{callback_url}}` in
the request is replaced with it. `replay_status` returns the status line,
headers and the first 4,000 characters of the body (and says when there
was more):

```text
replay_request("ACME", url="https://app.acme.example/login.do")
replay_status("ACME", 4211)
```

`run_poc_template` records a nuclei-template proof and queues it on a
Ghost in one call; `poc_status` reads the verdict and the newest run's
matches. Nuclei only: a python or bash proof still waits for a person to
approve its text in the UI.

**The log book** is what was tried against a target and how it went —
success, failure, partial, inconclusive or info — written by people, the
in-product assistant, MCP clients (labelled with the key's name), and
automatically when a PoC run or a replay reports back. `get_target`
carries a compact digest of it (`logbook`: counts and the most recent
attempts, failures first) and `logbook_check` answers "have we tried
this?" with a one-line verdict. Log failures too: a failed attempt is as
valuable as a success, because it tells the next person not to repeat
it.

**The target record.** Every model call about a host is handed the same
size-bounded summary of it by the server, not left to ask: log book,
findings with their triage and proof results, services, scan tasks,
working memory, notes, web and intel. The built-in chat and missions get
it for a host named in the request and with the first tool call that
touches one; the remediation and proof workers get it with each finding.
Stored credentials are withheld and the text is marked as data from the
assessed estate. MCP clients read the same record with `target_dossier`.
A task the assistant queues is logged on its host, and so is what came of
it.

**Target Intel** is the maintained picture of one target: concise UTF-8 files in the
format that best conveys the knowledge (prose, JSON, CSV, source, text diagrams), with
evidence references and open questions. It is not a duplicate of the log book or a
catch-all finding. Open **Target Intel** in the sidebar to search, or **Intel** on a target
to browse and edit. Start with its README and the read-only root `AGENTS.md` curation
guide. The same rules are included in the agent and MCP write tools. `intel_find`
discovers target-authored files and `intel_grep`
searches their current contents across the projects you can read. Use `intel_read` for
specific lines and `intel_change` for version-checked changes. A shared target has one
shared tree. Keep secret values and raw captures in their protected stores. Existing
notes and findings remain intact; importing legacy text is an explicit preview/apply action.
Opaque binary files are not stored in the Intel tree.
See the [design and operational limits](docs/spec/target-intel.md).

The exploit tools match against Oddjob's own copy of Exploit-DB and NVD,
so a lookup tells nobody what the client runs — see
[Exploits and CVEs](#exploits-and-cves-held-locally). `service_leads`
takes a product and version and has no host parameter, which is the
boundary rather than a convention; `exploit_leads` is the other shape of
the question and keeps the boundary in a different place, resolving a
host to its recorded services inside the MCP process and looking up only
the software. Read `version_match` on each result before believing it,
and `feed_status` before believing an empty one.

`list_credentials` returns usernames and metadata and **never the
secret**, even though the HTTP endpoint behind it will hand the
plaintext to any caller holding `user` on the project. The UI has a
reveal button and a human clicking it is the point; a model's context is
shipped to a third party and may be logged there, and a captured
password is still live on the client's estate after the engagement ends.
`secret_captured` says whether there is one to go and look at.

`list_test_accounts` is the separate, project-scoped provisioned-account
catalogue. `get_test_session` queues a Ghost to verify/renew a recorded
sign-in and optionally visit one plain same-origin path. Read
`ghost_task_status` for `browser_result`: authentication state and bounded
document/visible-control observations, not cookies, headers, page text or
saved values. This is a write: it may submit a sign-in or trigger a GET
side effect. See [the recorder guide](docs/credentials-recorder.md).

The proxy tools let a model route its own HTTP out of a Ghost:
`set_ghost_proxy` (the per-Ghost switch), `create_proxy_grant` (a
credential plus the exact `curl --proxy socks5h://…` / `httpx` proxy URL),
`ghost_proxy_status` (site listener, Ghost switch, tunnel, grants — and
what is still blocking), `revoke_proxy_grant`, and
`list_proxy_connections` (every connection allowed or refused: who,
which Ghost, where, bytes each way, duration and the TLS server name the
client sent; HTTPS contents are never captured). All five need **admin**
on the project, as the API does. The site listener (`proxy.enabled`) is
reported but never switched: it lives under `/api/settings`, which this
server does not call. The endpoint defaults to `127.0.0.1:8443`, an SSH
tunnel to the Oddjob host; set `ODDJOB_PROXY_URL` to point elsewhere.

**Ghosts → Traffic** searches across a project's Ghosts, or across all projects
for a site admin. The `traffic_targets`, `traffic_search`, and `traffic_get` MCP tools expose the
same recorded proxy metadata. Project admins can block new proxy connections
or cap connection admissions across the project or for individual destinations.
See [Ghost traffic](docs/ghost-traffic.md) for routes, controls, and coverage.

`create_proxy_grant` **does** return the password, unlike
`list_credentials`. That one is the client's secret, live after the
engagement and not ours to revoke; a grant is Oddjob's own, opens one
scope-gated route through one Ghost, is revocable at once, and is minted
here with a **one-day** expiry and a `via MCP` note so you can see which
credentials have been in a model's context. Without it the model cannot
send a single request, which is the point of asking.

`port_summary` counts in the MCP process rather than in the model's
context. The row caps that make a model answer "the top ports are
80/53/25" are a context budget, not an HTTP limit, and this side of the
pipe has no context budget.

### Keeping the two tool surfaces from drifting

Oddjob has two of them, and they are not the same program:

| | runs | reaches | auth | used for |
|---|---|---|---|---|
| **MCP server** | wherever your MCP client runs | Oddjob's HTTP API | an API key, and exactly the ACL that key has | driving the engagement from your editor |
| **In-platform agent** | inside Oddjob | its own database, and Ghosts | the session, with the project fixed by the caller | answering questions in the UI and over Slack |

The in-platform agent is configured in Site Config and is read-only
unless writes are explicitly enabled. See [The agent](#the-agent).

They cannot share an implementation — different transport, different
auth, and an in-process tool that let the model name a project would be
a hole. They do share a **definition**. Every tool in `oddjob_mcp.py` is
registered through `@tool(agent_equivalent=...)`, which records it in
`MANIFEST` alongside the name of the in-platform tool it corresponds to,
or `None` where the agent has no such thing.

`backend/tests/mcptest.py` then enumerates the agent's tools by calling
`build()` with a null session, reads the manifest, and fails if the two
have come apart in **either** direction: an agent tool nobody covered and
nobody waived, an `agent_equivalent` pointing at a renamed tool, a stale
waiver, or a table in this README that no longer matches the code. A
deliberate omission goes in `AGENT_ONLY` with a reason — today that is
`get_finding_secret`, whose value should not reach a third party's model
context. `rank_targets` used to be waived too, because its scoring weights
lived in the agent and a second copy of a scoring rule is the drift rather
than a fix for it; the rule now lives in `backend/app/ranking.py`, behind
`GET /api/targets/rank`, and both surfaces call that one copy.

This exists because the hand-maintained version failed: eighteen of the
agent's twenty-two tools had drifted out of MCP, the entire Ghost
subsystem among them, and nothing said so. **A failure in that suite is
the mechanism working.**

The agent is a yardstick, not a ceiling. The MCP server talks to the HTTP
API and so reaches things the in-platform agent never needed — scope
entries, domain candidates, the task queue, site health.

---

## What Oddjob does with the data

- **Import** nmap, masscan, Nessus, Metasploit, Burp (issues *and* proxy
  history), Nuclei, httpx, and five C2 frameworks. Formats are
  detected from the file.
- **One row per captured exchange**, not per URL... the same endpoint
  probed ten ways is ten pieces of evidence, and the differences between
  the responses are usually the finding. The UI groups them back under
  the URL.
- **Replay** any captured request after editing it. The result is stored
  as a new exchange beside the original.
- **Reports** are versioned Markdown linked to project targets. Use **New report**
  to choose a type, select targets, and write or import Markdown. **Draft with AI**
  can use selected findings or notes; agents can also save their own Markdown with
  `report_push`. Use `pack_index` and `pack_read` to discover and read type guidance.
  **Review & sharing** keeps approval separate from recording customer delivery;
  marking a revision shared does not send the report. Changes need fresh approval.
  Download a PDF or get the revision's files from **Attachments**. Use **Report
  types** to manage custom types. Types pinned by a report revision cannot be deleted.
- **Notify** Slack: findings as one-liners with the detail in-thread, plus
  engagement, import and membership events.

---

## Targets come in three kinds

| kind | identified by | address | liveness |
|---|---|---|---|
| `host` | FQDN or IP | yes | meaningful |
| `mobile` | bundle / package id | **N/A** | **N/A** |
| `cloud` | whatever the provider uses to include hostname, ARN, resource path | optional | meaningful |

The distinction is not cosmetic. A blank IP on a *host* means "not
resolved yet" and a gap in our coverage. On a mobile app it means there is
nothing to resolve. Recording which is which is what stops an app
appearing in a report as an unscanned server.

## Importing at scale

The importers stream. A 2.5 GB Burp proxy history, 357,276 transactions
across 1,611 hosts parses in about 9 seconds at a flat ~360 MB, and
imports as a background job that survives closing the tab.

Two rules worth knowing:

- **Only open ports are recorded.** A UDP probe with no reply is
  indistinguishable from one a firewall dropped, and a closed TCP port is
  a reply saying nothing is there. One `-sU` sweep produced 42,890
  `open|filtered` rows against 13 genuinely open ports.
- **Strict mode by default.** An import only writes to hosts the project
  already has, and reports the rest for a decision. The file is held
  server-side while you decide, so answering costs a few hundred bytes
  rather than a second upload.

## Running on PostgreSQL

PostgreSQL is the only database Oddjob runs on. `docker compose up` gives
you one already wired in; `docker compose up -d db` starts just the
database for a checkout, on `127.0.0.1:5433`:

```bash
export ODDJOB_DATABASE_URL=postgresql://oddjob:...@127.0.0.1:5433/oddjob
cd backend && uv run alembic upgrade head      # startup does this too
```

SQLite was supported until the data outgrew it. A database file from
those days can still be copied across, read with Python's own sqlite3:

```bash
uv run python pgcopy.py --source sqlite:///path/to/oddjob.db --to "$ODDJOB_DATABASE_URL"
```

The DSN is an environment variable, not a setting: the settings table
lives inside the database, so a connection string stored there could not
be read until the connection it describes was already open.

## The agent

Configure a provider in Site Config and the agent can answer questions
about an engagement, draft remediation for findings one at a time, and
over Slack Socket Mode... reply when someone @-mentions it. It is
read-only unless writes are explicitly enabled. Slack conversations are
scoped to a single engagement: a question asked in one channel cannot be
answered with another's data.

To create a project in the web app, select **All projects**, open the agent,
and ask, for example, “Create a project named Acme Review.” With agent
writes enabled in Site Config, the agent creates an empty project and makes
you its admin. The All projects agent cannot edit existing projects.

Socket Mode means the app opens the connection outward, so nothing has to
be exposed to the internet.

### Tasking Ghosts from the assistant

With writes enabled, the agent can queue enumeration itself — including
sweeps across the project's own inventory, rather than hosts you type in:

```
"run httpx over everything we have not scanned yet"
"nuclei the web hosts, through tokyo-01"
"nslookup every name we know"
```

It picks hosts by selection — `all`, `unscanned`, `web`, `hacked`,
`technology`, or an explicit list — and creates **one task per host**, so
the fleet shares the work and one failure stays one failure.

**It shows you the plan and queues nothing until you say go.** A sweep is
hundreds of tasks against someone's estate, and "have a look at the web
hosts" is a sentence, not an authorisation. The preview names the hosts,
the count, what scope refused and what is not a network host at all; only
a second, explicit confirmation queues it.

Three things it will not do, whatever it is asked:

- **`shell` and `install` are never queued by the assistant.** Running
  commands on, or installing software onto, a privileged process inside
  a client's network belongs on the Ghost page, where the allowlist and
  the agent are both in front of you.
- **It cannot reach past the scope gate.** Tasking goes through the same
  check as the Ghost page, because a scan you could not queue by hand
  must not become queueable by asking for it in a sentence.
- **It will not silently skip things.** Assets that are not network
  hosts — an S3 ARN, a cloud resource id — are dropped and *named*.
  "Queued 1,700 of your 1,738" is how you notice thirty-eight assets are
  covered by nothing.

### Missions

A mission is a goal the project's agent works at with nobody typing. Start,
watch and stop one from the Chat page or `/api/agent/missions`; the
`list_missions`, `get_mission` and `stop_mission` MCP tools watch and stop. It writes
into its own thread and runs until it reports done, spends its turn, token
or time budget, or is stopped. One per project; nothing runs until someone
starts one.

A mission can do less than a chat, never more:

- it acts as the person who started it, under `agent.allow_writes` and
  their role at each turn;
- scope, rules of engagement, the noise governor and the approval gate
  apply. A held action pauses it, and thread turbo does not apply;
- its write tools are a fixed list, with no replay, proofs, credential
  reads, scope or fleet changes, and `confirm` is never passed;
- it queues discovery scans only, naming hosts and ports and nothing else.
  Not `nmap` or `nuclei_tech`, whose defaults can try logins;
- it reads from a short list of tools: no captured traffic, task arguments
  or account records, and stored credentials are masked in what it does read;
- it cannot sign in: no stored credentials on its tasks, no user, path or
  query in a target, no storing secrets or asserting software, and its
  findings are not proved automatically.

`ODDJOB_MISSION_WORKER=0` leaves the worker off.

## Exploits and CVEs, held locally

Oddjob keeps its own copy of Exploit-DB and the NVD CVE list, and does
all matching against those tables.

**The point is that the client's inventory never leaves the building.**
Asking a third-party API "anything for Apache 2.4.49?" on behalf of a
host tells that third party what your client runs, when you looked, and
— over enough queries — the shape of their estate. A local copy answers
the same question and tells nobody.

```bash
# Site Config → Vulnerability feeds → Sync now, or:
curl -XPOST -H "Authorization: Bearer $KEY" \
     "$ODDJOB/api/vulnfeeds/sync?source=all"

curl -H "Authorization: Bearer $KEY" \
     "$ODDJOB/api/vulnfeeds/leads?product=Apache+httpd&version=2.4.49"
```

Exploit-DB is a single file and syncs in seconds. NVD is ~300k records;
the first run walks back to 2002 in resumable chunks and later runs are
incremental. Both refresh daily. An NVD API key in Site Config takes the
rate limit from 5 requests per 30s to 50 — worth having for the first
sync, optional after.

The lookup routes take **a product and version, never a host**. That is
the boundary, and it is enforced by the API shape rather than by
convention.

Three things the results are careful about, because a vulnerability feed
is unusually easy to over-read:

| the result says | it means |
|---|---|
| `exact` | a CPE names this exact version |
| `product only` | the CPE covers every version — not evidence about yours |
| `unknown` | NVD has not analysed this CVE yet, so it cannot be matched either way |

Every response carries the feed's age alongside it, because "no known
exploits" from a feed synced this morning and the same answer from one
that has never run are different claims. A feed that has never synced
says so rather than returning a confident empty list.

These are **leads, not findings**: a banner is often wrong, and a patched
host reports the same version as an unpatched one. Confirming them
against the target is the engagement.

## Versions

One number, in one file: **`VERSION`** at the repository root, a bare
semver triple. Everything else reads it and nothing else decides it.

```
VERSION                      0.0.1
  |
  |-- backend/app/version.py        Health view: "Oddjob version"
  |-- ghost/Makefile, Dockerfiles   -ldflags into config.Version, so
  |                                 every Ghost reports it on register
  |-- images.yml                    part of the image content key, and
  |                                 the org.opencontainers.image.version
  |                                 label on what it publishes
  `-- promote.yml                   reads that label back and makes it
                                    the release tag
```

**Site health** shows Oddjob's own version and what the fleet is
running — every version in use with a count, newest first, and a
separate line for Ghosts that have not reported one. A fleet split
across three versions is the thing worth seeing; "the newest one"
hides the two that are not.

### Bumping it

The **bump-version** workflow (Actions → Run workflow) is the only
thing that writes `VERSION`. Pick `build` (the patch component),
`minor` or `major`; it commits the new number to `main`. It does not
build or release anything.

Then **promote** turns a published image into a release: it reads the
version off the image's own label, retags that **digest** as
`cr0n1cx/oddjob:vX.Y.Z` / `:X.Y.Z` and the same for `cr0n1cx/ghost`, and
pushes the matching git tag onto the commit the image was built from.
It never rebuilds — the released bytes are the bytes that were running
overnight — and it computes no version of its own.

The git tag is the record. Docker Hub tags are a convenience over it:
hub tags get pruned and hand-edited, a git tag is what you check out to
reproduce a release. To prove a release is the image it claims to be:

```bash
docker buildx imagetools inspect cr0n1cx/oddjob:v0.0.2 --format '{{json .Manifest.Digest}}'
docker buildx imagetools inspect cr0n1cx/oddjob:nightly --format '{{json .Manifest.Digest}}'
```

### Local builds say so

A build that is not a release gets `-dev-<unix time of the last
commit>` appended — `0.0.1-dev-1759900000`. The *commit* time, not the
build time, so the same source always produces the same string.

```bash
scripts/version.sh             # 0.0.1-dev-1759900000
scripts/version.sh --release   # 0.0.1
ODDJOB_RELEASE=1 make release  # in ghost/, builds the bare version
```

The default is the dev suffix on purpose: forgetting the flag costs a
`-dev-` on a local binary, and forgetting it the other way round would
publish an unreleasable version. `scripts/check-version.sh` is what
stops that happening — it runs in the pre-commit hook, in CI's
`version` job, in the `ghost` and `docker` jobs against the actual
built artefacts, and in `promote` before anything is tagged.

## Tests

```bash
cd backend && uv run python runtests.py          # all suites
cd backend && uv run python runtests.py webtest  # one

cd frontend && npx tsc --noEmit && node test/hooks.check.mjs
```

Suites live in `backend/tests/`; `runtests.py` stays at the backend root
because it is the command you type. Each gets its own server, port and
database, and they refuse to run against `ODDJOB_DATABASE_URL`, so a
shell with the production DSN exported cannot point them at real data.

The backend suite needs `frontend/dist` to exist and it checks that the
API serves the built UI.

## Layout

```
backend/app/          FastAPI application
  importers/          one module per tool, sharing one intermediate form
  agent/              providers, tools, remediation worker
  reports/            report types, lint, attachments and ZIP export
  slack.py            outbound notifications
  slack_socket.py     inbound, over Socket Mode
backend/tests/        one suite per area
backend/alembic/      migrations
frontend/src/         React UI
frontend/test/        typecheck helpers and logic tests
VERSION               the one place the version number is decided
scripts/              version.sh, check-version.sh, check-secrets.sh —
                      one copy of each rule, run by CI and by the hooks
Dockerfile            multi-stage: UI build, deps, slim runtime
docker-compose.yml    the app and its database
docs/reference.md     the long version of all of this
CLAUDE.md             notes for working on this, and the traps
```

## Documentation

[`docs/reference.md`](docs/reference.md) is the detailed manual on every
subsystem, the reasoning behind it, and the traps found the hard way.

## Security

Please read [SECURITY.md](SECURITY.md) before deploying this. It holds
engagement data: findings, credentials and captured traffic including
session cookies.

## License

Apache 2.0. See [LICENSE](LICENSE).
