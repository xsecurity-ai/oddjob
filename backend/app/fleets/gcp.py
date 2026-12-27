"""Ghosts on Google Compute Engine.

API reference: https://cloud.google.com/compute/docs/reference/rest/v1

* Sign-in is a service account key: an RS256 assertion exchanged for a token
  at a FIXED endpoint (the key file's own `token_uri` is ignored, so a doctored
  file cannot send the assertion elsewhere).
* Ghosts go into a VPC network of this install's own. The `default` network
  ships with SSH and RDP open to the world; a new network denies all inbound
  until the one rule made here, which opens the Ghost ports.
* Rotation replaces the instance's EPHEMERAL external address (delete the
  access config, add one). Nothing is ever reserved, so there is nothing to
  leak; the address is stable for as long as the instance runs.
* No service account is attached to an instance.
"""
from __future__ import annotations

import time

import jwt

from .base import (
    POLL_TRIES,
    CloudApiError,
    Fleet,
    Http,
    LaunchUncertain,
    cached_token,
    name_slug,
    not_found,
)

API = "https://compute.googleapis.com/compute/v1"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/compute"
IMAGE = "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64"
_NAT = "external-nat"
_EPHEMERAL = "eph:"


class _OperationFailed(CloudApiError):
    """Google finished the operation and said no: nothing is left pending."""


def _token(email: str, private_key: str) -> str:
    def fetch() -> tuple[str, float]:
        now = int(time.time())
        try:
            assertion = jwt.encode(
                {"iss": email, "scope": SCOPE, "aud": TOKEN_URL,
                 "iat": now, "exp": now + 3600}, private_key, algorithm="RS256")
        except Exception:  # noqa: BLE001 -- the message may quote the key
            raise CloudApiError("the service account's private key could not "
                                "be read", "InvalidKey") from None
        r = Http(TOKEN_URL, secrets=(assertion,)).call("POST", TOKEN_URL, data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion})
        return r["access_token"], float(r.get("expires_in") or 3600)

    return cached_token(("gcp", email, private_key), fetch)


class GcpFleet(Fleet):
    ip_noun = "external IP"
    extra_security_group = True     # it is a network tag

    def __init__(self, email: str, private_key: str, project: str, region: str):
        super().__init__(region)
        self.email = email
        self.project = project
        self.base = f"{API}/projects/{project}"
        self.http = Http(self.base, token=lambda: _token(email, private_key),
                         secrets=(private_key,))
        self.network = f"oddjob-{self.iid}"
        self.tag = f"oddjob-ghost-{self.iid}"
        self.labels = {"oddjob": "ghost", "oddjob-install": self.iid}

    def check(self) -> dict:
        p = self.http.call("GET", self.base)
        return {"account": p.get("name") or self.project, "arn": self.email,
                "user_id": p.get("id")}

    def _list(self, url: str) -> list[dict]:
        out: list[dict] = []
        token = None
        for _ in range(50):
            r = self.http.call("GET", url,
                               params={"pageToken": token} if token else None)
            out += r.get("items") or []
            token = r.get("nextPageToken")
            if not token:
                break
        return out

    def regions(self) -> list[str]:
        return sorted(r["name"] for r in self._list("/regions")
                      if r.get("status", "UP") == "UP")

    def _region(self) -> dict:
        return self.http.call("GET", f"/regions/{self.region}")

    def _zones(self) -> list[str]:
        zones = [z.rsplit("/", 1)[-1] for z in self._region().get("zones") or []]
        if not zones:
            raise CloudApiError(f"no zones in {self.region}")
        return sorted(zones)

    def offerings(self, want: set[str]) -> set[str]:
        zone = self._zones()[0]
        return {m["name"] for m in self._list(f"/zones/{zone}/machineTypes")
                if m.get("name") in want}

    def resolve_ami(self) -> str:
        return IMAGE

    def eip_headroom(self) -> dict:
        try:
            quotas = {q["metric"]: q for q in self._region().get("quotas") or []}
        except CloudApiError as e:
            return self.headroom(note=f"quota not readable: {e}")
        ip = quotas.get("IN_USE_ADDRESSES")
        if not ip:
            return self.headroom(note="no address quota reported")
        room = [ip["limit"] - ip["usage"]]
        if "INSTANCES" in quotas:
            room.append(quotas["INSTANCES"]["limit"] - quotas["INSTANCES"]["usage"])
        return self.headroom(in_use=int(ip["usage"]), quota=int(ip["limit"]),
                             free=max(int(min(room)), 0))

    def _wait(self, op: dict) -> None:
        """Wait for a zone, region or global operation and raise its error."""
        for _ in range(POLL_TRIES):
            if op.get("status") == "DONE":
                errs = (op.get("error") or {}).get("errors") or []
                if errs:
                    code = str(errs[0].get("code") or "OperationFailed")
                    raise _OperationFailed(
                        f"{op.get('operationType')}: {code}: "
                        f"{errs[0].get('message', '')}"[:400], code)
                return
            link = str(op.get("selfLink") or "")
            if not link.startswith(API + "/"):
                raise CloudApiError("operation link was not a Compute Engine URL")
            # A plain GET, not `.../wait`: that one holds the request open
            # for up to two minutes, past the client's timeout.
            self._sleep(2)
            op = self.http.call("GET", link)
        raise CloudApiError(f"{op.get('operationType')}: did not finish")

    def _ensure_network(self) -> str:
        url = f"/global/networks/{self.network}"
        if self.http.get_or_none(url) is None:
            try:
                self._wait(self.http.call("POST", "/global/networks", json={
                    "name": self.network, "autoCreateSubnetworks": True,
                    "description": "Oddjob Ghosts"}))
            except CloudApiError as e:
                if e.status != 409:
                    raise
        return f"projects/{self.project}/global/networks/{self.network}"

    def prepare_ipv6(self, *, subnet_id: str | None, security_group_id: str | None,
                     instance_type: str, reserved: int = 0) -> dict:
        """A subnet with external IPv6. An auto-mode network cannot have one,
        so this is a second, custom-mode network next to the usual one."""
        if subnet_id:
            sub = self.http.call("GET", f"{API}/{subnet_id.lstrip('/')}")
            if (sub.get("stackType") != "IPV4_IPV6"
                    or sub.get("ipv6AccessType") != "EXTERNAL"):
                raise CloudApiError("the account's subnet has no external IPv6 range")
            return {"subnet_id": subnet_id}
        net = f"{self.network}-v6"
        url = f"/global/networks/{net}"
        have = self.http.get_or_none(url)
        if have is None:
            try:
                self._wait(self.http.call("POST", "/global/networks", json={
                    "name": net, "autoCreateSubnetworks": False,
                    "description": "Oddjob Ghosts with IPv6"}))
            except CloudApiError as e:
                if e.status != 409:
                    raise
            have = self.http.call("GET", url)
        path = f"/regions/{self.region}/subnetworks/{net}"
        sub = self.http.get_or_none(path)
        # Ranges must not overlap between regions. Counting is enough unless
        # one was deleted or another launch is making one now: then try on.
        first = len(have.get("subnetworks") or [])
        for i in range(first, first + 8):
            if sub is not None:
                break
            try:
                self._wait(self.http.call(
                    "POST", f"/regions/{self.region}/subnetworks", json={
                        "name": net, "ipCidrRange": f"10.{64 + i // 16}.{i % 16 * 16}.0/20",
                        "network": f"projects/{self.project}/global/networks/{net}",
                        "stackType": "IPV4_IPV6", "ipv6AccessType": "EXTERNAL"}))
            except CloudApiError as e:
                overlap = "overlap" in str(e).lower() or "conflict" in str(e).lower()
                if e.status != 409 and not overlap:
                    raise
            sub = self.http.get_or_none(path)
        if sub is None:
            raise CloudApiError(f"no free range for a subnet in {self.region}")
        return {"subnet_id": f"projects/{self.project}{path}"}

    def open_ipv6(self, ports, *, subnet_id: str | None = None,
                  group: str | None = None) -> None:
        """The same ports as `ensure_ghost_sg`, in a rule of its own: one rule
        cannot name both families."""
        sub = self.http.call("GET", f"{API}/{str(subnet_id).lstrip('/')}")
        network = sub["network"].split("/compute/v1/")[-1]
        self._allow(self._rule(network) + "6", network, "::/0", ports)

    def _rule(self, network: str) -> str:
        return name_slug(f"{self.network}-{network.rsplit('/', 1)[-1]}", 56) + "-in"

    def ensure_ghost_sg(self, ports, *, subnet_id: str | None = None) -> str:
        """One ingress rule, for this install's instances only, on the
        network they will be in. Returns "" -- the network tag is always
        applied, so there is nothing for `launch` to be handed."""
        if subnet_id:
            sub = self.http.call("GET", f"{API}/{subnet_id.lstrip('/')}")
            network = sub["network"].split("/compute/v1/")[-1]
            rule = self._rule(network)
        else:
            network = self._ensure_network()
            rule = f"{self.network}-inbound"
        self._allow(rule, network, "0.0.0.0/0", ports)
        return ""

    def _allow(self, rule: str, network: str, source: str, ports) -> None:
        want = sorted({int(p) for p in ports})
        url = f"/global/firewalls/{rule}"
        have = self.http.get_or_none(url)
        if have is None:
            try:
                self._wait(self.http.call("POST", "/global/firewalls", json={
                    "name": rule, "network": network, "direction": "INGRESS",
                    "sourceRanges": [source], "targetTags": [self.tag],
                    "allowed": [{"IPProtocol": "tcp",
                                 "ports": [str(p) for p in want]}],
                    "description": "Oddjob Ghost inbound: decoy page and OOB callbacks"}))
            except CloudApiError as e:
                if e.status != 409:
                    raise
            return
        open_now = {int(p) for a in have.get("allowed") or []
                    if a.get("IPProtocol") == "tcp"
                    for p in a.get("ports") or [] if p.isdigit()}
        if not set(want) <= open_now:
            self._wait(self.http.call("PATCH", url, json={"allowed": [
                {"IPProtocol": "tcp",
                 "ports": [str(p) for p in sorted(open_now | set(want))]}]}))

    def launch(self, *, ami: str, instance_type: str, user_data: str,
               name: str, subnet_id: str | None, security_group_id: str | None,
               key_name: str | None, ipv6: dict | None = None) -> str:
        """-> "zone/name". Tries each zone of the region in turn when one is
        out of the machine type."""
        inst = name_slug(name)
        nic: dict = {"accessConfigs": [{"name": _NAT, "type": "ONE_TO_ONE_NAT"}]}
        if subnet_id:
            nic["subnetwork"] = subnet_id
        else:
            nic["network"] = self._ensure_network()
        if ipv6:
            nic["stackType"] = "IPV4_IPV6"
            nic["ipv6AccessConfigs"] = [{
                "name": "external-ipv6", "type": "DIRECT_IPV6",
                "networkTier": "PREMIUM"}]
        tags = [self.tag] + ([security_group_id] if security_group_id else [])
        last: CloudApiError | None = None
        for zone in self._zones():
            body = {
                "name": inst,
                "machineType": f"zones/{zone}/machineTypes/{instance_type}",
                "labels": self.labels, "tags": {"items": tags},
                "disks": [{"boot": True, "autoDelete": True, "initializeParams": {
                    "sourceImage": ami, "diskSizeGb": "20", "labels": self.labels}}],
                "networkInterfaces": [nic],
                "metadata": {"items": [
                    {"key": "user-data", "value": user_data},
                    {"key": "block-project-ssh-keys", "value": "true"}]},
            }
            iid = f"{zone}/{inst}"
            try:
                op = self.http.call("POST", f"/zones/{zone}/instances", json=body)
            except CloudApiError as e:
                if 0 < e.status < 500:          # refused: nothing was made
                    raise
                self._abandon(iid, e)
            try:
                self._wait(op)
                return iid
            except _OperationFailed as e:
                if "RESOURCE_POOL_EXHAUSTED" not in e.response["Error"]["Code"]:
                    raise
                last = e
            except CloudApiError as e:
                self._abandon(iid, e)
        raise last or CloudApiError(f"no zone in {self.region} took the instance")

    def _abandon(self, instance_id: str, why: CloudApiError) -> None:
        """An insert that may have been accepted, with no answer to say how it
        went. Delete the instance if it is there; always raises."""
        try:
            if self._ours(instance_id) is not None:
                self.terminate_instance(instance_id)
                removed = True
            else:
                removed = False         # not visible yet is not "not coming"
        except CloudApiError:
            removed = False
        if removed:
            raise CloudApiError(f"{why}; the instance was deleted") from why
        raise LaunchUncertain(
            f"{why}; instance {instance_id} may still appear: kill this Ghost "
            f"to terminate it", instance_id) from why

    def _path(self, instance_id: str) -> str:
        zone, _, name = instance_id.partition("/")
        return f"/zones/{zone}/instances/{name}"

    def _instance(self, instance_id: str) -> dict | None:
        return self.http.get_or_none(self._path(instance_id))

    def _ours(self, instance_id: str) -> dict | None:
        """The instance if it exists; raises if it is not this install's."""
        i = self._instance(instance_id)
        if i is not None and (i.get("labels") or {}).get("oddjob-install") != self.iid:
            raise CloudApiError(f"instance {instance_id} does not carry this "
                                f"install's label; not touching it")
        return i

    def wait_running(self, instance_id: str) -> None:
        for _ in range(POLL_TRIES):
            i = self._instance(instance_id)
            if i and i.get("status") == "RUNNING":
                return
            if i and i.get("status") in ("TERMINATED", "STOPPING"):
                break
            self._sleep(3)
        raise CloudApiError(f"instance {instance_id} did not reach RUNNING")

    @staticmethod
    def _nat(instance: dict) -> dict | None:
        nics = instance.get("networkInterfaces") or [{}]
        return next(iter(nics[0].get("accessConfigs") or []), None)

    def public_ip(self, instance_id: str) -> str | None:
        try:
            return (self._nat(self._instance(instance_id) or {}) or {}).get("natIP")
        except CloudApiError:
            return None

    def _add_address(self, instance_id: str) -> str:
        self._wait(self.http.call(
            "POST", self._path(instance_id) + "/addAccessConfig",
            params={"networkInterface": "nic0"},
            json={"name": _NAT, "type": "ONE_TO_ONE_NAT"}))
        ip = self.public_ip(instance_id)
        if not ip:
            raise CloudApiError("the new access config has no address")
        return ip

    def allocate_and_associate(self, instance_id: str, *,
                               agent_id: int | None = None,
                               name: str | None = None) -> tuple[str, str]:
        """The address the instance already has, or a new one if it has none."""
        i = self._ours(instance_id)
        if i is None:
            raise not_found(f"instance {instance_id} is gone")
        ip = (self._nat(i) or {}).get("natIP") or self._add_address(instance_id)
        return _EPHEMERAL + ip, ip

    def reassociate(self, instance_id: str, old_alloc: str | None, *,
                    agent_id: int | None = None, name: str | None = None,
                    old_ip: str | None = None) -> dict:
        i = self._ours(instance_id)
        if i is None:
            raise not_found(f"instance {instance_id} is gone")
        nat = self._nat(i)
        before = (nat or {}).get("natIP") or old_ip
        if nat:
            self._wait(self.http.call(
                "POST", self._path(instance_id) + "/deleteAccessConfig",
                params={"networkInterface": "nic0",
                        "accessConfig": nat.get("name") or _NAT}))
        try:
            ip = self._add_address(instance_id)
        except CloudApiError as e:
            return {"alloc": None, "ip": None, "leaked": None, "swapped": True,
                    "error": e}
        if ip == before:
            raise CloudApiError(f"Google Cloud handed back the same address {ip}")
        return {"alloc": _EPHEMERAL + ip, "ip": ip, "leaked": None,
                "swapped": False, "error": None}

    def release(self, alloc: str) -> bool:
        return True             # ephemeral: it goes with the access config

    def terminate_instance(self, instance_id: str) -> None:
        if self._ours(instance_id) is None:
            return
        self._wait(self.http.call("DELETE", self._path(instance_id)))
