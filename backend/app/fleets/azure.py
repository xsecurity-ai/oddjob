"""Ghosts on Azure virtual machines.

API reference: https://learn.microsoft.com/en-us/rest/api/azure/

* Sign-in is an app registration's client secret (client credentials).
* Everything lives in one resource group of this install's own, and carries
  its tags. Nothing outside it is read for deletion.
* One VNet and one network security group per region. The group opens the
  Ghost ports from the Internet and denies VNet-inbound, which Azure's
  default rules would otherwise allow between Ghosts. It is attached to each
  network interface, so it applies on an operator's own subnet too.
* Public IPs are Standard SKU, static, and tagged; rotation creates a new
  one, moves the interface to it and deletes the old one.
* A Linux VM must have a password or an SSH key. A throwaway key is made and
  its private half discarded; port 22 is not open in any case.
"""
from __future__ import annotations

import base64
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .base import (
    POLL_SECONDS,
    POLL_TRIES,
    CloudApiError,
    Fleet,
    Http,
    LaunchUncertain,
    cached_token,
    log,
    name_slug,
    not_found,
    now_stamp,
)

API = "https://management.azure.com"
LOGIN = "https://login.microsoftonline.com"
#: publisher:offer:sku:version
IMAGE = "Canonical:ubuntu-24_04-lts:server:latest"
_NET = "2024-05-01"
_VM = "2024-07-01"
_RES = "2022-09-01"
_SUB = "2022-12-01"
_DISK = "2024-03-02"
#: Azure's error codes for "no more public IPs".
_QUOTA_CODES = ("PublicIPCountLimitReached",
                "StandardSkuPublicIPCountLimitReached")


def _token(tenant: str, client_id: str, secret: str) -> str:
    def fetch() -> tuple[str, float]:
        url = f"{LOGIN}/{tenant}/oauth2/v2.0/token"
        r = Http(url, secrets=(secret,)).call("POST", url, data={
            "grant_type": "client_credentials", "client_id": client_id,
            "client_secret": secret, "scope": f"{API}/.default"})
        return r["access_token"], float(r.get("expires_in") or 3600)

    return cached_token(("azure", tenant, client_id, secret), fetch)


class AzureFleet(Fleet):
    def __init__(self, tenant: str, client_id: str, secret: str,
                 subscription: str, region: str):
        super().__init__(region)
        self.client_id = client_id
        self.sub = f"/subscriptions/{subscription}"
        self.rg_name = f"oddjob-{self.iid}"
        self.rg = f"{self.sub}/resourceGroups/{self.rg_name}"
        self.http = Http(API, token=lambda: _token(tenant, client_id, secret),
                         secrets=(secret,))
        self.prefix = f"oj-{self.iid}"
        self.tags = {"oddjob": "ghost", "oddjob-install": self.iid}

    # ------------------------------------------------------------- plumbing
    def _url(self, kind: str, name: str = "") -> str:
        provider = "Microsoft.Compute" if kind in (
            "virtualMachines", "disks") else "Microsoft.Network"
        return f"{self.rg}/providers/{provider}/{kind}" + (f"/{name}" if name else "")

    def _v(self, url: str) -> dict:
        if "/virtualMachines" in url:
            return {"api-version": _VM}
        if "/disks" in url:
            return {"api-version": _DISK}
        return {"api-version": _NET}

    def _get(self, url: str) -> dict | None:
        return self.http.get_or_none(url, params=self._v(url))

    def _list(self, url: str, params: dict | None = None) -> list[dict]:
        out: list[dict] = []
        params = params or self._v(url)
        for _ in range(50):
            r = self.http.call("GET", url, params=params)
            out += r.get("value") or []
            url = r.get("nextLink")
            if not url:
                break
            if not url.startswith(API + "/"):
                raise CloudApiError("nextLink was not an Azure URL")
            params = None
        return out

    def _finish(self, r) -> None:
        """Wait out a long-running PUT or DELETE."""
        poll = r.headers.get("Azure-AsyncOperation")
        location = r.headers.get("Location") if r.status_code == 202 else None
        url = poll or location
        if not url:
            return
        if not url.startswith(API + "/"):
            raise CloudApiError("operation URL was not an Azure URL")
        for _ in range(POLL_TRIES):
            self._sleep(POLL_SECONDS)
            got = self.http.send("GET", url)
            if not poll:
                if got.status_code != 202:
                    return
                continue
            body = got.json()
            status = body.get("status")
            if status == "Succeeded":
                return
            if status in ("Failed", "Canceled"):
                err = body.get("error") or {}
                code = str(err.get("code") or status)
                raise CloudApiError(
                    self.http.scrub(f"{code}: {err.get('message', '')}"),
                    "AddressLimitExceeded" if code in _QUOTA_CODES else code)
        raise CloudApiError("Azure operation did not finish")

    def _put(self, url: str, body: dict) -> None:
        try:
            self._finish(self.http.send("PUT", url, params=self._v(url), json=body))
        except CloudApiError as e:
            if e.response["Error"]["Code"] in _QUOTA_CODES:
                raise CloudApiError(str(e), "AddressLimitExceeded") from e
            raise

    def _delete(self, url: str) -> None:
        try:
            self._finish(self.http.send("DELETE", url, params=self._v(url)))
        except CloudApiError as e:
            if e.status != 404:
                raise

    def _mine(self, res: dict | None) -> bool:
        return bool(res) and (res.get("tags") or {}).get("oddjob-install") == self.iid

    # ---------------------------------------------------------------- reads
    def check(self) -> dict:
        s = self.http.call("GET", self.sub, params={"api-version": _SUB})
        return {"account": s.get("displayName") or s.get("subscriptionId"),
                "arn": self.client_id, "user_id": s.get("subscriptionId")}

    def regions(self) -> list[str]:
        return sorted(
            x["name"] for x in self._list(f"{self.sub}/locations",
                                          {"api-version": _SUB})
            if (x.get("metadata") or {}).get("regionType", "Physical") == "Physical")

    def offerings(self, want: set[str]) -> set[str]:
        url = f"{self.sub}/providers/Microsoft.Compute/locations/{self.region}/vmSizes"
        return {s["name"] for s in self._list(url, {"api-version": _VM})
                if s.get("name") in want}

    def resolve_ami(self) -> str:
        return IMAGE

    def eip_headroom(self) -> dict:
        try:
            net = self._list(
                f"{self.sub}/providers/Microsoft.Network/locations/{self.region}/usages",
                {"api-version": _NET})
            comp = self._list(
                f"{self.sub}/providers/Microsoft.Compute/locations/{self.region}/usages",
                {"api-version": _VM})
        except CloudApiError as e:
            return self.headroom(note=f"quota not readable: {e}")
        use = {u["name"]["value"]: u for u in net + comp}
        ips = [use[n] for n in ("StandardSkuPublicIpAddresses", "PublicIPAddresses")
               if n in use]
        if not ips:
            return self.headroom(note="no public IP quota reported")
        tightest = min(ips, key=lambda u: u["limit"] - u["currentValue"])
        room = [u["limit"] - u["currentValue"] for u in ips]
        if "virtualMachines" in use:
            v = use["virtualMachines"]
            room.append(v["limit"] - v["currentValue"])
        return self.headroom(in_use=int(tightest["currentValue"]),
                             quota=int(tightest["limit"]),
                             free=max(int(min(room)), 0))

    # -------------------------------------------------------------- network
    def _ensure_group(self) -> None:
        if self.http.get_or_none(self.rg, params={"api-version": _RES}) is None:
            self.http.call("PUT", self.rg, params={"api-version": _RES},
                           json={"location": self.region, "tags": self.tags})

    def _vnet_name(self) -> str:
        return f"{self.prefix}-{self.region}"

    def _ensure_vnet(self) -> str:
        url = self._url("virtualNetworks", self._vnet_name())
        if self._get(url) is None:
            self._put(url, {"location": self.region, "tags": self.tags, "properties": {
                "addressSpace": {"addressPrefixes": ["10.77.0.0/16"]},
                "subnets": [{"name": "ghosts",
                             "properties": {"addressPrefix": "10.77.0.0/20"}}]}})
        return url + "/subnets/ghosts"

    def prepare_ipv6(self, *, subnet_id: str | None, security_group_id: str | None,
                     instance_type: str, reserved: int = 0) -> dict:
        """A dual-stack subnet: the operator's if it is one, else in a VNet
        next to the usual one, which is left as it is. The security group is
        on the interface and its rule covers both families."""
        # An IPv6 address counts against the same quota as IPv4 ones, and
        # must not take what a launch in progress was promised.
        free = self.eip_headroom()["free"]
        if free is not None and free - reserved < 1:
            raise CloudApiError("no public IP left in the quota for an IPv6 address")
        if subnet_id:
            props = (self.http.call("GET", subnet_id, params={"api-version": _NET})
                     .get("properties") or {})
            if not any(":" in p for p in props.get("addressPrefixes") or []):
                raise CloudApiError("the account's subnet has no IPv6 range")
            return {"subnet_id": subnet_id}
        self._ensure_group()
        url = self._url("virtualNetworks", f"{self._vnet_name()}-v6")
        if self._get(url) is None:
            self._put(url, {"location": self.region, "tags": self.tags, "properties": {
                "addressSpace": {"addressPrefixes": ["10.78.0.0/16", "fd77:6f6a::/48"]},
                "subnets": [{"name": "ghosts", "properties": {
                    "addressPrefixes": ["10.78.0.0/20", "fd77:6f6a::/64"]}}]}})
        return {"subnet_id": url + "/subnets/ghosts"}

    def ensure_ghost_sg(self, ports, *, subnet_id: str | None = None) -> str:
        self._ensure_group()
        url = self._url("networkSecurityGroups", f"{self._vnet_name()}-nsg")
        have = self._get(url)
        want = {int(p) for p in ports}
        if have is not None:
            if not self._mine(have):
                raise CloudApiError("the security group of this name is not ours")
            for rule in (have.get("properties") or {}).get("securityRules") or []:
                if rule.get("name") == "oddjob-ghost-inbound":
                    now = {int(p) for p in
                           rule["properties"].get("destinationPortRanges") or []}
                    if want <= now:
                        return url
                    want |= now
        base = {"sourcePortRange": "*", "destinationAddressPrefix": "*",
                "direction": "Inbound"}
        self._put(url, {"location": self.region, "tags": self.tags, "properties": {
            "securityRules": [
                {"name": "oddjob-ghost-inbound", "properties": {
                    **base, "priority": 100, "access": "Allow", "protocol": "Tcp",
                    "sourceAddressPrefix": "Internet",
                    "destinationPortRanges": [str(p) for p in sorted(want)]}},
                {"name": "oddjob-deny-vnet", "properties": {
                    **base, "priority": 4000, "access": "Deny", "protocol": "*",
                    "sourceAddressPrefix": "VirtualNetwork",
                    "destinationPortRange": "*"}}]}})
        return url

    # ------------------------------------------------------------ addresses
    def _create_ip(self, version: str = "IPv4") -> str:
        name = f"{self.prefix}-ip-{secrets.token_hex(4)}"
        self._put(self._url("publicIPAddresses", name), {
            "location": self.region, "sku": {"name": "Standard"},
            "tags": {**self.tags, "oddjob:allocated": now_stamp()},
            "properties": {"publicIPAllocationMethod": "Static",
                           "publicIPAddressVersion": version}})
        return name

    def _ip_of(self, name: str) -> str | None:
        r = self._get(self._url("publicIPAddresses", name))
        return ((r or {}).get("properties") or {}).get("ipAddress")

    @staticmethod
    def _conf(nic: dict | None, version: str = "IPv4") -> dict:
        """The properties of the interface's configuration for this family."""
        for c in ((nic or {}).get("properties") or {}).get("ipConfigurations") or []:
            p = c.get("properties") or {}
            if (p.get("privateIPAddressVersion") or "IPv4") == version:
                return p
        return {}

    def _point_nic(self, nic_url: str, ip_name: str | None,
                   version: str = "IPv4") -> None:
        nic = self._get(nic_url)
        if nic is None:
            raise not_found("the network interface is gone")
        if not self._mine(nic):
            raise CloudApiError("that network interface is not ours")
        conf = self._conf(nic, version)
        if ip_name is None:
            conf.pop("publicIPAddress", None)
        else:
            conf["publicIPAddress"] = {
                "id": self._url("publicIPAddresses", ip_name)}
        self._put(nic_url, {"location": nic["location"], "tags": nic["tags"],
                            "properties": nic["properties"]})

    def _nic_of(self, vm_name: str) -> str:
        return f"{vm_name}-nic"

    def _nic_ip_name(self, instance_id: str, version: str = "IPv4") -> str | None:
        nic = self._get(self._url("networkInterfaces", self._nic_of(instance_id)))
        pip = self._conf(nic, version).get("publicIPAddress")
        return pip["id"].rsplit("/", 1)[-1] if pip else None

    def public_ip(self, instance_id: str) -> str | None:
        try:
            name = self._nic_ip_name(instance_id)
            return self._ip_of(name) if name else None
        except CloudApiError:
            return None

    def _associate(self, instance_id: str, alloc: str) -> None:
        self._point_nic(
            self._url("networkInterfaces", self._nic_of(instance_id)), alloc)

    def _new_address(self, instance_id: str) -> tuple[str, str]:
        new = self._create_ip()
        try:
            self._associate(instance_id, new)
        except Exception:
            self.release(new)
            raise
        return new, self._ip_of(new) or ""

    def allocate_and_associate(self, instance_id: str, *,
                               agent_id: int | None = None,
                               name: str | None = None) -> tuple[str, str]:
        """The address the interface has, else a new one. At launch it already
        has one (a VM with none may have no way out to install anything)."""
        current = self._nic_ip_name(instance_id)
        if current:
            return current, self._ip_of(current) or ""
        return self._new_address(instance_id)

    def reassociate(self, instance_id: str, old_alloc: str | None, *,
                    agent_id: int | None = None, name: str | None = None,
                    old_ip: str | None = None) -> dict:
        """New address on the interface, then delete the old one. With the
        quota full, delete first (`swap`)."""
        try:
            alloc, ip = self._new_address(instance_id)
        except CloudApiError as e:
            if e.response["Error"]["Code"] != "AddressLimitExceeded" or not old_alloc:
                raise
            return self.swap(instance_id, old_alloc, agent_id=agent_id,
                             name=name, old_ip=old_ip)
        leaked = None
        if old_alloc and old_alloc != alloc and not self.release(old_alloc):
            leaked = old_alloc
        return {"alloc": alloc, "ip": ip, "leaked": leaked, "swapped": False,
                "error": None}

    def release(self, alloc: str) -> bool:
        url = self._url("publicIPAddresses", alloc)
        try:
            pip = self._get(url)
            if pip is None:
                return True
            if not self._mine(pip):
                log.warning("public IP %s is not tagged as ours; left alone", alloc)
                return False
            conf = (pip.get("properties") or {}).get("ipConfiguration")
            if conf:
                nic_url = conf["id"].split("/ipConfigurations/")[0]
                if not nic_url.lower().startswith(self.rg.lower() + "/"):
                    return False
                self._point_nic(nic_url, None,
                                pip["properties"].get("publicIPAddressVersion") or "IPv4")
            self._delete(url)
            return True
        except CloudApiError as e:
            if e.status == 404:
                return True
            log.warning("could not release public IP %s: %s", alloc, e)
            return False

    def ghost_addresses(self) -> list[dict]:
        if self.http.get_or_none(self.rg, params={"api-version": _RES}) is None:
            return []
        out = []
        for p in self._list(self._url("publicIPAddresses")):
            if not self._mine(p) or p.get("location") != self.region:
                continue
            props = p.get("properties") or {}
            row = {"AllocationId": p["name"], "PublicIp": props.get("ipAddress"),
                   "TagMap": dict(p.get("tags") or {})}
            if props.get("ipConfiguration"):
                row["AssociationId"] = props["ipConfiguration"]["id"]
            out.append(row)
        return out

    # ------------------------------------------------------------ instances
    def launch(self, *, ami: str, instance_type: str, user_data: str,
               name: str, subnet_id: str | None, security_group_id: str | None,
               key_name: str | None, ipv6: dict | None = None) -> str:
        vm = name_slug(name)
        self._ensure_group()
        subnet = subnet_id or self._ensure_vnet()
        parts = ami.split(":")
        if ami.startswith("/subscriptions/"):
            image: dict = {"id": ami}
        elif len(parts) == 4:
            image = dict(zip(("publisher", "offer", "sku", "version"), parts,
                             strict=True))
        else:
            raise CloudApiError("image must be publisher:offer:sku:version or a "
                                "resource id")
        ip_name = self._create_ip()
        ip6_name: str | None = None
        nic_url = self._url("networkInterfaces", self._nic_of(vm))
        try:
            nic_props: dict = {"ipConfigurations": [{"name": "ip1", "properties": {
                "subnet": {"id": subnet},
                "publicIPAddress": {
                    "id": self._url("publicIPAddresses", ip_name)}}}]}
            if ipv6:
                ip6_name = self._create_ip("IPv6")
                nic_props["ipConfigurations"][0]["properties"]["primary"] = True
                nic_props["ipConfigurations"].append({"name": "ip6", "properties": {
                    "subnet": {"id": subnet}, "privateIPAddressVersion": "IPv6",
                    "publicIPAddress": {
                        "id": self._url("publicIPAddresses", ip6_name)}}})
            if security_group_id:
                nic_props["networkSecurityGroup"] = {"id": security_group_id}
            self._put(nic_url, {
                "location": self.region,
                "tags": {**self.tags, "oddjob:allocated": now_stamp()},
                "properties": nic_props})
            self._put(self._url("virtualMachines", vm), {
                "location": self.region, "tags": self.tags, "properties": {
                    "hardwareProfile": {"vmSize": instance_type},
                    "storageProfile": {
                        "imageReference": image,
                        "osDisk": {
                            "name": f"{vm}-os", "createOption": "FromImage",
                            "deleteOption": "Delete",
                            "managedDisk": {"storageAccountType": "StandardSSD_LRS"}}},
                    "osProfile": {
                        "computerName": vm, "adminUsername": "oddjob",
                        "customData": base64.b64encode(user_data.encode()).decode(),
                        "linuxConfiguration": {
                            "disablePasswordAuthentication": True,
                            "ssh": {"publicKeys": [{
                                "path": "/home/oddjob/.ssh/authorized_keys",
                                "keyData": key_name or _throwaway_key()}]}}},
                    "networkProfile": {"networkInterfaces": [{
                        "id": nic_url,
                        "properties": {"deleteOption": "Delete"}}]}}})
        except Exception as why:
            left = False
            for i, step in enumerate((
                    lambda: self._delete(self._url("virtualMachines", vm)),
                    lambda: self._delete(nic_url),
                    lambda: self.release(ip_name),
                    lambda: ip6_name and self.release(ip6_name))):
                try:
                    step()
                except CloudApiError as e:
                    left = left or i == 0
                    log.warning("cleanup after failed launch of %s: %s", vm, e)
            if left:
                raise LaunchUncertain(
                    f"{why}; VM {vm} could not be removed: kill this Ghost to "
                    f"terminate it", vm) from why
            raise
        return vm

    def wait_running(self, instance_id: str) -> None:
        url = self._url("virtualMachines", instance_id)
        for _ in range(POLL_TRIES):
            vm = self._get(url)
            state = ((vm or {}).get("properties") or {}).get("provisioningState")
            if state == "Succeeded":
                return
            if state == "Failed":
                break
            self._sleep(POLL_SECONDS)
        raise CloudApiError(f"VM {instance_id} did not provision")

    def terminate_instance(self, instance_id: str) -> None:
        url = self._url("virtualMachines", instance_id)
        vm = self._get(url)
        if vm is not None and not self._mine(vm):
            raise CloudApiError(f"VM {instance_id} is not tagged as ours; "
                                f"not deleting it")
        # Read before deleting: the interface goes with the VM.
        ip_names = [self._nic_ip_name(instance_id, v) for v in ("IPv4", "IPv6")]
        if vm is not None:
            self._delete(url)
        nic_url = self._url("networkInterfaces", self._nic_of(instance_id))
        if self._mine(self._get(nic_url)):
            self._delete(nic_url)
        for ip_name in filter(None, ip_names):
            self.release(ip_name)

    def instance_enis(self, instance_id: str) -> list[str]:
        return [self._nic_of(instance_id)]

    def orphan_enis(self) -> list[dict]:
        """Our interfaces attached to no VM and older than the sweep's grace
        (one mid-launch is momentarily unattached)."""
        from datetime import UTC, datetime

        from ..cloudaws import SWEEP_GRACE, _allocated_at

        if self.http.get_or_none(self.rg, params={"api-version": _RES}) is None:
            return []
        out = []
        for n in self._list(self._url("networkInterfaces")):
            born = _allocated_at(n.get("tags") or {})
            if (self._mine(n) and n.get("location") == self.region
                    and not (n.get("properties") or {}).get("virtualMachine")
                    and born is not None
                    and datetime.now(UTC) - born >= SWEEP_GRACE):
                out.append({"NetworkInterfaceId": n["name"]})
        return out

    def delete_eni(self, eni_id: str) -> bool:
        url = self._url("networkInterfaces", eni_id)
        try:
            nic = self._get(url)
            if nic is None:
                return True
            if not self._mine(nic) or (nic.get("properties") or {}).get("virtualMachine"):
                return False
            self._delete(url)
            return True
        except CloudApiError as e:
            log.warning("could not delete interface %s: %s", eni_id, e)
            return False


def _throwaway_key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return key.public_key().public_bytes(
        serialization.Encoding.OpenSSH,
        serialization.PublicFormat.OpenSSH).decode()
