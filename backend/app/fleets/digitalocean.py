"""Ghosts on DigitalOcean: Droplets, Reserved IPs and a Cloud Firewall.

API reference: https://docs.digitalocean.com/reference/api/

Three things differ from EC2 and each shapes this file:

* A Droplet with no firewall accepts everything. So the firewall (attached by
  this install's tag, which applies it at creation) must exist BEFORE a
  Droplet does, and `launch` refuses without it.
* Reserved IPs take no tags. Ownership is a DigitalOcean *project* named for
  this install: every address is reserved into it, and only addresses in it
  are ever released.
* A Reserved IP changes INBOUND only. Outbound keeps the Droplet's own
  address unless the default route points at the anchor gateway, which the
  cloud-init below keeps in step with whether an address is assigned. Without
  that, rotation would not change what a target sees.
"""
from __future__ import annotations

from .base import (
    POLL_SECONDS,
    POLL_TRIES,
    CloudApiError,
    Fleet,
    Http,
    first_seen,
    log,
    name_slug,
)

API = "https://api.digitalocean.com"
IMAGE = "ubuntu-24-04-x64"

#: Keeps outbound traffic on the Reserved IP whenever one is assigned, and on
#: the Droplet's own address when none is. Runs every 10 s under systemd.
_ROUTE_SETUP = r"""passwd -l root || true
cat > /usr/local/sbin/oddjob-egress <<'ODDJOB_EOF'
#!/bin/sh
M=http://169.254.169.254/metadata/v1
last=
while true; do
  active=$(curl -sf --max-time 3 $M/reserved_ip/ipv4/active)
  if [ "$active" = "true" ]; then kind=anchor_ipv4; else kind=ipv4; fi
  gw=$(curl -sf --max-time 3 $M/interfaces/public/0/$kind/gateway)
  addr=$(curl -sf --max-time 3 $M/reserved_ip/ipv4/ip_address)
  if [ -n "$gw" ] && [ "$gw $addr" != "$last" ]; then
    ip route replace default via "$gw" dev eth0 && last="$gw $addr"
  fi
  sleep 10
done
ODDJOB_EOF
chmod 0755 /usr/local/sbin/oddjob-egress
cat > /etc/systemd/system/oddjob-egress.service <<'ODDJOB_EOF'
[Unit]
Description=Route egress through the reserved IP
After=network-online.target
[Service]
ExecStart=/usr/local/sbin/oddjob-egress
Restart=always
[Install]
WantedBy=multi-user.target
ODDJOB_EOF
systemctl daemon-reload
systemctl enable --now oddjob-egress"""


class DigitalOceanFleet(Fleet):
    ip_noun = "reserved IP"
    host_setup = Fleet.host_setup + "\n" + _ROUTE_SETUP

    def __init__(self, token: str, region: str, *, vpc_uuid: str | None = None):
        super().__init__(region)
        self.http = Http(API, token=lambda: token, secrets=(token,))
        #: The tag every Droplet of this install carries.
        self.tag = f"oddjob-{self.iid}"
        self.firewall_name = f"oddjob-ghost-inbound-{self.iid}"
        self.project_name = f"oddjob-{self.iid}"

    def _pages(self, path: str, key: str, params: dict | None = None) -> list[dict]:
        out: list[dict] = []
        page = 1
        while page <= 50:
            r = self.http.call("GET", path, params={
                **(params or {}), "per_page": 200, "page": page})
            out += r.get(key) or []
            if not ((r.get("links") or {}).get("pages") or {}).get("next"):
                break
            page += 1
        return out

    def check(self) -> dict:
        a = self.http.call("GET", "/v2/account").get("account") or {}
        return {"account": a.get("email") or a.get("uuid"),
                "arn": (a.get("team") or {}).get("name"), "user_id": a.get("uuid")}

    def regions(self) -> list[str]:
        return sorted(r["slug"] for r in self._pages("/v2/regions", "regions")
                      if r.get("available"))

    def offerings(self, want: set[str]) -> set[str]:
        return {s["slug"] for s in self._pages("/v2/sizes", "sizes")
                if s.get("slug") in want and s.get("available", True)
                and self.region in (s.get("regions") or [])}

    def resolve_ami(self) -> str:
        return IMAGE

    def eip_headroom(self) -> dict:
        """Room for one more Ghost: the smaller of what is left of the
        Droplet limit and of the reserved IP limit. Both are account-wide."""
        try:
            a = self.http.call("GET", "/v2/account").get("account") or {}
            ips = len(self._pages("/v2/reserved_ips", "reserved_ips"))
            drops = len(self._pages("/v2/droplets", "droplets"))
        except CloudApiError as e:
            return self.headroom(note=f"limits not readable: {e}")
        room, source = [], "applied"
        ip_limit = a.get("floating_ip_limit", a.get("reserved_ip_limit"))
        if ip_limit is None:
            ip_limit, source = 3, "assumed"
        room.append(int(ip_limit) - ips)
        if a.get("droplet_limit") is not None:
            room.append(int(a["droplet_limit"]) - drops)
        return self.headroom(in_use=ips, quota=int(ip_limit), source=source,
                             free=max(min(room), 0))

    def _project_id(self, *, create: bool) -> str | None:
        for p in self._pages("/v2/projects", "projects"):
            if p.get("name") == self.project_name:
                return p["id"]
        if not create:
            return None
        return self.http.call("POST", "/v2/projects", json={
            "name": self.project_name, "purpose": "Oddjob Ghosts",
            "description": "Reserved IPs in this project belong to Oddjob",
        })["project"]["id"]

    def ensure_ghost_sg(self, ports, *, subnet_id: str | None = None) -> str:
        """The firewall for this install's tag: the Ghost ports in from any
        IPv4 address, everything out (a DigitalOcean firewall otherwise
        blocks outbound too, where an EC2 group allows it)."""
        try:
            self.http.call("POST", "/v2/tags", json={"name": self.tag})
        except CloudApiError as e:
            if e.status != 422:         # already exists
                raise
        inbound = [{"protocol": "tcp", "ports": str(p),
                    "sources": {"addresses": ["0.0.0.0/0"]}}
                   for p in sorted({int(x) for x in ports})]
        found = next((f for f in self._pages("/v2/firewalls", "firewalls")
                      if f.get("name") == self.firewall_name), None)
        if found is None:
            anywhere = {"addresses": ["0.0.0.0/0", "::/0"]}
            return self.http.call("POST", "/v2/firewalls", json={
                "name": self.firewall_name, "tags": [self.tag],
                "inbound_rules": inbound,
                "outbound_rules": [
                    {"protocol": "tcp", "ports": "all", "destinations": anywhere},
                    {"protocol": "udp", "ports": "all", "destinations": anywhere},
                    {"protocol": "icmp", "destinations": anywhere}],
            })["firewall"]["id"]
        if self.tag not in (found.get("tags") or []):
            raise CloudApiError(f"firewall {self.firewall_name} exists but does "
                                f"not cover tag {self.tag}; delete it")
        have = self._open_ports(found, "0.0.0.0/0")
        missing = [r for r in inbound if r["ports"] not in have]
        if missing:
            self.http.call("POST", f"/v2/firewalls/{found['id']}/rules",
                           json={"inbound_rules": missing})
        return found["id"]

    @staticmethod
    def _open_ports(firewall: dict, source: str) -> set[str]:
        return {str(r.get("ports")) for r in firewall.get("inbound_rules") or []
                if r.get("protocol") == "tcp"
                and source in ((r.get("sources") or {}).get("addresses") or [])}

    def prepare_ipv6(self, *, subnet_id: str | None, security_group_id: str | None,
                     instance_type: str, reserved: int = 0) -> dict:
        """A Droplet setting; there is no network to make."""
        return {}

    def open_ipv6(self, ports, *, subnet_id: str | None = None,
                  group: str | None = None) -> None:
        found = self.http.call("GET", f"/v2/firewalls/{group}")["firewall"]
        have = self._open_ports(found, "::/0")
        missing = [{"protocol": "tcp", "ports": p, "sources": {"addresses": ["::/0"]}}
                   for p in map(str, sorted({int(x) for x in ports})) if p not in have]
        if missing:
            self.http.call("POST", f"/v2/firewalls/{group}/rules",
                           json={"inbound_rules": missing})

    def launch(self, *, ami: str, instance_type: str, user_data: str,
               name: str, subnet_id: str | None, security_group_id: str | None,
               key_name: str | None, ipv6: dict | None = None) -> str:
        if not security_group_id:
            raise CloudApiError("no firewall in place; a Droplet without one "
                                "would accept everything, so none was created")
        body: dict = {
            "name": name_slug(name, 63), "region": self.region,
            "size": instance_type, "image": int(ami) if ami.isdigit() else ami,
            "user_data": user_data, "tags": ["oddjob-ghost", self.tag]}
        if subnet_id:
            body["vpc_uuid"] = subnet_id
        if ipv6:
            body["ipv6"] = True
        if key_name:
            body["ssh_keys"] = [key_name]
        return str(self.http.call("POST", "/v2/droplets", json=body)["droplet"]["id"])

    def _droplet(self, instance_id: str) -> dict | None:
        r = self.http.get_or_none(f"/v2/droplets/{int(instance_id)}")
        return r.get("droplet") if r else None

    def wait_running(self, instance_id: str) -> None:
        for _ in range(POLL_TRIES):
            d = self._droplet(instance_id)
            if d and d.get("status") == "active":
                return
            if d and d.get("status") == "archive":
                break
            self._sleep(POLL_SECONDS)
        raise CloudApiError(f"droplet {instance_id} did not become active")

    def public_ip(self, instance_id: str) -> str | None:
        try:
            d = self._droplet(instance_id) or {}
        except CloudApiError:
            return None
        return next((n.get("ip_address")
                     for n in (d.get("networks") or {}).get("v4") or []
                     if n.get("type") == "public"), None)

    def _action(self, ip: str, body: dict) -> None:
        a = self.http.call("POST", f"/v2/reserved_ips/{ip}/actions",
                           json=body).get("action") or {}
        for _ in range(POLL_TRIES):
            if a.get("status") == "completed":
                return
            if a.get("status") == "errored":
                raise CloudApiError(f"reserved IP {ip}: {body['type']} failed")
            self._sleep(POLL_SECONDS)
            a = self.http.call(
                "GET", f"/v2/reserved_ips/{ip}/actions/{a['id']}").get("action") or {}
        raise CloudApiError(f"reserved IP {ip}: {body['type']} did not finish")

    def _reserve(self) -> str:
        project = self._project_id(create=True)
        try:
            r = self.http.call("POST", "/v2/reserved_ips", json={
                "region": self.region, "project_id": project})
        except CloudApiError as e:
            if e.status == 422 and "limit" in str(e).lower():
                raise CloudApiError(str(e), "AddressLimitExceeded", 422) from e
            raise
        return r["reserved_ip"]["ip"]

    def _associate(self, instance_id: str, ip: str) -> None:
        self._action(ip, {"type": "assign", "droplet_id": int(instance_id)})

    def allocate_and_associate(self, instance_id: str, *,
                               agent_id: int | None = None,
                               name: str | None = None) -> tuple[str, str]:
        ip = self._reserve()
        try:
            self._associate(instance_id, ip)
        except Exception:
            self.release(ip)
            raise
        return ip, ip

    def reassociate(self, instance_id: str, old_alloc: str | None, *,
                    agent_id: int | None = None, name: str | None = None,
                    old_ip: str | None = None) -> dict:
        """A Droplet holds one Reserved IP, so: reserve the new one first
        (which proves there is room and that the address differs), unassign
        the old, assign the new, release the old. If the new one will not
        bind, the old is put back and the new released."""
        try:
            new = self._reserve()
        except CloudApiError as e:
            if e.response["Error"]["Code"] != "AddressLimitExceeded" or not old_alloc:
                raise
            return self.swap(instance_id, old_alloc, agent_id=agent_id,
                             name=name, old_ip=old_ip)
        try:
            if old_alloc:
                self._unassign(old_alloc, instance_id)
            self._associate(instance_id, new)
        except Exception:
            self.release(new)
            if old_alloc:
                try:
                    self._associate(instance_id, old_alloc)
                except CloudApiError as e:
                    log.warning("could not re-bind %s to %s: %s",
                                old_alloc, instance_id, e)
            raise
        leaked = None
        if old_alloc and not self.release(old_alloc):
            leaked = old_alloc
        return {"alloc": new, "ip": new, "leaked": leaked, "swapped": False,
                "error": None}

    def _address(self, ip: str) -> dict | None:
        r = self.http.get_or_none(f"/v2/reserved_ips/{ip}")
        return r.get("reserved_ip") if r else None

    def _unassign(self, ip: str, instance_id: str) -> None:
        d = (self._address(ip) or {}).get("droplet")
        if d and str(d.get("id")) == str(instance_id):
            self._action(ip, {"type": "unassign"})

    def release(self, alloc: str) -> bool:
        try:
            a = self._address(alloc)
            if a is None:
                return True
            if a.get("project_id") != self._project_id(create=False):
                log.warning("reserved IP %s is not in this install's project; "
                            "left alone", alloc)
                return False
            d = a.get("droplet")
            if d:
                if self.tag not in (d.get("tags") or []):
                    log.warning("reserved IP %s is on a Droplet that is not "
                                "ours; left alone", alloc)
                    return False
                self._action(alloc, {"type": "unassign"})
            self.http.call("DELETE", f"/v2/reserved_ips/{alloc}")
            return True
        except CloudApiError as e:
            if e.status == 404:
                return True
            log.warning("could not release reserved IP %s: %s", alloc, e)
            return False

    def ghost_addresses(self) -> list[dict]:
        project = self._project_id(create=False)
        if not project:
            return []
        out = []
        for a in self._pages("/v2/reserved_ips", "reserved_ips"):
            if (a.get("project_id") != project
                    or (a.get("region") or {}).get("slug") != self.region):
                continue
            row: dict = {"AllocationId": a["ip"], "PublicIp": a["ip"],
                         "TagMap": {}}
            if a.get("droplet"):
                row["AssociationId"] = str(a["droplet"].get("id"))
            else:
                row["TagMap"] = {"oddjob:allocated": first_seen(a["ip"])}
            out.append(row)
        return out

    def terminate_instance(self, instance_id: str) -> None:
        d = self._droplet(instance_id)
        if d is None:
            return
        if self.tag not in (d.get("tags") or []):
            raise CloudApiError(f"droplet {instance_id} does not carry this "
                                f"install's tag; not deleting it")
        self.http.call("DELETE", f"/v2/droplets/{int(instance_id)}")
