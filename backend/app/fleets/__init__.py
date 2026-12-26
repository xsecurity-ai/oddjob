"""The cloud providers besides AWS: DigitalOcean, Google Cloud and Azure.

AWS stays where it was (`cloudaws`), which is also the orchestration all four
go through. This module is the registry: what each provider is called, what
its credential is, its defaults, and how to build its fleet from an account
row. The one secret per account (a DigitalOcean token, a GCP service account
key file, an Azure client secret) is stored in `secret_key_sealed`, sealed
exactly like an AWS secret key; everything else is identifiers in
`provider_config`.
"""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass

from .. import cloudaws, cloudcrypto
from .azure import IMAGE as AZURE_IMAGE
from .azure import AzureFleet
from .base import CloudApiError, Fleet, install_id
from .digitalocean import IMAGE as DO_IMAGE
from .digitalocean import DigitalOceanFleet
from .gcp import IMAGE as GCP_IMAGE
from .gcp import GcpFleet

__all__ = ["PROVIDERS", "Provider", "CloudApiError", "Fleet", "build",
           "config_of", "check_access", "regions_headroom", "parse_gcp_key",
           "install_id"]


def _t(*rows: tuple[str, int, float]) -> tuple[dict, ...]:
    return tuple({"instance_type": n, "vcpu": v, "mem_gib": float(m)}
                 for n, v, m in rows)


@dataclass(frozen=True)
class Provider:
    key: str
    name: str
    #: What the one secret is, for the form and error messages.
    secret_label: str
    region: str
    region_re: str
    instance_type: str
    instance_type_re: str
    image: str
    instance_types: tuple[dict, ...]


PROVIDERS: dict[str, Provider] = {p.key: p for p in (
    Provider("aws", "AWS", "Secret access key", "us-east-1",
             cloudaws.REGION_RE, "t3.small", r"^[a-z0-9-]+\.[a-z0-9]+$", "",
             cloudaws.CURATED_INSTANCE_TYPES),
    Provider("digitalocean", "DigitalOcean", "API token", "nyc3",
             r"^[a-z]{3}\d$", "s-2vcpu-2gb", r"^[a-z0-9-]{2,32}$", DO_IMAGE,
             _t(("s-1vcpu-2gb", 1, 2), ("s-2vcpu-2gb", 2, 2),
                ("s-2vcpu-4gb", 2, 4), ("c-2", 2, 4), ("s-4vcpu-8gb", 4, 8),
                ("c-4", 4, 8), ("s-8vcpu-16gb", 8, 16))),
    Provider("gcp", "Google Cloud", "Service account key (JSON)", "us-central1",
             r"^[a-z]+-[a-z]+\d+$", "e2-medium", r"^[a-z0-9-]{2,32}$", GCP_IMAGE,
             _t(("e2-small", 2, 2), ("e2-medium", 2, 4), ("e2-standard-2", 2, 8),
                ("e2-highcpu-4", 4, 4), ("e2-standard-4", 4, 16),
                ("e2-highcpu-8", 8, 8), ("e2-standard-8", 8, 32))),
    Provider("azure", "Azure", "Client secret", "eastus",
             r"^[a-z]{4,32}\d?$", "Standard_B2s", r"^[A-Za-z0-9_]{2,32}$",
             AZURE_IMAGE,
             _t(("Standard_B2s", 2, 4), ("Standard_B2ms", 2, 8),
                ("Standard_F2s_v2", 2, 4), ("Standard_D2s_v5", 2, 8),
                ("Standard_F4s_v2", 4, 8), ("Standard_D4s_v5", 4, 16),
                ("Standard_F8s_v2", 8, 16))),
)}

_GUID = r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"
_GCP_PROJECT = r"^[a-z][a-z0-9.:-]{4,61}[a-z0-9]$"


def parse_gcp_key(text: str) -> dict:
    """The fields Oddjob uses from a service account key file. The errors
    never quote the file: it IS the private key."""
    try:
        data = json.loads(text)
        out = {k: data[k] for k in ("client_email", "private_key", "project_id")}
        if not all(isinstance(v, str) and v for v in out.values()):
            raise KeyError
    except (ValueError, KeyError, TypeError):
        raise ValueError("not a service account key file: it needs "
                         "client_email, private_key and project_id") from None
    if not re.match(_GCP_PROJECT, out["project_id"]) or "@" not in out["client_email"]:
        raise ValueError("the key file's project_id or client_email is malformed")
    return out


def check_config(provider: str, access_key_id: str | None, config: dict) -> None:
    """ValueError unless the identifiers are safe to put in a URL."""
    if provider == "azure":
        for label, value in (("client (application) ID", access_key_id),
                             ("tenant ID", config.get("tenant_id")),
                             ("subscription ID", config.get("subscription_id"))):
            if not value or not re.match(_GUID, value):
                raise ValueError(f"Azure needs the {label}, a GUID")
    if provider == "gcp":
        project = config.get("gcp_project")
        if project and not re.match(_GCP_PROJECT, project):
            raise ValueError("the Google Cloud project ID is malformed")


def config_of(account) -> dict:
    try:
        return json.loads(account.provider_config or "{}")
    except ValueError:
        return {}


def build(provider: str, secret: str, access_key_id: str | None, config: dict,
          region: str, *, subnet_id: str | None = None) -> Fleet:
    meta = PROVIDERS.get(provider)
    if meta is None or provider == "aws":
        raise cloudaws.CloudError(f"unknown cloud provider {provider!r}")
    if not re.match(meta.region_re, region):
        raise cloudaws.CloudError(f"{region!r} is not a {meta.name} region name")
    try:
        check_config(provider, access_key_id, config)
        if provider == "digitalocean":
            return DigitalOceanFleet(secret, region)
        if provider == "gcp":
            key = parse_gcp_key(secret)
            return GcpFleet(key["client_email"], key["private_key"],
                            config.get("gcp_project") or key["project_id"], region)
    except ValueError as e:
        raise cloudaws.CloudError(str(e)) from None
    return AzureFleet(config["tenant_id"], access_key_id or "", secret,
                      config["subscription_id"], region)


def check_access(provider: str, secret: str, access_key_id: str | None,
                 config: dict, region: str) -> dict:
    """The access test: the same answer shape as `cloudaws.check_access`."""
    try:
        fleet = build(provider, secret, access_key_id, config, region)
        out: dict = {"ok": True, **fleet.check(), "region": region}
    except cloudaws.CloudError as e:
        return {"ok": False, "region": region, "message": str(e)[:500],
                "error_code": cloudaws._err_code(e)}
    h = fleet.eip_headroom()
    if h["free"] is not None:
        out.update(eip_quota=h["quota"], eip_in_use=h["in_use"],
                   eip_room=h["free"])
    else:
        out["eip_note"] = h["note"]
    return out


def regions_headroom(account) -> dict:
    """`cloudaws.regions_headroom` for the other providers. Synchronous."""
    default = account.region
    note = None
    try:
        names = cloudaws.fleet_for(account).regions()
    except cloudaws.CloudError as e:
        names, note = [default], f"can't list regions: {e}"[:300]
    if default not in names:
        names = sorted([*names, default])

    def one(region: str) -> dict:
        h = cloudaws.fleet_for(account, region).eip_headroom()
        if h.get("free") is None:
            h["error"] = h.get("note") or "addresses could not be counted"
        return h

    ex = ThreadPoolExecutor(max_workers=cloudaws.REGIONS_WORKERS)
    try:
        futs = {n: ex.submit(one, n) for n in names}
        wait(futs.values(), timeout=cloudaws.REGIONS_TIMEOUT)
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    out = []
    for n in names:
        f = futs[n]
        if not f.done() or f.cancelled():
            out.append({"region": n, "error": f"no answer within "
                                              f"{cloudaws.REGIONS_TIMEOUT:g}s"})
        elif f.exception() is not None:
            out.append({"region": n, "error": str(f.exception())[:200]})
        else:
            out.append(f.result())
    return {"default_region": default, "listed": note is None, "note": note,
            "regions": out}


def usable(account) -> bool:
    return (cloudaws.has_credentials(account)
            and cloudcrypto.open_secret(account.secret_key_sealed) is not None)
