"""List prices for the instance types Oddjob recommends, as ESTIMATES.

US dollars an hour, Linux, on demand, in one reference region per provider
(`REFERENCE`). Read from the providers' public price pages, or a public index
of them, on `AS_OF`. Other regions, discounts, disks, traffic and public
addresses are not in here. A type that is missing has no known price: say so,
never guess one. To update: change the numbers and `AS_OF` together.
"""
from __future__ import annotations

AS_OF = "2026-12-26"

REFERENCE = {"aws": "us-east-1", "digitalocean": "any region",
             "gcp": "us-central1", "azure": "eastus"}

USD_PER_HOUR: dict[str, dict[str, float]] = {
    "aws": {
        "t3.small": 0.0209, "t3.medium": 0.0418, "t3a.medium": 0.0376,
        "c6i.large": 0.085, "c6a.large": 0.0765, "t3.large": 0.0835,
        "m6i.large": 0.096, "c6i.xlarge": 0.17, "c7i.xlarge": 0.1785,
        "t3.xlarge": 0.1670, "c6i.2xlarge": 0.34, "t3.2xlarge": 0.3341},
    "digitalocean": {
        "s-1vcpu-2gb": 0.01786, "s-2vcpu-2gb": 0.02679, "s-2vcpu-4gb": 0.03571,
        "c-2": 0.0625, "s-4vcpu-8gb": 0.07143, "c-4": 0.125,
        "s-8vcpu-16gb": 0.14286},
    "gcp": {
        "e2-small": 0.0168, "e2-medium": 0.0335, "e2-standard-2": 0.067,
        "e2-highcpu-4": 0.0989, "e2-standard-4": 0.134, "e2-highcpu-8": 0.1979,
        "e2-standard-8": 0.268},
    "azure": {
        "Standard_B2s": 0.0416, "Standard_B2ms": 0.0832,
        "Standard_F2s_v2": 0.0846, "Standard_D2s_v5": 0.096,
        "Standard_F4s_v2": 0.169, "Standard_D4s_v5": 0.192,
        "Standard_F8s_v2": 0.338},
}


def usd_per_hour(provider: str, instance_type: str | None) -> float | None:
    return USD_PER_HOUR.get(provider, {}).get(instance_type or "")
