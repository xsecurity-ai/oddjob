"""Amass task enrichment: the brute-force wordlist and per-source API keys.

Two things are filled in for an amass task at HAND-OVER rather than stored
on the task row (the same pattern gobuster's `extra_words` and the nmap
discovery flag use — see `routers/agents.py`):

  * `wordlist` — the project's own known FQDNs split into unique subdomain
    labels, so brute forcing walks names this engagement has actually
    seen. Computed from the targets as they stand when the task runs, not
    as they stood when it was queued.

  * `source_keys` — API keys for amass's keyed data sources, read from
    GLOBAL site config. SECRETS: filled in here and never written to the
    `AgentTask.args` column, so a key does not sit in the task table or
    travel further than the one heartbeat that hands the task out. The
    task output lists only WHICH sources are keyed, never the values.

The keyed-source list is amass v4's own: every data source whose script
authenticates with an API key (`c.key`). The names here are the EXACT
`name = "..."` strings from those scripts, because that is what amass's
`GetDataSourceConfig`/`GetCredentials` match on — and what the ghost sends
straight back into `config.DataSource{Name: ...}`. Sources that need a
username/password or key+secret PAIR rather than a single apikey (CIRCL,
Spamhaus, ZoomEye) are deliberately absent: a single secret field cannot
drive them.

If the ghost's amass version ever changes its source set, this list and
the ghost's `applyDataSourceKeys` are the two places that must agree.
"""
from __future__ import annotations

from collections.abc import Iterable

#: Exact amass v4 data-source names that take a single API key (`c.key`),
#: sorted. Derived from amass v4.2.0's bundled data-source scripts.
AMASS_KEYED_SOURCES: tuple[str, ...] = (
    "360PassiveDNS", "ASNLookup", "Ahrefs", "AlienVault", "BeVigil",
    "BigDataCloud", "BinaryEdge", "BufferOver", "BuiltWith", "C99",
    "Censys", "CertCentral", "Chaos", "Deepinfo", "Detectify", "DNSDB",
    "DNSRepo", "DNSlytics", "FOFA", "FacebookCT", "FullHunt", "GitHub",
    "GitLab", "HackerTarget", "Hunter", "IPdata", "IPinfo", "IntelX",
    "LeakIX", "Netlas", "ONYPHE", "PassiveTotal", "Pastebin",
    "PentestTools", "PublicWWW", "Pulsedive", "Quake", "SOCRadar",
    "SecurityTrails", "Shodan", "ThreatBook", "URLScan", "VirusTotal",
    "WhoisXMLAPI", "Yandex", "ZETAlytics",
)

#: Prefix for the per-source secret settings. One setting per source,
#: keyed by the source name lower-cased: `amass.apikey.shodan`.
SECRET_PREFIX = "amass.apikey."

#: Group the amass data-source secrets render under in the settings form.
SETTINGS_GROUP = "Amass data sources"

#: Most brute-force labels one project may contribute. A label list is
#: tiny per name, but a large estate has many; past this it is capped so
#: a deep target list does not travel megabytes on a heartbeat. Amass
#: still has its own embedded list underneath.
MAX_WORDLIST_LABELS = 2000


def secret_key(source: str) -> str:
    """The site-config key that holds `source`'s API key."""
    return SECRET_PREFIX + source.lower()


def spec_entries() -> list[dict]:
    """Settings-spec entries: one write-only secret per keyed source.

    Appended to `settings_spec.SPEC`, so the settings form renders them
    and `load_all`/`SECRET_KEYS` treat them exactly like every other
    secret. Global site config — these keys are the operator's own API
    subscriptions and apply to every engagement's amass runs.
    """
    return [
        {
            "key": secret_key(name),
            "group": SETTINGS_GROUP,
            "label": name,
            "type": "secret",
            "help": (f"API key for amass's {name} data source. Used by "
                     "every project's amass enumeration; leave blank to "
                     "skip this source."),
        }
        for name in AMASS_KEYED_SOURCES
    ]


def wordlist_labels(hostnames: Iterable[str]) -> list[str]:
    """Unique subdomain labels from a set of known FQDNs, for brute forcing.

    Derivation rule:
      * keep only strict DNS names (`hosts.valid_reg_name`) — this drops
        IPs, cloud ARNs, file-path pollution like `robots.txt.example.com`
        and anything with an underscore;
      * for each, take the part IN FRONT of its registrable domain (so
        `kiwi.fde.acme.example` contributes `kiwi` and `fde`) and split
        that on ".";
      * the registrable-domain and public-suffix labels themselves
        (`acme`, `example`, `com`, `co.uk`) are DROPPED — they are the
        same on every name and are not useful brute-force prefixes;
      * de-duplicate, sort for determinism, cap at MAX_WORDLIST_LABELS.

    Sorted rather than first-seen order so the same project yields the
    same wordlist run to run, which makes the task output diffable.
    """
    # Imported here, not at module load, so settings_spec.py can import
    # spec_entries() without pulling in the domain/host helpers (and the
    # import cycle that would create).
    from . import domains as gen
    from .hosts import valid_reg_name

    labels: set[str] = set()
    for raw in hostnames:
        h = (raw or "").strip().rstrip(".").lower()
        if not h or not valid_reg_name(h):
            continue
        root = gen.registrable(h)
        if not root:
            continue
        sub = gen.subdomain_of(h, root)
        if not sub:
            # The name IS its registrable domain (an apex), so it has no
            # subdomain labels to contribute.
            continue
        for lab in sub.split("."):
            if lab:
                labels.add(lab)
    return sorted(labels)[:MAX_WORDLIST_LABELS]


async def project_wordlist(session, project_id: int) -> list[str]:
    """Brute-force labels derived from the project's `host`-kind targets.

    Both the target's own `host` and any alternate names in its
    `hostnames` JSON list feed the derivation. Cloud, mobile and repo
    targets are skipped: their identifiers are not DNS names.
    """
    import json

    from sqlalchemy import select

    from . import targetshare
    from .models import Target

    # `in_project`, not a bare holder test: a target SHARED into this
    # engagement is as much its target as one it holds, and its names
    # belong in the wordlist too. See app/targetshare.py.
    rows = (await session.execute(
        select(Target.host, Target.hostnames).where(
            targetshare.in_project(project_id),
            Target.kind == "host"))).all()
    names: list[str] = []
    for host, hostnames in rows:
        if host:
            names.append(host)
        if hostnames:
            try:
                extra = json.loads(hostnames)
            except (TypeError, ValueError):
                extra = None
            if isinstance(extra, list):
                names.extend(str(x) for x in extra if x)
    return wordlist_labels(names)


async def source_keys(session) -> dict[str, str]:
    """Non-empty per-source API keys from global site config.

    Returns {amass source name: key} for every keyed source that has a
    value set. Reads through `load_all`, the same path every other secret
    is read by. Never logs or returns which VALUE goes with which source
    beyond this dict, which is handed straight to the ghost.
    """
    from .routers.settings import load_all

    values = await load_all(session)
    out: dict[str, str] = {}
    for name in AMASS_KEYED_SOURCES:
        v = values.get(secret_key(name))
        if v and str(v).strip():
            out[name] = str(v).strip()
    return out


async def for_handover(session, project_id: int, args: dict) -> dict:
    """Return `args` with amass's wordlist and source keys filled in.

    Both are added only when absent from `args`, so an explicit per-task
    value (a hand-queued wordlist, say) still wins. Returns a NEW dict
    when anything is added, leaving the caller's dict untouched; returns
    the original otherwise.
    """
    out = args
    if not out.get("wordlist"):
        labels = await project_wordlist(session, project_id)
        if labels:
            out = {**out, "wordlist": labels}
    if not out.get("source_keys"):
        keys = await source_keys(session)
        if keys:
            out = {**out, "source_keys": keys}
    return out
