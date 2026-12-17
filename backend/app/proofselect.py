"""Proof-method selection: the lightest sufficient way to prove a finding.

`pocworker` historically wrote one kind of proof -- a nuclei template -- for
every finding. But not every finding is an HTTP check:

  * a weak-TLS / POODLE / weak-cipher finding is proved by a TLS-posture probe
    (`testssl`, already a Ghost task), not by a request with a matcher;
  * a leaked credential is proved by showing the asset STILL SERVES it (the
    EXPOSURE path), never by replaying the key at the service;
  * a web finding that arrived with a captured request can be proved by
    replaying that request, lighter than asking the model for a fresh template.

This module picks the method from what the finding IS, so the worker queues
the right proof instead of forcing everything through nuclei. It is pure and
knows nothing of the DB: it reads a finding's plain fields and returns a
`Plan`; the worker turns a Plan into a Poc or a Ghost task.
"""
from __future__ import annotations

from dataclasses import dataclass

#: The proof methods, named once so the worker and the tests agree.
NUCLEI = "nuclei"        #: an HTTP request + matcher -- the default
REPLAY = "replay"        #: replay the finding's own captured request
TESTSSL = "testssl"      #: a TLS-posture probe (a Ghost task)
EXPOSURE = "exposure"    #: show the asset still serves the value (credential)

#: method -> the Ghost task kind that runs it when it is a queued task rather
#: than a Poc built in-process. A method absent here is a Poc.
TASK_KIND = {TESTSSL: "testssl"}


@dataclass(frozen=True)
class Plan:
    """The chosen proof method, why, and the Ghost task kind if it is one."""
    method: str
    reason: str
    task_kind: str | None = None


#: Words that mark a transport-crypto finding -- proved by a TLS probe, not an
#: HTTP matcher.
_TLS_WORDS = (
    "tls", "ssl", "poodle", "sweet32", "beast", "heartbleed", "logjam",
    "drown", "freak", "cipher", "rc4", "cbc", "sslv2", "sslv3",
    "renegotiation", "weak protocol", "deprecated protocol", "certificate",
    "cert expired", "expired certificate", "self-signed", "hsts")
#: Ports where a TLS-posture probe is the natural proof.
_TLS_PORTS = frozenset({443, 465, 563, 636, 989, 990, 992, 993, 994, 995,
                        5061, 8443})
#: Words that mark a bound/known credential -- proved by exposure, never by
#: replaying the secret.
_CRED_WORDS = ("credential", "api key", "api-key", "apikey", "secret",
               "password", "private key", "token leak", "hardcoded",
               "exposed key", "aws key", "access key")


def _text(*parts: str | None) -> str:
    return " ".join(p for p in parts if p).lower()


def choose(*, title: str = "", severity: str = "", port: int | None = None,
           scanner: str | None = None, category: str | None = None,
           has_secret: bool = False, has_request: bool = False) -> Plan:
    """Pick the lightest sufficient proof for one finding.

    `has_secret` -- a credential is bound to the finding (`FindingSecret`).
    `has_request` -- the finding carries a captured request that can be replayed.
    The rest are the finding's own fields. Decided from these alone so it is
    pure and testable; the worker supplies them and acts on the `Plan`.
    """
    t = _text(title, category, scanner)

    # A bound or named credential is proved by showing the asset still serves
    # it -- replaying the key would be the wrong, and risky, proof.
    if has_secret or any(w in t for w in _CRED_WORDS):
        return Plan(EXPOSURE,
                    "a credential finding is proved by showing the asset "
                    "still serves it, not by replaying the secret")

    # Transport crypto -> a TLS-posture probe. Either the wording names it, or
    # it sits on a TLS port and the wording is about the transport.
    tls_word = any(w in t for w in _TLS_WORDS)
    if tls_word or (port in _TLS_PORTS
                    and any(w in t for w in ("protocol", "cipher", "cert"))):
        return Plan(TESTSSL,
                    "a transport-crypto finding is proved by a TLS-posture "
                    "probe (testssl), not an HTTP matcher",
                    TASK_KIND[TESTSSL])

    # A web finding that came with its own request replays cheaper than a
    # freshly written template.
    if has_request:
        return Plan(REPLAY,
                    "the finding carries a captured request; replaying it is "
                    "lighter than writing a new template")

    # Default: an HTTP request with a matcher.
    return Plan(NUCLEI,
                "an HTTP request with a matcher is the lightest proof for a "
                "web finding")
