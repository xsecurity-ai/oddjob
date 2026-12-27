"""Proofs of concept are bash or python scripts.

One contract, through the exit status:

    0  reproduced        the finding is still real
    1  not reproduced    the script ran and the issue is not there
    *  could not test    anything else, including a timeout

On the Ghost the script runs as a throwaway unprivileged user in a fresh
directory, with the target in POC_TARGET / POC_URL / POC_HOST / POC_PORT,
a stored credential -- when a proof uses one -- in POC_SECRET and never in
the text, and a reachability check first, so a host that is down reads
"could not test", never "fixed". ghost/internal/tasks/pocscript.go.

**Which text may run.** A script runs only while it hashes to
`Poc.approved_sha256`. Two things set that:

* a person, through `POST /api/pocs/{id}/approve`;
* the validator (`auto_approve`), for a script the SERVER asked its own
  model to write and `app/pocsafety.py` can see only reads, or any the
  project's agentic auto-approve covers. Without that switch, never one that
  carries a credential; never one a caller sent over the API or MCP. The
  Ghost runs these caged: the finding's host and port only.

Everything else the model writes waits in Waiting Approvals
(`app/pocapproval.py`).

`nuclei` is LEGACY. Templates written before this are kept as evidence and
are never run; ask for a new proof and it is written as a script.
"""
from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime

from . import pocsafety

SCRIPT_LANGUAGES = ("python", "bash")
LEGACY = "nuclei"
MAX_SCRIPT = 200_000

#: The first Ghost build that runs scripts.
MIN_GHOST_VERSION = (0, 4, 21)

#: A script that exits 1 is only a disproof if it also prints a line
#: starting with this. `grep -q` finding nothing, or curl failing inside a
#: pipe, exits 1 as well, and neither disproves anything.
DISPROOF = "DISPROVED:"


class ScriptRejected(ValueError):
    pass


def sha256(text: str | None) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def version_ok(reported: str | None,
               minimum: tuple[int, int, int] = MIN_GHOST_VERSION) -> bool:
    """Is this Ghost new enough to run a script proof?

    "dev" and anything unparseable are allowed: a hand-built binary is
    someone working on the Ghost itself, and refusing it work would be
    the wrong surprise. A version that parses and is older is not.
    """
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", (reported or "").strip())
    if not m:
        return True
    return tuple(int(x) for x in m.groups()) >= minimum


def is_script(language: str | None) -> bool:
    return (language or LEGACY) in SCRIPT_LANGUAGES


def looks_like_template(text: str) -> bool:
    """Is this a nuclei template rather than a script?"""
    t = (text or "").lstrip()
    return (not t.startswith("#!")
            and re.search(r"(?m)^id:\s*\S", t) is not None
            and re.search(r"(?m)^(info|http|requests):", t) is not None)


def infer(text: str) -> str:
    """The language of a script sent without one: its shebang, else bash."""
    first = (text or "").lstrip().split("\n", 1)[0]
    return "python" if first.startswith("#!") and "python" in first else "bash"


def check(language: str, text: str) -> str:
    """The script, if it is one a Ghost can run. ScriptRejected says why not.

    Python is compiled (not run) so a syntax error is reported here
    rather than as a "could not test" from a Ghost.
    """
    if language == LEGACY or looks_like_template(text):
        raise ScriptRejected(
            "nuclei templates are no longer used as proofs; write it as a "
            "bash or python script (exit 0 reproduced, 1 not reproduced, "
            "anything else could not test)")
    if language not in SCRIPT_LANGUAGES:
        raise ScriptRejected(f"not a script language: {language}")
    t = (text or "").replace("\r\n", "\n")
    if not t.strip():
        raise ScriptRejected("the script is empty")
    if len(t) > MAX_SCRIPT:
        raise ScriptRejected(f"the script is over {MAX_SCRIPT} characters")
    if "\x00" in t:
        raise ScriptRejected("the script contains a NUL byte")
    if language == "python":
        try:
            compile(t, "poc.py", "exec")
        except SyntaxError as e:
            raise ScriptRejected(f"python syntax error, line {e.lineno}: "
                                 f"{e.msg}") from e
    return t


def approved(poc) -> bool:
    """May this proof's CURRENT text run? Never for a legacy template."""
    return (is_script(poc.language) and bool(poc.approved_sha256)
            and poc.approved_sha256 == sha256(poc.template))


def auto_approve(poc, *, waived: bool = False) -> None:
    """Mark the validator's own script to run unattended. See the docstring.
    `waived`: the project auto-approves what would wait for a person."""
    if waived:
        pass
    elif poc.needs_secret:
        raise ScriptRejected("a script that carries a credential is only run "
                             "once a person has read it")
    why = None if waived else pocsafety.why_not(poc.language, poc.template or "")
    if why:
        raise ScriptRejected(f"a person has to approve this script: {why}")
    poc.approved_sha256 = sha256(poc.template)
    poc.approved_by_id = None
    poc.approved_at = datetime.now(UTC)
    poc.auto_approved = True
