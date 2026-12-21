"""Script proofs: python and bash, beside nuclei templates.

A proof has always been a nuclei template, for reasons `models.Poc`
gives: the Ghost image had no interpreter, and YAML with matchers is
declarative -- a model writing one cannot reach the filesystem, start a
process or open a connection of its own choosing. Some findings cannot
be shown in a template (a multi-step flow, a protocol nuclei does not
speak, a timing check), so a proof may now be a python or bash script.

**A person approves the exact text of every script before it runs.**
The approval is the SHA-256 of the text and who gave it. Any edit, by
anyone or anything, changes the hash and un-approves it. The check is
made twice: when the run is queued, and again when a Ghost claims the
task -- the second because a `poc` task can be queued by hand through
the generic task API, and the claim is the one door every task passes
through. Models (`auto_poc`, the in-app agent, MCP) may write a script;
none of them can approve one.

The contract is the one templates have, through the exit status:

    0  reproduced        the finding is still real
    1  not reproduced    the script ran and the issue is not there
    *  could not test    anything else, including a timeout

On the Ghost the script runs as `nobody` in a scratch directory, with
the target in POC_TARGET (and POC_URL), a stored credential -- when the
proof uses one -- in POC_SECRET and never in the text, and the same
reachability check templates get first, so a host that is down reads
"could not test", never "fixed".
"""
from __future__ import annotations

import hashlib
import re

LANGUAGES = ("nuclei", "python", "bash")
SCRIPT_LANGUAGES = ("python", "bash")
MAX_SCRIPT = 200_000

#: The first Ghost build that runs scripts. An older one would hand the
#: script to nuclei as a template, fail to parse it and report "could
#: not test" -- harmless, but a wasted run with a misleading reason, so
#: such tasks wait for a current Ghost instead.
MIN_GHOST_VERSION = (0, 4, 21)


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
    return (language or "nuclei") in SCRIPT_LANGUAGES


def check(language: str, text: str) -> str:
    """The script, if it is one a Ghost can run. ScriptRejected says why not.

    Python is compiled (not run) so a syntax error is reported here
    rather than as a "could not test" from a Ghost.
    """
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
    """Is this proof's CURRENT text the text a person approved?"""
    if not is_script(poc.language):
        return True
    return bool(poc.approved_sha256) and poc.approved_sha256 == sha256(poc.template)
