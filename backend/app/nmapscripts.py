"""The `scripts` mode of an nmap task: which NSE scripts ride with -sV.

Applied wherever a task is created -- the Ghost page, the bulk/Enumerate
path, campaigns, the assistant, MCP and the automation policies --
through the same two hooks `portargs` and `katanaargs` use
(`routers.agents._prepare_args` and `automation`), so a refused
combination never reaches the queue by any route.

Why this exists (#558). A Ghost nmap task that does version detection
gets Oddjob's curated script set appended (`NSEScripts` in
ghost/internal/tasks/tasks.go): `default`, `safe`, `vuln`,
`smb-enum-shares`, `mysql-empty-password`, `ms-sql-empty-password`,
`smtp-open-relay` and more. That is the right default for discovery.
It is wrong for an engagement whose rules of engagement say "version /
banner only: no vuln scripts, no login attempts", and nothing in the
API, the MCP docs or the UI said a plain version scan ran them. The
only way out was to know the trap and override it with
`extra: "--script banner"`.

So the choice is explicit:

    curated  the default; today's behaviour
    none     no --script at all, and no -sC / -A
    banner   `--script banner` and nothing else

The mode chooses WHICH set rides with -sV, never whether scripts run on
a scan that has no -sV. In `none` and `banner`, anything else that
would select scripts is refused rather than merged or overridden,
because both of those resolutions silently break one of the two
instructions the task carries:

  * `aggressive` -- -A is -sC, nmap's `default` category;
  * an `extra` naming --script, -sC (alone or run together, -sCV) or
    -A.

The Ghost enforces the same rules again when it builds the command
line. This file is what keeps the contradiction out of the queue; the
agent's check is what keeps it off the wire.
"""
from __future__ import annotations

import shlex

#: The modes, default first. The agent keeps the same three
#: (`ScriptsCurated`, `ScriptsNone`, `ScriptsBanner`).
MODES = ("curated", "none", "banner")
DEFAULT = "curated"

#: Modes in which the operator has said which scripts may run.
RESTRICTED = frozenset({"none", "banner"})

#: What each mode puts on the command line, for the docs and the
#: `ghost_task_kinds` reply. Written as text an operator can check
#: against a recorded command line.
DESCRIPTIONS = {
    "curated": "with -sV: --script <Oddjob's curated set: default, safe, "
               "vuln, TLS, SMB, empty-password and open-relay checks> "
               "--script-args http.useragent=...; a caller's own "
               "--script replaces the set, and aggressive (-A) is allowed. "
               "Asked for by a model, the checks that try a login are left out",
    "none": "no --script and no --script-args; aggressive and any extra "
            "naming --script, -sC or -A are refused",
    "banner": "with -sV: --script banner only, no --script-args; "
              "aggressive and any extra naming --script, -sC or -A are "
              "refused",
}

#: -s followed only by scan-type letters, at least one of them C:
#: -sC, -sCV, -sVC, -sSCV. nmap accepts scan types run together.
#: Checked with str methods rather than a regex: `[A-Za-z]*C[A-Za-z]*`
#: backtracks polynomially on a long run of Cs (CodeQL
#: py/polynomial-redos), and `extra` is caller-supplied.
def _run_together_sc(tok: str) -> bool:
    letters = tok[2:]
    return (tok.startswith("-s") and not tok.startswith("--")
            and letters.isascii() and letters.isalpha() and "C" in letters)


#: `NSEScripts` of the agent: what `curated` puts on the command line.
CURATED = ("default", "safe", "vuln", "ssl-cert", "ssl-enum-ciphers",
           "smb-security-mode", "smb2-security-mode", "smb-enum-shares",
           "mysql-empty-password", "ms-sql-empty-password", "smtp-open-relay",
           "dns-zone-transfer", "ntp-monlist", "ssh-auth-methods")


class NmapScriptsError(ValueError):
    """The task asks for something its scripts mode forbids."""


def enables_scripts(tok: str) -> bool:
    """Whether one nmap argument turns the script engine on.

    nmap parses options with getopt_long_only, so `-script` is as good
    as `--script`. `--script-args` is not here: on its own it runs
    nothing. Mirrors `enablesScripts` in the agent.
    """
    if tok in ("-A", "--A"):
        return True
    name = tok.lstrip("-")
    if name != tok and (name == "script" or name.startswith("script=")):
        return True
    return _run_together_sc(tok)


def _tokens(extra) -> list[str]:
    if isinstance(extra, list):
        return [str(t) for t in extra]
    text = str(extra or "")
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def mode_of(args: dict | None) -> str:
    """The task's mode, `curated` when it names none."""
    raw = (args or {}).get("scripts")
    if raw is None:
        return DEFAULT
    if not isinstance(raw, str):
        raise NmapScriptsError(
            f"`scripts` is one of {', '.join(MODES)}, not {raw!r}")
    m = raw.strip().lower()
    if not m:
        return DEFAULT
    if m not in MODES:
        raise NmapScriptsError(
            f"`scripts` is one of {', '.join(MODES)}, not {raw!r}")
    return m


def aggressive(args: dict) -> bool:
    agg = args.get("aggressive")
    if isinstance(agg, str):
        return agg.strip().lower() in ("1", "true", "t", "yes")
    return isinstance(agg, (bool, int, float)) and agg != 0


def prepare(kind: str, args: dict | None) -> dict:
    """`args` with its scripts mode checked and normalised.

    Raises NmapScriptsError naming the conflict. Kinds other than nmap
    are returned untouched.
    """
    args = dict(args or {})
    if kind != "nmap":
        return args
    m = mode_of(args)
    if "scripts" in args:
        # Normalised so the recorded task says exactly what the agent
        # will read.
        args["scripts"] = m
    if m not in RESTRICTED:
        return args
    if aggressive(args):
        raise NmapScriptsError(
            f"scripts={m} cannot be combined with aggressive: -A runs "
            "nmap's default scripts. Drop one of the two.")
    for tok in _tokens(args.get("extra")):
        if enables_scripts(tok):
            raise NmapScriptsError(
                f"scripts={m} refuses {tok!r} in extra: it would run scripts "
                "the mode excludes. Use scripts=curated to choose your own.")
    return args
