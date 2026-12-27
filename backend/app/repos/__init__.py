"""Source code repositories: records, pulled copies, scans, code map.

    urls      what a repository location may be, and which one it is
    guard     where this server may connect when it fetches one
    creds     the token or key, sealed
    paths     where copies are kept, and reading them back
    worker    everything that parses repository bytes, in its own process
    service   records, authorisation, pulls, deletion
    scans     the scanners over a pulled copy
    codemap   routes, hosts and API descriptions, as suggestions

**A repository is hostile input.** Nothing in it is ever executed: git is
read by a library that has no hooks, filters or submodules, only plain
files are written to disk, and a file's bytes never leave the worker or a
scanner except as text to show.
"""
