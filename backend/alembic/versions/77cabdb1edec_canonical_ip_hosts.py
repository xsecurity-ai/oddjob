"""IP-literal target names in canonical form

A target is keyed on its host string, and IPv6 has many spellings of
one address: `2001:DB8:0:0::12` and `2001:db8::12` were two targets.
Hosts are now canonicalised on the way in (hosts.canonical_ip); this
rewrites rows stored before that, so a lookup with the canonical
spelling finds them.

A row whose canonical name is ALREADY a target in the same project is
left alone and named in the log: that is the same machine twice, and
which row's findings survive is a merge, which is a person's call --
not something a migration should decide unattended.

Revision ID: 77cabdb1edec
Revises: 2e20169f5882
Create Date: 2026-12-08
"""
import ipaddress
import logging

import sqlalchemy as sa

from alembic import op

revision = "77cabdb1edec"
down_revision = "2e20169f5882"
branch_labels = None
depends_on = None

log = logging.getLogger("alembic.runtime.migration")


def _canonical(h: str) -> str | None:
    head, sep, zone = (h or "").partition("%")
    try:
        ip = ipaddress.ip_address(head)
    except ValueError:
        return None
    return ip.compressed + (sep + zone.lower() if sep else "")


def upgrade() -> None:
    bind = op.get_bind()
    # Only rows that could be an IPv6 literal: it is the family with
    # more than one spelling. IPv4 has one, so it is never touched.
    rows = bind.execute(sa.text(
        "SELECT id, project_id, host FROM targets WHERE host LIKE '%:%'"
    )).fetchall()
    taken = {(p, h) for p, h in bind.execute(sa.text(
        "SELECT project_id, host FROM targets")).fetchall()}
    fixed = clash = 0
    for tid, pid, host in rows:
        canon = _canonical(host)
        if canon is None or canon == host:
            continue
        if (pid, canon) in taken:
            clash += 1
            log.warning("target %s (%s) is also stored as %s in project %s; "
                        "left for a merge", tid, host, canon, pid)
            continue
        bind.execute(sa.text("UPDATE targets SET host = :h WHERE id = :i"),
                     {"h": canon, "i": tid})
        taken.discard((pid, host))
        taken.add((pid, canon))
        fixed += 1
    log.info("canonicalised %d IP-literal target name(s); %d left for a "
             "merge", fixed, clash)


def downgrade() -> None:
    # The old spellings were not kept, and a canonical name is a valid
    # name under the old code too. Nothing to undo.
    pass
