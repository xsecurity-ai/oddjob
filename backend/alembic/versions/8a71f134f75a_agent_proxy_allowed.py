"""agents.proxy_allowed: whether the Ghost itself will carry a proxy tunnel

Proxying takes two switches. `proxy_enabled` is Oddjob's; this is the
agent's own (`--proxy` / `GHOST_PROXY`), as it last reported it on a
heartbeat. Stored so the operator enabling proxying can be told, at
that moment, that the Ghost will not dial -- instead of watching
`proxy_connected` stay false and reading it as a transient.

Nullable with no default, and NULL means something: the Ghost has
never said, which is what every build predating the tunnel client
looks like. That is a different answer from `false` ("this Ghost runs
without the flag") and sends the operator somewhere different --
upgrade it, as against restart it with the flag.

Revision ID: 8a71f134f75a
Revises: c73cf503c064
"""
import sqlalchemy as sa

from alembic import op

revision = "8a71f134f75a"
down_revision = "c73cf503c064"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("proxy_allowed", sa.Boolean(),
                                      nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "proxy_allowed")
