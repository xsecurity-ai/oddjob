"""Provisioned test accounts, their sealed values and their sessions.

Five tables that let an engagement keep the account a browser signup made,
beside the credentials it found -- see `docs/credentials-recorder.md` for
what each one is for and `app/credsession.py` for the rules.

# Why new tables and not columns on `credentials`

`credentials` is the CAPTURED store: a password in a config file, a token
in a bundle. Its rows are a fact somebody found, its `kind` vocabulary is
about what was found, and its reveal rules are tuned to "who may see a
leaked secret". A provisioned account is a different thing -- it has a
lifecycle, a replayable flow, a session that expires and a purpose (letting
an authorised agent be signed in). Adding columns for that would change the
behaviour of a feature that works, which this must not do.

# The sealed columns

`sealed` is AES-256-GCM under the installation's existing report blob key
(`app/reports/blobs.py`), with the AAD naming the row it belongs to so a
ciphertext copied into another row does not open. `LargeBinary`, not
`Text`: ciphertext contains NUL, which Postgres rejects in a text column
outright -- the difference this schema has been bitten by before.

`nonce` and `key_version` are `blobs.seal`'s other two return values. They
are nullable, and a NULL pair means "no key was configured when this was
written" -- which `app/credseal.py` refuses to do at all, so in practice
they are never NULL on a sealed row. They are nullable anyway because
adding a NOT NULL column to a populated table needs a default it does not
have, and because "was this ever sealed" is a fact worth being able to
read.

# Indexes

Every foreign key here is indexed. CLAUDE.md records the cost of one that
was not: deleting through an unindexed FK sequentially scanned the child
table per row and did not finish in ten minutes. Session grant hashes are
unique because they are looked up on every redemption.

Revision ID: b7c1e9d4a2f6
Revises: a3f8c2d61b47
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b7c1e9d4a2f6"
#: The feature migration was never released; follow the current upstream
#: WAF head directly rather than introducing a second head.
down_revision: Union[str, Sequence[str], None] = "a3f8c2d61b47"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "test_accounts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("label", sa.String(length=200), nullable=False),
        sa.Column("origin", sa.String(length=400), nullable=False, index=True),
        sa.Column("kind", sa.String(length=16), nullable=False, index=True),
        sa.Column("target_id", sa.Integer(),
                  sa.ForeignKey("targets.id", ondelete="SET NULL"),
                  nullable=True, index=True),
        sa.Column("flow", sa.Text(), nullable=True),
        sa.Column("signup_flow", sa.Text(), nullable=True),
        sa.Column("origins", sa.Text(), nullable=True),
        sa.Column("state", sa.String(length=24), nullable=False, index=True),
        sa.Column("state_detail", sa.String(length=1000), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_agent_id", sa.Integer(),
                  sa.ForeignKey("agents.id", ondelete="SET NULL"),
                  nullable=True, index=True),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        # No server_default, deliberately: these rows predate nothing (the
        # table is new), so the Python-side default `TimestampMixin` uses
        # is enough and a server default would be a second source of truth
        # for the same clock. Not nullable because a row without one is a
        # row nobody can say when it happened to.
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_test_accounts_project_state", "test_accounts",
                    ["project_id", "state"])

    op.create_table(
        "test_account_secrets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("account_id", sa.Integer(),
                  sa.ForeignKey("test_accounts.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("origin", sa.String(length=16), nullable=False),
        sa.Column("sealed", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.String(length=64), nullable=True),
        sa.Column("key_version", sa.Integer(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("account_id", "name",
                            name="uq_test_account_secrets_account_name"),
    )

    op.create_table(
        "test_sessions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("account_id", sa.Integer(),
                  sa.ForeignKey("test_accounts.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("state", sa.String(length=16), nullable=False, index=True),
        sa.Column("agent_id", sa.Integer(),
                  sa.ForeignKey("agents.id", ondelete="SET NULL"),
                  nullable=True, index=True),
        sa.Column("sealed", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.String(length=64), nullable=True),
        sa.Column("key_version", sa.Integer(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("obtained_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_test_sessions_account_state", "test_sessions",
                    ["account_id", "state"])

    op.create_table(
        "test_session_handles",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("session_id", sa.Integer(),
                  sa.ForeignKey("test_sessions.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("agent_id", sa.Integer(),
                  sa.ForeignKey("agents.id", ondelete="CASCADE"),
                  nullable=True, index=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True),
        sa.Column("token_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("redeemed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "browser_jobs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(),
                  sa.ForeignKey("projects.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("agent_id", sa.Integer(),
                  sa.ForeignKey("agents.id", ondelete="SET NULL"),
                  nullable=True, index=True),
        sa.Column("requested_by", sa.Integer(),
                  sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True, index=True),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False, index=True),
        sa.Column("origin", sa.String(length=400), nullable=False),
        sa.Column("note", sa.String(length=1000), nullable=True),
        sa.Column("owner_token_hash", sa.String(length=128), nullable=True),
        sa.Column("account_id", sa.Integer(),
                  sa.ForeignKey("test_accounts.id", ondelete="SET NULL"),
                  nullable=True, index=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        # Python-side defaults, as `TimestampMixin` gives. `updated_at` is
        # READ here -- the heartbeat closes a recording nobody has touched
        # for `BROWSER_JOB_TTL` -- so it is a column the feature depends on
        # rather than bookkeeping.
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_browser_jobs_project_state", "browser_jobs",
                    ["project_id", "state"])


def downgrade() -> None:
    op.drop_index("ix_browser_jobs_project_state", table_name="browser_jobs")
    op.drop_table("browser_jobs")
    op.drop_table("test_session_handles")
    op.drop_index("ix_test_sessions_account_state", table_name="test_sessions")
    op.drop_table("test_sessions")
    op.drop_table("test_account_secrets")
    op.drop_index("ix_test_accounts_project_state", table_name="test_accounts")
    op.drop_table("test_accounts")
