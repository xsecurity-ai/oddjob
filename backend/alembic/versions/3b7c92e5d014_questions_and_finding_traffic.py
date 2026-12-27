"""Questions AI tasks ask a person, and the exchanges that show a finding.

Revision ID: 3b7c92e5d014
Revises: 7d1e4a9c2b30
"""
from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "3b7c92e5d014"
down_revision = "7d1e4a9c2b30"
branch_labels = None
depends_on = None


def _stamps() -> tuple:
    return tuple(sa.Column(n, sa.DateTime(timezone=True), nullable=False)
                 for n in ("created_at", "updated_at"))


def _to(name: str, table: str, rule: str = "CASCADE", **kw) -> sa.Column:
    return sa.Column(name, sa.Integer(), sa.ForeignKey(f"{table}.id", ondelete=rule), **kw)


def upgrade() -> None:
    op.create_table(
        "agent_questions",
        sa.Column("id", sa.Integer(), primary_key=True),
        _to("project_id", "projects", nullable=False),
        _to("task_id", "agent_missions", nullable=False),
        _to("mission_id", "agent_missions", nullable=False),
        sa.Column("question", sa.Text(), nullable=False),
        sa.Column("options", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("status", sa.String(12), nullable=False, server_default="open"),
        sa.Column("answer", sa.Text()),
        sa.Column("draft", sa.Text()),
        sa.Column("draft_by", sa.String(200)),
        _to("settled_by_id", "users", "SET NULL"),
        sa.Column("settled_at", sa.DateTime(timezone=True)),
        sa.Column("told", sa.Boolean(), nullable=False, server_default="0"),
        *_stamps())
    for c in ("project_id", "task_id", "mission_id", "settled_by_id"):
        op.create_index(f"ix_agent_questions_{c}", "agent_questions", [c])
    op.create_index("uq_agent_questions_open", "agent_questions", ["mission_id"],
                    unique=True, postgresql_where=sa.text("status = 'open'"))
    op.create_index("ix_agent_questions_waiting", "agent_questions",
                    ["project_id", "id"], postgresql_where=sa.text("status = 'open'"))
    op.create_table(
        "finding_traffic",
        sa.Column("id", sa.Integer(), primary_key=True),
        _to("vuln_id", "vulns", nullable=False),
        _to("web_address_id", "web_addresses", nullable=False),
        sa.Column("role", sa.String(8), nullable=False, server_default="proof"),
        *_stamps(),
        sa.UniqueConstraint("vuln_id", "web_address_id", name="uq_finding_traffic"))
    for c in ("vuln_id", "web_address_id"):
        op.create_index(f"ix_finding_traffic_{c}", "finding_traffic", [c])


def downgrade() -> None:
    op.drop_table("finding_traffic")
    op.drop_table("agent_questions")
