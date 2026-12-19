"""finding_secrets: on-demand validation state (issue #444)

Seven nullable columns on `finding_secrets`, added and nothing else:

  validation_status        valid | invalid | undetermined | skipped |
                           pending; NULL = never validated. Indexed: the
                           vulns list filters on it.
  validator                the allow-listed validator that ran.
  validation_contacted     JSON list of host:port the validator dialled.
  validation_message       the provider's one-line answer, trimmed.
  validated_at             when the verdict arrived.
  validation_requested_at  when somebody last asked for one.
  validation_requested_by  who asked (username), and on what basis is in
                           the audit log beside it.

Additive and nullable, so existing rows read "not run", which is exactly
what they are. Guarded per column: production has hand-added columns and
a re-run must be a no-op.

Revision ID: bc632c9b6c8e
Revises: ad798ac53e41
"""
import sqlalchemy as sa

from alembic import op

revision = "bc632c9b6c8e"
down_revision = "ad798ac53e41"
branch_labels = None
depends_on = None

_COLUMNS = (
    ("validation_status", sa.String(16)),
    ("validator", sa.String(128)),
    ("validation_contacted", sa.Text()),
    ("validation_message", sa.String(500)),
    ("validated_at", sa.DateTime(timezone=True)),
    ("validation_requested_at", sa.DateTime(timezone=True)),
    ("validation_requested_by", sa.String(200)),
)


def _columns(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def _indexes(table: str) -> set[str]:
    return {i["name"] for i in sa.inspect(op.get_bind()).get_indexes(table)}


def upgrade() -> None:
    have = _columns("finding_secrets")
    for name, typ in _COLUMNS:
        if name not in have:
            op.add_column("finding_secrets",
                          sa.Column(name, typ, nullable=True))
    if "ix_finding_secrets_validation_status" not in _indexes("finding_secrets"):
        op.create_index("ix_finding_secrets_validation_status",
                        "finding_secrets", ["validation_status"])


def downgrade() -> None:
    if "ix_finding_secrets_validation_status" in _indexes("finding_secrets"):
        op.drop_index("ix_finding_secrets_validation_status",
                      table_name="finding_secrets")
    have = _columns("finding_secrets")
    for name, _ in reversed(_COLUMNS):
        if name in have:
            op.drop_column("finding_secrets", name)
