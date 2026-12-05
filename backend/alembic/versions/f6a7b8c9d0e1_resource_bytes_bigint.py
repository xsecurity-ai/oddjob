"""task resource byte counters are bigint

`mem_peak_bytes` and `net_bytes` were int32. A full-port nmap with
scripts peaks past 2 GiB of resident memory, so its result failed to
insert, the result endpoint returned 500, and the agent retried it
indefinitely: the scan ran and never arrived.

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-12-05
"""
import sqlalchemy as sa

from alembic import op

revision = "f6a7b8c9d0e1"
down_revision = "e5f6a7b8c9d0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("task_resource_samples") as b:
        b.alter_column("mem_peak_bytes", type_=sa.BigInteger(),
                       existing_type=sa.Integer(), existing_nullable=True)
        b.alter_column("net_bytes", type_=sa.BigInteger(),
                       existing_type=sa.Integer(), existing_nullable=True)


def downgrade() -> None:
    # Values over 2^31-1 cannot go back into int32; clamp rather than fail.
    op.execute("UPDATE task_resource_samples SET mem_peak_bytes = 2147483647 "
               "WHERE mem_peak_bytes > 2147483647")
    op.execute("UPDATE task_resource_samples SET net_bytes = 2147483647 "
               "WHERE net_bytes > 2147483647")
    with op.batch_alter_table("task_resource_samples") as b:
        b.alter_column("mem_peak_bytes", type_=sa.Integer(),
                       existing_type=sa.BigInteger(), existing_nullable=True)
        b.alter_column("net_bytes", type_=sa.Integer(),
                       existing_type=sa.BigInteger(), existing_nullable=True)
