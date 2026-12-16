"""The exploration graph: nodes, edges and anchors.

A thin typed graph OVER the rows that already exist. `LogbookEntry` is
"what was tried and why" (the fact layer), `Vuln` is the finding, and
`Target`/`Service` are the anchored assets; this does not restate any of
them. It adds the goal/intent layer nothing records today, typed edges
between the four layers, and an anchor join the coverage ledger reads.

Create-table only, on purpose: production carries hand-added columns and
this feature touches none of them, so there is no `add_column`, no
`server_default` backfill, and nothing autogenerate could propose
dropping. The new NOT NULL columns are safe because their tables start
empty. Chained AFTER feat-08's `b2e9c4a7f1d3` (llm_call_usage), which
landed on main alongside this branch -- both had branched from
`a3f8c2d61b47`, so this one is rebased onto it to keep a single linear
head rather than adding a merge revision.

Revision ID: 45621108b157
Revises: b2e9c4a7f1d3
Create Date: 2026-12-15
"""
from alembic import op
import sqlalchemy as sa

revision = "45621108b157"
down_revision = "b2e9c4a7f1d3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "exploration_nodes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("session_id", sa.Integer(), nullable=True),
        sa.Column("node_type", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=1000), nullable=False),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("outcome", sa.String(length=16), nullable=True),
        sa.Column("source", sa.String(length=16),
                  server_default="assistant", nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=True),
        sa.Column("logbook_id", sa.Integer(), nullable=True),
        sa.Column("vuln_id", sa.Integer(), nullable=True),
        sa.Column("task_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"],
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["session_id"], ["agent_sessions.id"],
                                ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_expl_nodes_project_type", "exploration_nodes",
                    ["project_id", "node_type"], unique=False)
    op.create_index("ix_expl_nodes_session", "exploration_nodes",
                    ["session_id"], unique=False)
    op.create_index(op.f("ix_exploration_nodes_project_id"),
                    "exploration_nodes", ["project_id"], unique=False)

    op.create_table(
        "exploration_anchors",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("node_id", sa.Integer(), nullable=False),
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("service_id", sa.Integer(), nullable=True),
        sa.Column("web_id", sa.Integer(), nullable=True),
        sa.Column("endpoint", sa.Text(), nullable=True),
        sa.Column("endpoint_hash", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["node_id"], ["exploration_nodes.id"],
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"],
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["service_id"], ["services.id"],
                                ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"],
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("node_id", "target_id", "endpoint_hash",
                            name="uq_expl_anchor"),
    )
    op.create_index("ix_expl_anchor_target", "exploration_anchors",
                    ["target_id"], unique=False)
    op.create_index(op.f("ix_exploration_anchors_endpoint_hash"),
                    "exploration_anchors", ["endpoint_hash"], unique=False)
    op.create_index(op.f("ix_exploration_anchors_node_id"),
                    "exploration_anchors", ["node_id"], unique=False)
    op.create_index(op.f("ix_exploration_anchors_project_id"),
                    "exploration_anchors", ["project_id"], unique=False)
    op.create_index(op.f("ix_exploration_anchors_service_id"),
                    "exploration_anchors", ["service_id"], unique=False)
    op.create_index(op.f("ix_exploration_anchors_target_id"),
                    "exploration_anchors", ["target_id"], unique=False)

    op.create_table(
        "exploration_edges",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("src_id", sa.Integer(), nullable=False),
        sa.Column("dst_id", sa.Integer(), nullable=False),
        sa.Column("edge_type", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["dst_id"], ["exploration_nodes.id"],
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"],
                                ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["src_id"], ["exploration_nodes.id"],
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("src_id", "dst_id", "edge_type",
                            name="uq_expl_edge"),
    )
    op.create_index("ix_expl_edges_dst", "exploration_edges",
                    ["dst_id"], unique=False)
    op.create_index("ix_expl_edges_src", "exploration_edges",
                    ["src_id"], unique=False)
    op.create_index(op.f("ix_exploration_edges_project_id"),
                    "exploration_edges", ["project_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_exploration_edges_project_id"),
                  table_name="exploration_edges")
    op.drop_index("ix_expl_edges_src", table_name="exploration_edges")
    op.drop_index("ix_expl_edges_dst", table_name="exploration_edges")
    op.drop_table("exploration_edges")
    op.drop_index(op.f("ix_exploration_anchors_target_id"),
                  table_name="exploration_anchors")
    op.drop_index(op.f("ix_exploration_anchors_service_id"),
                  table_name="exploration_anchors")
    op.drop_index(op.f("ix_exploration_anchors_project_id"),
                  table_name="exploration_anchors")
    op.drop_index(op.f("ix_exploration_anchors_node_id"),
                  table_name="exploration_anchors")
    op.drop_index(op.f("ix_exploration_anchors_endpoint_hash"),
                  table_name="exploration_anchors")
    op.drop_index("ix_expl_anchor_target", table_name="exploration_anchors")
    op.drop_table("exploration_anchors")
    op.drop_index(op.f("ix_exploration_nodes_project_id"),
                  table_name="exploration_nodes")
    op.drop_index("ix_expl_nodes_session", table_name="exploration_nodes")
    op.drop_index("ix_expl_nodes_project_type", table_name="exploration_nodes")
    op.drop_table("exploration_nodes")
