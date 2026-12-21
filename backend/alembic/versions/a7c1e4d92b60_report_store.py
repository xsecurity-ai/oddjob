"""Report packs, revisions, attachments, share events and the legacy tables.

The report store in one paragraph. A `report_packs` row is a pack's identity;
`report_pack_revisions` are its immutable versions (manifest JSONB, the
documents JSONB map, a sha256 over both). A `reports` row is the document a
person sees; every edit writes a new `report_revisions` row (title, markdown,
sha256, the exactly-pinned `pack_revision_id`, author, source, change note) and
bumps `reports.revision`. Files attached to a revision are `report_files`
rows pointing at a content-addressed `report_blobs` row (sha256, mime, size,
and ciphertext + nonce + key_version when a blob key is configured).
`report_events` is the append-only history that both the activity panel and
the share state read: "Never shared", "Shared" or "Changed since shared" is
derived from the newest `share` event's revision against the current one, not
stored.

**The old generated-report tables are kept, not dropped.** `reports` already
exists on every install and holds generated documents people may still need;
renaming it would be a silent loss of data. Instead the new tables are named
around it (`report_revisions`, `report_packs`, ...) and the old columns get
one nullable `archived_at` so the retired generator's rows stay readable while
the API stops writing to them. `report_renders` (the cached PDF/DOCX bytes) is
renamed `legacy_report_renders`, because a name is not data and the old name
would otherwise sit beside the new `report_*` tables pretending to be current.
Nothing is dropped and nothing is truncated. See `LEGACY_REPORT_TABLES` in
app/models.py and `app/reports/legacy.py` for the read-only path.

Every foreign key is indexed: deleting a project cascades reports ->
revisions -> files, and an unindexed FK turns that into a sequential scan per
row deleted -- the failure `web_addresses.service_id` produced once already.

Revision ID: a7c1e4d92b60
Revises: e81ad274c3b0
"""
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "a7c1e4d92b60"
down_revision = "e81ad274c3b0"
branch_labels = None
depends_on = None

_NEW_TABLES = (
    "report_packs", "report_pack_revisions", "report_revisions",
    "report_blobs", "report_files", "report_events",
)


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def _columns(table: str) -> set[str]:
    insp = sa.inspect(op.get_bind())
    return {c["name"] for c in insp.get_columns(table)}


def upgrade() -> None:
    have = _tables()

    # --- the legacy generator's rows stay; they just stop being written to.
    # `reports` is the table the new store also uses, so this is an ALTER of
    # a populated table: nullable columns only, no NOT NULL, no default that
    # would rewrite every row.
    if "reports" in have:
        cols = _columns("reports")
        if "archived_at" not in cols:
            op.add_column("reports", sa.Column(
                "archived_at", sa.DateTime(timezone=True), nullable=True))
        if "pack_revision_id" not in cols:
            # The pack a report is CURRENTLY pinned to. Nullable for the
            # same reason archived_at is: rows written by the generator
            # predate packs and are not given one retroactively.
            op.add_column("reports", sa.Column(
                "pack_revision_id", sa.Integer(), nullable=True))
        if "slug" not in cols:
            op.add_column("reports", sa.Column("slug", sa.String(120), nullable=True))
        if "revision" not in cols:
            # NOT NULL with a server_default: a Python-side default would
            # fail outright on a populated table. Existing generated rows
            # get 0, which is "no revisions", which is true of them.
            op.add_column("reports", sa.Column(
                "revision", sa.Integer(), nullable=False, server_default="0"))
        if "created_by" not in cols:
            op.add_column("reports", sa.Column(
                "created_by", sa.Integer(),
                sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True))
        # The generator's columns become NULLABLE, because the new store
        # writes none of them and a NOT NULL column with no value fails the
        # INSERT rather than storing an absence. Widening is safe on a
        # populated table; narrowing is not, which is why the downgrade that
        # would re-impose these is deliberately NOT done -- an authored row
        # has no `kind` to put back, and inventing one would be a lie.
        for legacy_col in ("kind", "fmt", "status"):
            if legacy_col in cols:
                op.alter_column("reports", legacy_col, nullable=True)
        idx = {i["name"] for i in sa.inspect(op.get_bind()).get_indexes("reports")}
        if "ix_reports_created_by" not in idx:
            op.create_index("ix_reports_created_by", "reports", ["created_by"])
        if "ix_reports_project_archived" not in idx:
            op.create_index("ix_reports_project_archived", "reports",
                            ["project_id", "archived_at"])
    if "report_renders" in have and "legacy_report_renders" not in have:
        # A rename, and only a rename: the bytes are untouched and the
        # table stays queryable. The old name was what would mislead --
        # `report_renders` beside `report_files` reads as part of the new
        # store. The index names move with the table but keep their old
        # names, which is cosmetic; `legacy_model()` in app/reports/legacy.py
        # only reads rows and never inspects DDL.
        op.rename_table("report_renders", "legacy_report_renders")
        # The FK and the index were named after the old table and keep
        # those names through a rename. Renaming them too means the model
        # and the schema agree by NAME, which is what `alembic check`
        # compares -- an index that is there under another name reads as
        # missing, and the fix someone reaches for next is to add a second.
        insp = sa.inspect(op.get_bind())
        idx = {i["name"] for i in insp.get_indexes("legacy_report_renders")}
        if "ix_report_renders_report_id" in idx:
            op.execute("ALTER INDEX ix_report_renders_report_id "
                       "RENAME TO ix_legacy_report_renders_report_id")
        fks = {fk["name"] for fk in insp.get_foreign_keys("legacy_report_renders")}
        if "report_renders_report_id_fkey" in fks:
            op.execute("ALTER TABLE legacy_report_renders RENAME CONSTRAINT "
                       "report_renders_report_id_fkey TO "
                       "legacy_report_renders_report_id_fkey")
        have = _tables()
        have.add("legacy_report_renders")
        have.discard("report_renders")

    # --- packs
    if "report_packs" not in have:
        op.create_table(
            "report_packs",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("project_id", sa.Integer(),
                      sa.ForeignKey("projects.id", ondelete="CASCADE"),
                      nullable=True),
            sa.Column("slug", sa.String(60), nullable=False),
            sa.Column("name", sa.String(200), nullable=False),
            sa.Column("builtin", sa.Boolean(), nullable=False,
                      server_default=sa.false()),
            sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_by", sa.Integer(),
                      sa.ForeignKey("users.id", ondelete="SET NULL"),
                      nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        # NULL project = a global pack, and a plain UNIQUE would not catch
        # two globals with one slug because NULL <> NULL. COALESCE inside
        # the index is the only way Postgres can enforce it.
        op.create_index(
            "uq_report_packs_scope_slug", "report_packs",
            [sa.text("COALESCE(project_id, 0)"), "slug"], unique=True)
        op.create_index("ix_report_packs_project_id", "report_packs", ["project_id"])
        op.create_index("ix_report_packs_created_by", "report_packs", ["created_by"])

    if "report_pack_revisions" not in have:
        op.create_table(
            "report_pack_revisions",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("pack_id", sa.Integer(),
                      sa.ForeignKey("report_packs.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("revision", sa.Integer(), nullable=False),
            sa.Column("manifest", postgresql.JSONB(), nullable=False),
            sa.Column("documents", postgresql.JSONB(), nullable=False),
            sa.Column("sha256", sa.String(64), nullable=False),
            sa.Column("note", sa.Text(), nullable=True),
            sa.Column("author", sa.String(200), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("pack_id", "revision",
                                name="uq_report_pack_revisions_pack_rev"),
        )
        op.create_index("ix_report_pack_revisions_pack_id", "report_pack_revisions",
                        ["pack_id"])
        op.create_index("ix_report_pack_revisions_sha256", "report_pack_revisions",
                        ["sha256"])

    if "report_blobs" not in have:
        op.create_table(
            "report_blobs",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("sha256", sa.String(64), nullable=False),
            sa.Column("mime", sa.String(120), nullable=False),
            sa.Column("size", sa.Integer(), nullable=False),
            sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
            sa.Column("nonce", sa.String(64), nullable=True),
            sa.Column("key_version", sa.Integer(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("sha256", name="uq_report_blobs_sha256"),
        )

    if "report_revisions" not in have:
        op.create_table(
            "report_revisions",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("report_id", sa.Integer(),
                      sa.ForeignKey("reports.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("revision", sa.Integer(), nullable=False),
            sa.Column("title", sa.String(300), nullable=False),
            sa.Column("markdown", sa.Text(), nullable=False, server_default=""),
            sa.Column("sha256", sa.String(64), nullable=False),
            # SET NULL: a pack revision cannot be deleted while a report
            # cites it (the UI archives instead), but if it somehow is,
            # the report must keep its text rather than disappear.
            sa.Column("pack_revision_id", sa.Integer(),
                      sa.ForeignKey("report_pack_revisions.id", ondelete="SET NULL"),
                      nullable=True),
            sa.Column("author", sa.String(200), nullable=True),
            sa.Column("source", sa.String(16), nullable=False, server_default="edit"),
            sa.Column("change_note", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("report_id", "revision",
                                name="uq_report_revisions_report_rev"),
        )
        op.create_index("ix_report_revisions_report_id", "report_revisions",
                        ["report_id"])
        op.create_index("ix_report_revisions_pack_revision_id", "report_revisions",
                        ["pack_revision_id"])

    if "report_files" not in have:
        op.create_table(
            "report_files",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("revision_id", sa.Integer(),
                      sa.ForeignKey("report_revisions.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("blob_id", sa.Integer(),
                      sa.ForeignKey("report_blobs.id", ondelete="RESTRICT"),
                      nullable=False),
            sa.Column("path", sa.String(255), nullable=False),
            sa.Column("kind", sa.String(16), nullable=False),
            sa.Column("caption", sa.String(500), nullable=True),
            sa.Column("position", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("revision_id", "path", name="uq_report_files_rev_path"),
        )
        op.create_index("ix_report_files_revision_id", "report_files", ["revision_id"])
        op.create_index("ix_report_files_blob_id", "report_files", ["blob_id"])

    if "report_events" not in have:
        op.create_table(
            "report_events",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("report_id", sa.Integer(),
                      sa.ForeignKey("reports.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("kind", sa.String(16), nullable=False),
            sa.Column("revision", sa.Integer(), nullable=True),
            sa.Column("actor", sa.String(200), nullable=True),
            sa.Column("recipient", sa.String(200), nullable=True),
            sa.Column("channel", sa.String(40), nullable=True),
            sa.Column("at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("detail", sa.Text(), nullable=True),
        )
        op.create_index("ix_report_events_report_id", "report_events", ["report_id"])
        op.create_index("ix_report_events_report_at", "report_events",
                        ["report_id", "at"])
        op.create_index("ix_report_events_kind", "report_events", ["kind"])

    # --- reports gets the columns the new store needs on its side too.
    cols = _columns("reports")
    if "pack_revision_id" in cols:
        # A real foreign key over a column that was added nullable, so an
        # old generated row simply has none. Indexed, because deleting a
        # pack revision must not scan reports.
        fks = {fk["name"] for fk in sa.inspect(op.get_bind())
               .get_foreign_keys("reports")}
        if "fk_reports_pack_revision_id" not in fks:
            op.create_foreign_key(
                "fk_reports_pack_revision_id", "reports", "report_pack_revisions",
                ["pack_revision_id"], ["id"], ondelete="SET NULL")
        idx = {i["name"] for i in sa.inspect(op.get_bind()).get_indexes("reports")}
        if "ix_reports_pack_revision_id" not in idx:
            op.create_index("ix_reports_pack_revision_id", "reports",
                            ["pack_revision_id"])
    idx = {i["name"] for i in sa.inspect(op.get_bind()).get_indexes("reports")}
    if "ix_reports_archived_at" not in idx:
        op.create_index("ix_reports_archived_at", "reports", ["archived_at"])


def downgrade() -> None:
    insp = sa.inspect(op.get_bind())
    have = set(insp.get_table_names())

    if "reports" in have:
        idx = {i["name"] for i in insp.get_indexes("reports")}
        if "ix_reports_archived_at" in idx:
            op.drop_index("ix_reports_archived_at", table_name="reports")
        if "ix_reports_pack_revision_id" in idx:
            op.drop_index("ix_reports_pack_revision_id", table_name="reports")
        fks = {fk["name"] for fk in insp.get_foreign_keys("reports")}
        if "fk_reports_pack_revision_id" in fks:
            op.drop_constraint("fk_reports_pack_revision_id", "reports",
                               type_="foreignkey")
        cols = _columns("reports")
        for c in ("created_by", "revision", "slug", "pack_revision_id",
                  "archived_at"):
            if c in cols:
                op.drop_column("reports", c)

    # Children before parents; every new table is dropped, and only new
    # tables. `reports` keeps whatever rows it had -- a downgrade must not
    # destroy the thing the upgrade was careful to preserve.
    for t in ("report_events", "report_files", "report_revisions",
              "report_blobs", "report_pack_revisions", "report_packs"):
        if t in have:
            op.drop_table(t)

    if "legacy_report_renders" in have and "report_renders" not in have:
        insp = sa.inspect(op.get_bind())
        idx = {i["name"] for i in insp.get_indexes("legacy_report_renders")}
        if "ix_legacy_report_renders_report_id" in idx:
            op.execute("ALTER INDEX ix_legacy_report_renders_report_id "
                       "RENAME TO ix_report_renders_report_id")
        fks = {fk["name"] for fk in insp.get_foreign_keys("legacy_report_renders")}
        if "legacy_report_renders_report_id_fkey" in fks:
            op.execute("ALTER TABLE legacy_report_renders RENAME CONSTRAINT "
                       "legacy_report_renders_report_id_fkey TO "
                       "report_renders_report_id_fkey")
        op.rename_table("legacy_report_renders", "report_renders")
