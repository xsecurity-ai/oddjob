"""Reserve the root AGENTS.md namespace for virtual target intel.

Revision ID: e51a06bd2c38
Revises: b688bc306d9e
"""
from alembic import op

revision = "e51a06bd2c38"
down_revision = "b688bc306d9e"
branch_labels = None
depends_on = None

CONSTRAINT = "ck_intel_files_root_agents_reserved"
RESERVED = "path = 'AGENTS.md' OR starts_with(path, 'AGENTS.md/')"


def upgrade() -> None:
    # Keep the collision checks, moves, and constraint installation atomic
    # against writes from application processes on the previous revision.
    op.execute("LOCK TABLE intel_files IN ACCESS EXCLUSIVE MODE")
    op.execute(f"""
        DO $$
        DECLARE
            old_head record;
            new_path text;
            suffix bigint;
        BEGIN
            FOR old_head IN
                SELECT id, target_id, path FROM intel_files WHERE {RESERVED} ORDER BY id
            LOOP
                -- Use a short, flat path even when the original is at the
                -- path length/depth limit. The original remains in history.
                new_path := 'legacy-AGENTS-' || old_head.id || '.md';
                suffix := 0;
                WHILE EXISTS (
                    SELECT 1 FROM intel_files AS other
                    WHERE other.target_id = old_head.target_id
                      AND (other.path = new_path OR starts_with(other.path, new_path || '/'))
                ) LOOP
                    suffix := suffix + 1;
                    new_path := 'legacy-AGENTS-' || old_head.id || '-' || suffix || '.md';
                END LOOP;

                WITH moved AS (
                    UPDATE intel_files
                    SET path = new_path, revision = revision + 1,
                        updated_at = now(), updated_by = 'system:migration', source = 'migration'
                    WHERE id = old_head.id
                    RETURNING id, revision, path, body, updated_by, source, updated_at
                )
                INSERT INTO intel_revisions
                    (file_id, revision, path, body, operation, actor, source, reason, created_at)
                SELECT id, revision, path, body, 'move', updated_by, source,
                       'Reserved virtual AGENTS.md; moved from ' || old_head.path, updated_at
                FROM moved;
            END LOOP;
        END;
        $$
    """)
    op.create_check_constraint(CONSTRAINT, "intel_files", f"NOT ({RESERVED})")


def downgrade() -> None:
    # Do not undo recorded moves: users could have edited the files or reused
    # their new paths since the upgrade. Downgrade only relaxes the namespace.
    op.drop_constraint(CONSTRAINT, "intel_files", type_="check")
