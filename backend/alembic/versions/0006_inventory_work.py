"""Associate scans with systems and keep plan edits across assessment runs."""

import sqlalchemy as sa

from alembic import op

revision = "0006_inventory_work"
down_revision = "0005_phase11_scan_content_hash"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("scans") as batch:
        batch.add_column(sa.Column("application_id", sa.String(64)))
        batch.create_foreign_key(
            "fk_scans_application",
            "applications",
            ["application_id"],
            ["id"],
            ondelete="SET NULL",
        )
    op.add_column("artefacts", sa.Column("inventory_key", sa.String(64)))
    op.create_table(
        "migration_work",
        sa.Column(
            "project_id",
            sa.String(64),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("inventory_key", sa.String(64), primary_key=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
    )


def downgrade():
    op.drop_table("migration_work")
    op.drop_column("artefacts", "inventory_key")
    with op.batch_alter_table("scans") as batch:
        batch.drop_constraint("fk_scans_application", type_="foreignkey")
        batch.drop_column("application_id")
