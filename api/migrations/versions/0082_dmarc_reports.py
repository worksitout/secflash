"""DMARC reports: an app's report mailbox (IMAP over TLS, password encrypted), the aggregate
reports read from it, and their rows (sending address, confirmed host name, country, counts and
results; never an email address or message text).

Revision ID: 0082
Revises: 0081
Create Date: 2026-11-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0082"
down_revision: str | None = "0081"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _app_fk() -> sa.ForeignKey:
    return sa.ForeignKey("apps.id", ondelete="CASCADE")


def upgrade() -> None:
    op.create_table(
        "dmarc_mailboxes",
        sa.Column("app_id", sa.Integer(), _app_fk(), primary_key=True),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False, server_default="993"),
        sa.Column("username", sa.String(255), nullable=False),
        sa.Column("password_enc", sa.Text(), nullable=True),
        sa.Column("folder", sa.String(200), nullable=False, server_default="INBOX"),
        sa.Column("every_hours", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("move_done", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("alert_unknown", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("uid_validity", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("last_uid", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("read_status", sa.String(16), nullable=True),
        sa.Column("read_error", sa.String(500), nullable=False, server_default=""),
        sa.Column("read_new", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("test_status", sa.String(16), nullable=True),
        sa.Column("test_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("test_message", sa.String(500), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "dmarc_reports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("app_id", sa.Integer(), _app_fk(), nullable=False),
        sa.Column("org", sa.String(255), nullable=False),
        sa.Column("report_id", sa.String(255), nullable=False),
        sa.Column("domain", sa.String(255), nullable=False),
        sa.Column("policy", sa.String(16), nullable=False, server_default=""),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("begin_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("end_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("app_id", "org", "report_id", name="uq_dmarc_reports_app_report"),
    )
    op.create_index("ix_dmarc_reports_app_id", "dmarc_reports", ["app_id"])
    op.create_table(
        "dmarc_records",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "report_id",
            sa.Integer(),
            sa.ForeignKey("dmarc_reports.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("app_id", sa.Integer(), _app_fk(), nullable=False),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("org", sa.String(255), nullable=False),
        sa.Column("source_ip", sa.String(45), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False, server_default=""),
        sa.Column("service", sa.String(64), nullable=False, server_default=""),
        sa.Column("country", sa.String(2), nullable=False, server_default=""),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("disposition", sa.String(16), nullable=False, server_default="none"),
        sa.Column("reason", sa.String(32), nullable=False, server_default=""),
        sa.Column("spf_aligned", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("dkim_aligned", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("spf_pass", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("dkim_pass", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("dkim_domain", sa.String(255), nullable=False, server_default=""),
    )
    op.create_index("ix_dmarc_records_report_id", "dmarc_records", ["report_id"])
    op.create_index("ix_dmarc_records_app_day", "dmarc_records", ["app_id", "day"])


def downgrade() -> None:
    op.drop_table("dmarc_records")
    op.drop_table("dmarc_reports")
    op.drop_table("dmarc_mailboxes")
