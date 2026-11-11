"""ai file permission catalog

Data-only migration (no schema change): the AI investigation API gained a read of the content of an
alert's file observables (GET /ai/v1/alerts/{uuid}/observables/{uuid}/content), gated on its own
ai:file permission because handing analyzed (possibly hostile) file content to an agent is a
different grant from reading the alert. This seeds the catalog read-model entry; the grant tables
are untouched, so no one's access changes.

Revision ID: 7d3e9a1c5b20
Revises: e449bc0e5696
Create Date: 2026-11-11 11:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '7d3e9a1c5b20'
down_revision: Union[str, None] = 'e449bc0e5696'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Snapshot of the new static ai: entry in saq/permissions/catalog.py::PERMISSION_CATALOG at this revision.
_CATALOG = [
    ("ai", "file", "Read the content of an alert's file observables (as text or a hex dump, a range at a time) via the AI investigation API."),
]


def upgrade() -> None:
    bind = op.get_bind()

    upsert = sa.text(
        "INSERT INTO auth_permission_catalog (major, minor, description) "
        "VALUES (:major, :minor, :description) "
        "ON DUPLICATE KEY UPDATE description = VALUES(description)"
    )
    for major, minor, description in _CATALOG:
        bind.execute(upsert, {"major": major, "minor": minor, "description": description})


def downgrade() -> None:
    bind = op.get_bind()

    for major, minor, _ in _CATALOG:
        bind.execute(sa.text(
            "DELETE FROM auth_permission_catalog WHERE major = :major AND minor = :minor"),
            {"major": major, "minor": minor})
