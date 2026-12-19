"""Gateways read the state a call depends on themselves

Revision ID: 9c3e5a7b2d14
Revises: 6b2d8f4a1c3e

An HTTP tool can name where its state is read (state_url, a GET on the
tool's origin, and state_pointer, the part of the answer that counts); an
MCP tool can name another read-only tool of its server that returns it
(state_tool). The gateway executing the call reads it right before the
check, so an approval is bound to a state the agent did not report
(app/pvp/gateway_state.py).
"""

import sqlalchemy as sa
from alembic import op

revision = "9c3e5a7b2d14"
down_revision = "6b2d8f4a1c3e"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("http_tools", sa.Column("state_url", sa.String(500)))
    op.add_column("http_tools", sa.Column("state_pointer", sa.String(200)))
    op.add_column("mcp_tools", sa.Column("state_tool", sa.String(128)))


def downgrade():
    op.drop_column("mcp_tools", "state_tool")
    op.drop_column("http_tools", "state_pointer")
    op.drop_column("http_tools", "state_url")
