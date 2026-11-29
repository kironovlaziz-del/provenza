"""An agent's own file and program rules (the egress sensor)

Revision ID: c3e5a7b9d1f2
Revises: b2d4f6a8c0e1

  * egress_workloads.files_mode  - off | observe | enforce: changes outside write_allow
  * egress_workloads.exec_mode   - off | observe | enforce: programs outside exec_allow
  * egress_workloads.write_allow - [absolute directory]: what the agent may change
  * egress_workloads.exec_allow  - [absolute program]: what it may run

An agent's workload observes from now on (it reports, refuses nothing);
a workload no agent is linked to has no rules.
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "c3e5a7b9d1f2"
down_revision = "b2d4f6a8c0e1"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("egress_workloads", sa.Column("files_mode", sa.String(10), nullable=False, server_default="off"))
    op.add_column("egress_workloads", sa.Column("exec_mode", sa.String(10), nullable=False, server_default="off"))
    op.add_column("egress_workloads", sa.Column("write_allow", postgresql.JSONB(), nullable=False,
                                                server_default=sa.text("'[]'::jsonb")))
    op.add_column("egress_workloads", sa.Column("exec_allow", postgresql.JSONB(), nullable=False,
                                                server_default=sa.text("'[]'::jsonb")))
    op.execute("UPDATE egress_workloads SET files_mode = 'observe', exec_mode = 'observe' "
               "WHERE agent_id IS NOT NULL")


def downgrade():
    op.drop_column("egress_workloads", "exec_allow")
    op.drop_column("egress_workloads", "write_allow")
    op.drop_column("egress_workloads", "exec_mode")
    op.drop_column("egress_workloads", "files_mode")
