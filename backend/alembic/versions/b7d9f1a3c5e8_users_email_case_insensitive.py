"""users.email: stored lower-cased, unique per organization regardless of case

Revision ID: b7d9f1a3c5e8
Revises: c3e5a7b9d1f2

Invite, sign-up and login compared e-mail addresses exactly while SSO and SCIM
compared them lower-cased, so one organization could hold `Case.Test@x.com`
and `case.test@x.com` as two accounts (and the SSO lookup then failed with
MultipleResultsFound). From now on e-mails are stored lower-cased and the
unique constraint uq_users_org_email on (org_id, email) is replaced by a unique
index on (org_id, lower(email)).

Existing rows that differ only by case are NOT merged or renamed here: which
account to keep is a decision for the organization's admin. If any exist, the
migration changes nothing and stops, naming each group, so they can be sorted
out first (rename, or delete the account that is not used) and `alembic upgrade
head` run again.
"""
from alembic import op
import sqlalchemy as sa

revision = "b7d9f1a3c5e8"
down_revision = "c3e5a7b9d1f2"
branch_labels = None
depends_on = None

INDEX = "uq_users_org_lower_email"
LISTED = 50     # groups named in the error message


def _case_duplicates(connection):
    return connection.execute(sa.text(
        "SELECT org_id, lower(email) AS email, array_agg(id ORDER BY id) AS ids, "
        "array_agg(email ORDER BY id) AS spellings "
        "FROM users GROUP BY org_id, lower(email) HAVING count(*) > 1 "
        "ORDER BY org_id, lower(email)"
    )).fetchall()


def upgrade() -> None:
    connection = op.get_bind()

    # Detect first, change nothing until there are none.
    duplicates = _case_duplicates(connection)
    if duplicates:
        lines = [
            f"  organization {org_id}: {', '.join(f'user {i} ({s})' for i, s in zip(ids, spellings))}"
            for org_id, _email, ids, spellings in duplicates[:LISTED]
        ]
        more = len(duplicates) - LISTED
        if more > 0:
            lines.append(f"  ... and {more} more")
        raise RuntimeError(
            "Cannot make users.email case-insensitive: these accounts have the same e-mail "
            "address in one organization, differing only by upper/lower case:\n"
            + "\n".join(lines)
            + "\nNothing was changed. Rename or delete the accounts you do not need "
            "(for example UPDATE users SET email = '<other address>' WHERE id = <id>), "
            "then run the migration again."
        )

    connection.execute(sa.text("UPDATE users SET email = lower(email) WHERE email <> lower(email)"))
    op.drop_constraint("uq_users_org_email", "users", type_="unique")
    op.create_index(INDEX, "users", ["org_id", sa.text("lower(email)")], unique=True)


def downgrade() -> None:
    # The e-mails stay lower-cased: the original spelling is not kept.
    op.drop_index(INDEX, table_name="users")
    op.create_unique_constraint("uq_users_org_email", "users", ["org_id", "email"])
