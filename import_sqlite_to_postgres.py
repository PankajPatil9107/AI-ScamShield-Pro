
import os
import sqlite3
import psycopg

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SQLITE_PATH = os.path.join(BASE_DIR, "scamshield.db")
DATABASE_URL = os.environ.get("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is missing.")

if not os.path.isfile(SQLITE_PATH):
    raise FileNotFoundError("scamshield.db was not found.")

with sqlite3.connect(SQLITE_PATH) as old_db:
    old_db.row_factory = sqlite3.Row

    users = [
        dict(row)
        for row in old_db.execute(
            "SELECT * FROM users ORDER BY id"
        ).fetchall()
    ]

    scans = [
        dict(row)
        for row in old_db.execute(
            "SELECT * FROM scan_history ORDER BY id"
        ).fetchall()
    ]

print("SQLite users:", len(users))
print("SQLite scan records:", len(scans))

user_columns = [
    "id", "username", "email", "password", "password_hash",
    "subscription_plan", "message_plan", "image_plan"
]
scan_columns = [
    "id", "user_id", "scan_type", "input_text", "result",
    "risk_score", "details", "created_at"
]

# Fill missing older-version subscription columns safely.
for user in users:
    user.setdefault("email", None)
    user.setdefault("password", None)
    user.setdefault("password_hash", None)
    user.setdefault("subscription_plan", "free")
    user.setdefault("message_plan", "free")
    user.setdefault("image_plan", "free")

for scan in scans:
    for column in scan_columns:
        if column not in scan:
            raise RuntimeError(
                f"SQLite scan_history is missing: {column}"
            )

for user in users:
    for column in user_columns:
        if column not in user:
            raise RuntimeError(
                f"SQLite users is missing: {column}"
            )

with psycopg.connect(DATABASE_URL) as new_db:
    existing_users = new_db.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]
    existing_scans = new_db.execute(
        "SELECT COUNT(*) FROM scan_history"
    ).fetchone()[0]

    if existing_users != 0 or existing_scans != 0:
        raise RuntimeError(
            "STOP: PostgreSQL is not empty. Nothing imported."
        )

    # Check every scan belongs to an existing SQLite user.
    old_user_ids = {user["id"] for user in users}
    for scan in scans:
        if scan["user_id"] not in old_user_ids:
            raise RuntimeError(
                f"Scan {scan['id']} refers to missing user "
                f"{scan['user_id']}."
            )

    user_sql = (
        "INSERT INTO users ("
        + ", ".join(user_columns)
        + ") VALUES ("
        + ", ".join(["%s"] * len(user_columns))
        + ")"
    )

    scan_sql = (
        "INSERT INTO scan_history ("
        + ", ".join(scan_columns)
        + ") VALUES ("
        + ", ".join(["%s"] * len(scan_columns))
        + ")"
    )

    with new_db.transaction():
        if users:
            new_db.cursor().executemany(
                user_sql,
                [
                    tuple(user[column] for column in user_columns)
                    for user in users
                ],
            )

        if scans:
            new_db.cursor().executemany(
                scan_sql,
                [
                    tuple(scan[column] for column in scan_columns)
                    for scan in scans
                ],
            )

        # Keep future generated IDs above the imported IDs.
        for table in ("users", "scan_history"):
            new_db.execute(
                f"""
                SELECT setval(
                    pg_get_serial_sequence(%s, 'id'),
                    (SELECT MAX(id) FROM {table}),
                    true
                )
                """,
                (table,),
            )

    final_users = new_db.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]
    final_scans = new_db.execute(
        "SELECT COUNT(*) FROM scan_history"
    ).fetchone()[0]

    print("PostgreSQL users:", final_users)
    print("PostgreSQL scan records:", final_scans)

    if final_users != len(users) or final_scans != len(scans):
        raise RuntimeError("Count mismatch after import.")

print("IMPORT SUCCESSFUL.")
print("The original SQLite database was not modified.")
