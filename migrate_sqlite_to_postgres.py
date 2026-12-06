import os
import sqlite3
import psycopg


def main():
    sqlite_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "scamshield.db"
    )

    database_url = os.environ.get("DATABASE_URL")

    if not database_url:
        raise RuntimeError(
            "DATABASE_URL environment variable is missing."
        )

    if not os.path.exists(sqlite_path):
        raise FileNotFoundError(
            f"SQLite database not found: {sqlite_path}"
        )

    print("Reading SQLite database...")

    with sqlite3.connect(sqlite_path) as old_db:
        old_db.row_factory = sqlite3.Row

        users = [
            dict(row)
            for row in old_db.execute(
                "SELECT * FROM users"
            ).fetchall()
        ]

        scans = [
            dict(row)
            for row in old_db.execute(
                "SELECT * FROM scan_history"
            ).fetchall()
        ]

    print(f"Found {len(users)} users.")
    print(f"Found {len(scans)} scan-history records.")

    print(
        "\nSTOP: This script only reads the SQLite database. "
        "It does not import anything yet."
    )
    print(
        "Do not run a database import until the PostgreSQL "
        "schema and duplicate-handling rules are prepared."
    )


if __name__ == "__main__":
    main()