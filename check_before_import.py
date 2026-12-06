
import os
import sqlite3
import psycopg

base_dir = os.path.dirname(os.path.abspath(__file__))
sqlite_path = os.path.join(base_dir, "scamshield.db")
database_url = os.environ.get("DATABASE_URL")

if not database_url:
    raise RuntimeError("DATABASE_URL is missing.")

with sqlite3.connect(sqlite_path) as old_db:
    old_users = old_db.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]
    old_scans = old_db.execute(
        "SELECT COUNT(*) FROM scan_history"
    ).fetchone()[0]

with psycopg.connect(database_url) as new_db:
    new_users = new_db.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]
    new_scans = new_db.execute(
        "SELECT COUNT(*) FROM scan_history"
    ).fetchone()[0]

print("OLD SQLite users:", old_users)
print("OLD SQLite scans:", old_scans)
print("NEW PostgreSQL users:", new_users)
print("NEW PostgreSQL scans:", new_scans)

if new_users == 0 and new_scans == 0:
    print("READY: PostgreSQL tables are empty.")
else:
    print("STOP: PostgreSQL already contains records.")
    print("Do not import until the existing data is reviewed.")
