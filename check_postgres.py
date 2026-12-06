
import os
import psycopg

url = os.environ.get("DATABASE_URL")

if not url:
    print("DATABASE_URL is missing. Set it in PowerShell first.")
else:
    with psycopg.connect(url) as conn:
        print("Connected database:", conn.info.dbname)
        rows = conn.execute(
            "SELECT tablename FROM pg_tables "
            "WHERE schemaname = %s ORDER BY tablename",
            ("public",)
        ).fetchall()

        print("Existing tables:")
        for row in rows:
            print("-", row[0])
