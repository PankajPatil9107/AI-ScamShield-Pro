import sqlite3

conn = sqlite3.connect("scamshield_pro.db")

conn.execute(
    "UPDATE users SET role = ? WHERE id = ? AND username = ?",
    ("admin", 2, "scamshield_admin1")
)

conn.commit()

print(conn.execute(
    "SELECT id, username, role FROM users WHERE id = 2"
).fetchone())

conn.close()