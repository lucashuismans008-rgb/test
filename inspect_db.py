import sqlite3

con = sqlite3.connect("cyberguard.db")
cur = con.cursor()
tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() if not r[0].startswith("sqlite_")]
for t in sorted(tables):
    count = cur.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
    if count > 0:
        print(f"{t}: {count}")

print("\n--- Endpoints ---")
for r in cur.execute("SELECT id, hostname, ip_address, status, last_seen FROM endpoints").fetchall():
    print(r)

print("\n--- Incidents ---")
for r in cur.execute("SELECT id, incident_code, title, status FROM incidents").fetchall():
    print(r)
