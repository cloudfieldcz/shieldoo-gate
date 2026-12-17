"""sqlite_exec.py DB — run the SQL script read from stdin against DB.

Prints the rows of the last statement like `psql -tA` (columns joined with
'|', NULL as empty, booleans as 0/1). Used by run_upgrade.sh's SQLite variant.
"""
import sqlite3
import sys


def main() -> int:
    sql = sys.stdin.read()
    con = sqlite3.connect(sys.argv[1], timeout=30)
    con.execute("PRAGMA foreign_keys = ON")
    try:
        # Split on ';' at line ends; the script never puts ';' inside a literal
        # at the end of a line.
        stmts = [s.strip() for s in sql.split(";\n") if s.strip()]
        rows = []
        for s in stmts:
            cur = con.execute(s.rstrip(";"))
            rows = cur.fetchall() if cur.description else []
        con.commit()
    except sqlite3.Error as exc:
        print(f"sqlite error: {exc}", file=sys.stderr)
        return 1
    for r in rows:
        print("|".join("" if v is None else str(v) for v in r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
