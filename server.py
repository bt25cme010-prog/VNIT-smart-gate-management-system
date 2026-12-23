import base64, csv, getpass, hashlib, hmac, io, json, os, re, secrets, sqlite3, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(ROOT, "data"); PHOTOS = os.path.join(DATA, "photos")
os.makedirs(PHOTOS, exist_ok=True)
SESSIONS, FAILS = {}, {}
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, salt BLOB, hash BLOB,
 role TEXT CHECK(role IN('admin','guard')), gate INTEGER, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS drivers(id INTEGER PRIMARY KEY, name TEXT, mobile TEXT, id_type TEXT, id_last4 TEXT, photo TEXT);
CREATE TABLE IF NOT EXISTS vehicles(id INTEGER PRIMARY KEY, plate TEXT UNIQUE, type TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS visits(id INTEGER PRIMARY KEY, vehicle_id INTEGER REFERENCES vehicles, driver_id INTEGER REFERENCES drivers,
 purpose TEXT, person TEXT, destination TEXT, details TEXT, entry_gate INTEGER, entry_at INTEGER, entry_by INTEGER REFERENCES users,
 exit_gate INTEGER, exit_at INTEGER, exit_by INTEGER REFERENCES users);
CREATE UNIQUE INDEX IF NOT EXISTS one_inside ON visits(vehicle_id) WHERE exit_at IS NULL;
CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, at INTEGER, user TEXT, action TEXT);
"""
VISITS = """SELECT v.id, c.plate, c.type, d.name driver, d.id driver_id, d.photo IS NOT NULL has_photo, v.purpose, v.person,
 v.destination, v.details, v.entry_gate, v.entry_at, a.username entry_guard, v.exit_gate, v.exit_at, b.username exit_guard
 FROM visits v JOIN vehicles c ON c.id=v.vehicle_id JOIN drivers d ON d.id=v.driver_id
 JOIN users a ON a.id=v.entry_by LEFT JOIN users b ON b.id=v.exit_by"""

def db():
    c = sqlite3.connect(os.path.join(DATA, "gate.db"), timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def rows(c, sql, args=()): return [dict(r) for r in c.execute(sql, args)]
def pw(password, salt): return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 300000)
def clean(v, n=100): return str(v or "").strip()[:n]
def plate(v): return re.sub(r"[^A-Z0-9]", "", clean(v).upper())

def add_user(c, name, password, role, gate):
    if len(name) < 3 or len(password) < 8: raise ValueError("Username needs 3+ and password 8+ characters")
    salt = secrets.token_bytes(16)
    c.execute("INSERT INTO users(username,salt,hash,role,gate) VALUES(?,?,?,?,?)", (name, salt, pw(password, salt), role, gate))

def add_driver(c, d):
    name, last4 = clean(d.get("name")), clean(d.get("id_last4"), 4).upper()
    mobile = clean(d.get("mobile"), 15)
    if not name or not re.fullmatch(r"[A-Z0-9]{4}", last4): raise ValueError("Driver name and last 4 ID characters are required")
    photo = None
    if d.get("photo"):
        raw = base64.b64decode(d["photo"].split(",")[-1])
        if raw[:3] != b"\xff\xd8\xff": raise ValueError("Photo must be a JPEG")
        photo = secrets.token_hex(16) + ".jpg"
        with open(os.path.join(PHOTOS, photo), "wb") as f: f.write(raw)
    return c.execute("INSERT INTO drivers(name,mobile,id_type,id_last4,photo) VALUES(?,?,?,?,?)",
                     (name, mobile, clean(d.get("id_type")), last4, photo)).lastrowid

def api(c, user, path, q, body):
    admin, now = user["role"] == "admin", int(time.time())
    def log(a): c.execute("INSERT INTO logs(at,user,action) VALUES(?,?,?)", (now, user["username"], a))
    def gate():
        g = int(body.get("gate") or 0) if admin else user["gate"]
        if g not in (1, 2, 3): raise ValueError("Select a gate")
        return g
    if path == "/api/me": return {"username": user["username"], "role": user["role"], "gate": user["gate"]}
    if path == "/api/lookup":
        p = plate(q.get("plate"))
        if len(p) < 3: raise ValueError("Type at least 3 characters")
        found = rows(c, "SELECT * FROM vehicles WHERE plate LIKE ? ORDER BY plate=? DESC LIMIT 6", (f"%{p}%", p))
        for v in found:
            hist = rows(c, VISITS + " WHERE c.id=? ORDER BY v.id DESC", (v["id"],))
            v["count"] = len(hist); v["last"] = hist[0] if hist else None
            v["purposes"] = sorted({h["purpose"] for h in hist})
            v["inside"] = any(h["exit_at"] is None for h in hist)
            if hist:
                v["driver"] = rows(c, "SELECT * FROM drivers WHERE id=?", (hist[0]["driver_id"],))[0]
        return found
    if path == "/api/entry" and body:
        g, p = gate(), plate(body.get("plate"))
        if not 5 <= len(p) <= 12: raise ValueError("Enter a valid registration number")
        purpose = clean(body.get("purpose"))
        if not purpose: raise ValueError("Select a purpose")
        v = c.execute("SELECT id FROM vehicles WHERE plate=?", (p,)).fetchone()
        vid = v["id"] if v else c.execute("INSERT INTO vehicles(plate,type,created) VALUES(?,?,?)", (p, clean(body.get("type")), now)).lastrowid
        if c.execute("SELECT 1 FROM visits WHERE vehicle_id=? AND exit_at IS NULL", (vid,)).fetchone():
            raise ValueError("This vehicle is already inside. Mark its exit first.")
        if body.get("driver"): did = add_driver(c, body["driver"])
        else:
            last = c.execute("SELECT driver_id FROM visits WHERE vehicle_id=? ORDER BY id DESC", (vid,)).fetchone()
            if not last or not body.get("confirmed"): raise ValueError("Confirm the driver or add a new one")
            did = last["driver_id"]
        details = {clean(k, 40): clean(x, 200) for k, x in (body.get("details") or {}).items()}
        c.execute("INSERT INTO visits(vehicle_id,driver_id,purpose,person,destination,details,entry_gate,entry_at,entry_by) VALUES(?,?,?,?,?,?,?,?,?)",
                  (vid, did, purpose, clean(body.get("person")), clean(body.get("destination")), json.dumps(details), g, now, user["id"]))
        log(f"ENTRY {p} gate {g}")
        return {"message": f"Entry recorded for {p}"}
    if path == "/api/exit" and body:
        g = gate()
        n = c.execute("UPDATE visits SET exit_at=?,exit_gate=?,exit_by=? WHERE id=? AND exit_at IS NULL", (now, g, user["id"], int(body["id"]))).rowcount
        if not n: raise ValueError("Exit was already recorded")
        log(f"EXIT visit {int(body['id'])} gate {g}")
        return {"message": "Exit recorded"}
    if path == "/api/inside": return rows(c, VISITS + " WHERE v.exit_at IS NULL ORDER BY v.entry_at")
    day = int(time.mktime(time.strptime(time.strftime("%Y-%m-%d"), "%Y-%m-%d")))
    if path == "/api/stats":
        mine, a = ("", []) if admin else (" AND entry_gate=?", [user["gate"]])
        one = lambda s, x=(): c.execute(s, x).fetchone()[0]
        return {"Inside now": one("SELECT COUNT(*) FROM visits WHERE exit_at IS NULL"),
                "Entries today": one("SELECT COUNT(*) FROM visits WHERE entry_at>=?" + mine, [day] + a),
                "Exits today": one("SELECT COUNT(*) FROM visits WHERE exit_at>=?", (day,)),
                "New vehicles today": one("SELECT COUNT(*) FROM vehicles WHERE created>=?", (day,))}
    if path == "/api/history":
        s = f"%{clean(q.get('q'))}%"
        sql = VISITS + " WHERE (c.plate LIKE ? OR d.name LIKE ?)"
        if not admin: sql += f" AND v.entry_at>={now - 86400}"
        return rows(c, sql + " ORDER BY v.id DESC LIMIT " + ("5000" if admin else "50"), (s, s))
    if admin and path == "/api/users" and body:
        g = int(body.get("gate") or 0)
        if g not in (1, 2, 3): raise ValueError("Select a gate")
        add_user(c, clean(body.get("username")), str(body.get("password")), "guard", g)
        log("ADD GUARD " + clean(body.get("username")))
        return {"message": "Guard account created"}
    if admin and path == "/api/logs": return rows(c, "SELECT * FROM logs ORDER BY id DESC LIMIT 200")
    raise PermissionError("Not allowed")

class H(BaseHTTPRequestHandler):
    def send(self, code, data, kind="application/json", extra=()):
        if kind == "application/json": data = json.dumps(data).encode()
        self.send_response(code)
        for k, v in [("Content-Type", kind), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), *extra]:
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)
    def token(self):
        m = SimpleCookie(self.headers.get("Cookie", "")).get("sid")
        return m.value if m else ""
    def do_GET(self): self.handle_any(False)
    def do_POST(self): self.handle_any(True)
    def handle_any(self, post):
        url = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(url.query).items()}
        c = db()
        try:
            body = {}
            if post:
                size = int(self.headers.get("Content-Length", 0))
                if self.headers.get("Content-Type") != "application/json" or size > 2_000_000: raise ValueError("Bad request")
                body = json.loads(self.rfile.read(size))
            if url.path == "/" and not post:
                with open(os.path.join(ROOT, "index.html"), "rb") as f: return self.send(200, f.read(), "text/html; charset=utf-8")
            if url.path == "/api/login" and post:
                name = clean(body.get("username"))
                n, since = FAILS.get(name, (0, 0))
                if n >= 5 and time.time() - since < 300: raise ValueError("Too many attempts. Wait 5 minutes.")
                u = c.execute("SELECT * FROM users WHERE username=? AND active=1", (name,)).fetchone()
                if not u or not hmac.compare_digest(u["hash"], pw(str(body.get("password")), u["salt"])):
                    FAILS[name] = (n + 1, time.time()); raise ValueError("Wrong username or password")
                FAILS.pop(name, None)
                t = secrets.token_urlsafe(32); SESSIONS[t] = (u["id"], time.time() + 8 * 3600)
                return self.send(200, {}, extra=[("Set-Cookie", f"sid={t}; HttpOnly; SameSite=Strict; Path=/")])
            uid, exp = SESSIONS.get(self.token(), (None, 0))
            user = c.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
            if not user or exp < time.time(): return self.send(401, {"error": "Please sign in"})
            if url.path == "/api/logout": SESSIONS.pop(self.token(), None); return self.send(200, {})
            if url.path == "/api/photo":
                d = c.execute("SELECT photo FROM drivers WHERE id=?", (q.get("id"),)).fetchone()
                if not d or not d["photo"]: return self.send(404, {})
                with open(os.path.join(PHOTOS, d["photo"]), "rb") as f: return self.send(200, f.read(), "image/jpeg")
            if url.path == "/api/export" and user["role"] == "admin":
                out = io.StringIO(); data = rows(c, VISITS + " ORDER BY v.id")
                if data:
                    w = csv.DictWriter(out, data[0].keys()); w.writeheader()
                    for r in data:  # stop spreadsheet formula injection
                        w.writerow({k: "'" + v if isinstance(v, str) and v[:1] in "=+-@" else v for k, v in r.items()})
                return self.send(200, out.getvalue().encode(), "text/csv", [("Content-Disposition", "attachment; filename=visits.csv")])
            with c: result = api(c, user, url.path, q, body)
            self.send(200, result)
        except PermissionError as e: self.send(403, {"error": str(e)})
        except sqlite3.IntegrityError: self.send(400, {"error": "Duplicate record"})
        except (ValueError, KeyError, TypeError, AttributeError) as e: self.send(400, {"error": str(e)})
        finally: c.close()

if __name__ == "__main__":
    with db() as c:
        c.executescript(SCHEMA)
        if not c.execute("SELECT 1 FROM users").fetchone():
            print("First run: create the admin account (username: admin)")
            add_user(c, "admin", getpass.getpass("New password (8+ characters): "), "admin", None)
    print("Open http://localhost:8000  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", 8000), H).serve_forever()
