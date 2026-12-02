import os
import psycopg2
import psycopg2.extras
from flask import Flask, jsonify, request, abort

app = Flask(__name__)
DSN = os.environ["DATABASE_URL"]
INTERNAL_TOKEN = os.environ.get("INTERNAL_TOKEN", "")
COLS = "id, owner, item, amount::float AS amount"


def db(sql, params=(), fetch=None):
    conn = psycopg2.connect(DSN)
    try:
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(sql, params)
                if fetch == "one":
                    return cur.fetchone()
                if fetch == "all":
                    return cur.fetchall()
    finally:
        conn.close()


def gw_user():
    # identity asserted by the gateway (bola-guard overwrites this header)
    u = request.headers.get("X-Authenticated-User")
    if not u:
        abort(401)
    return u


@app.get("/orders")
def list_orders():
    rows = db(f"SELECT {COLS} FROM orders WHERE owner=%s ORDER BY id", (gw_user(),), "all")
    return jsonify(rows)


@app.post("/orders")
def create_order():
    b = request.get_json(force=True)
    row = db(f"INSERT INTO orders(owner,item,amount) VALUES (%s,%s,%s) RETURNING {COLS}",
             (gw_user(), b["item"], b["amount"]), "one")
    return jsonify(row), 201


# ---- VULNERABLE ON PURPOSE: no ownership check below ----
@app.get("/orders/<int:oid>")
def get_order(oid):
    row = db(f"SELECT {COLS} FROM orders WHERE id=%s", (oid,), "one")
    return jsonify(row) if row else abort(404)


@app.put("/orders/<int:oid>")
def update_order(oid):
    b = request.get_json(force=True)
    row = db(f"UPDATE orders SET item=COALESCE(%s,item), amount=COALESCE(%s,amount) "
             f"WHERE id=%s RETURNING {COLS}", (b.get("item"), b.get("amount"), oid), "one")
    return jsonify(row) if row else abort(404)


@app.delete("/orders/<int:oid>")
def delete_order(oid):
    row = db("DELETE FROM orders WHERE id=%s RETURNING id", (oid,), "one")
    return jsonify({"deleted": oid}) if row else abort(404)


@app.get("/lookup")  # object ID in the QUERY STRING
def lookup():
    oid = request.args.get("order_id", type=int)
    if oid is None:
        abort(400)
    row = db(f"SELECT {COLS} FROM orders WHERE id=%s", (oid,), "one")
    return jsonify(row) if row else abort(404)


# ---- internal ownership endpoint (NOT exposed via the gateway) ----
@app.get("/internal/ownership")
def ownership():
    if INTERNAL_TOKEN and request.headers.get("X-Internal-Token") != INTERNAL_TOKEN:
        abort(401)
    if request.args.get("type") != "orders":
        abort(400)
    oid = request.args.get("id", type=int)
    if oid is None:
        abort(400)
    row = db("SELECT owner FROM orders WHERE id=%s", (oid,), "one")
    return jsonify({"owner": row["owner"]}) if row else abort(404)



import hmac, hashlib, base64, json, time, uuid

USERS = {
    "alice": ("alice-pass", "alice-key", "alice-secret-0123456789-abcdefghijkl"),
    "bob":   ("bob-pass",   "bob-key",   "bob-secret-0123456789-abcdefghijklmn"),
}

def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

@app.post("/login")
def login():
    b = request.get_json(force=True, silent=True) or {}
    u = USERS.get(b.get("username"))
    ok = u and hmac.compare_digest(u[0], str(b.get("password", "")))
    if not ok:   # same answer for unknown user and wrong password
        return jsonify({"message": "invalid credentials"}), 401
    now = int(time.time())
    h = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64(json.dumps({"key": u[1], "iat": now, "exp": now + 300,
                         "jti": str(uuid.uuid4())}).encode())
    s = _b64(hmac.new(u[2].encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return jsonify({"token": f"{h}.{p}.{s}"})



import json, base64, time
import redis as redis_lib

R = redis_lib.Redis(host=os.environ.get("REDIS_HOST", "redis"), port=6379, decode_responses=True)

def _claims(token):
    p = token.split(".")[1]
    p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))


@app.post("/logout")   # via gateway: revokes the caller's OWN token
def logout():
    auth = request.headers.get("Authorization", "")
    token = auth.split(" ", 1)[1] if auth.lower().startswith("bearer ") else auth
    c = _claims(token)   # signature already verified by the gateway
    ttl = max(int(c["exp"]) - int(time.time()), 1)
    R.set(f"revoked:jti:{c['jti']}", 1, ex=ttl)
    return jsonify({"revoked": c["jti"], "ttl": ttl})


@app.post("/internal/revoke")   # NOT routed through the gateway (admin / security tooling)
def internal_revoke():
    if request.headers.get("X-Internal-Token") != INTERNAL_TOKEN:
        abort(401)
    b = request.get_json(force=True, silent=True) or {}
    out = {}
    if b.get("jti"):
        ttl = int(b.get("ttl", 900))
        R.set(f"revoked:jti:{b['jti']}", 1, ex=ttl)
        out["jti"], out["ttl"] = b["jti"], ttl
    if b.get("user_key"):   # kill every token this user issued up to now
        R.set(f"revoked:user:{b['user_key']}", int(time.time()), ex=900)
        out["user_key"] = b["user_key"]
    if not out:
        abort(400)
    return jsonify(out)



@app.get("/search")   # VULNERABLE ON PURPOSE: SQL built by string concatenation
def search():
    q = request.args.get("item", "")
    try:
        rows = db(f"SELECT {COLS} FROM orders WHERE item = '{q}'", None, "all")
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify(rows)



@app.post("/search")   # VULNERABLE ON PURPOSE: accepts JSON or form body
def search_post():
    if request.is_json:
        q = str((request.get_json(silent=True) or {}).get("item", ""))
    else:
        q = request.form.get("item", "")
    try:
        rows = db(f"SELECT {COLS} FROM orders WHERE item = '{q}'", None, "all")
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify(rows)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
