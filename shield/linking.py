"""Cross-case linking of scam identifiers using keyed hashes (HMAC-SHA-256).
Raw UPI IDs, phone numbers and Telegram links never enter the link store."""
import hmac
import hashlib
import os
import re
import sqlite3
from pathlib import Path

from .config import KEYS, SERVER

UPI_RE = re.compile(r"\b[a-zA-Z0-9.\-_]{2,}@(?:ok[a-z]+|ybl|ibl|axl|paytm|upi|apl|sbi|icici|hdfcbank|axisbank|pnb|fbl|ptyes|ptsbi|ptaxis|pthdfc|barodampay)\b", re.I)
PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s\-]?)?[6-9]\d{4}[\s\-]?\d{5}(?!\d)")
TG_RE = re.compile(r"(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me)/([A-Za-z0-9_]{5,32})", re.I)


def extract(text):
    upi = [m.group(0) for m in UPI_RE.finditer(text)]
    phones = [m.group(0) for m in PHONE_RE.finditer(text)]
    tg = [m.group(1) for m in TG_RE.finditer(text)]
    return {"upi": upi, "phone": phones, "telegram": tg}


def normalize(kind, value):
    if kind == "upi":
        return value.strip().lower()
    if kind == "phone":
        d = re.sub(r"\D", "", value)
        return "+91" + d[-10:]
    if kind == "telegram":
        return value.strip().lower().lstrip("@")
    raise ValueError(kind)


def _secret():
    env = os.environ.get("SHIELD_HMAC_KEY")
    if env:
        return env.encode()
    p = KEYS / "hmac.key"
    if not p.exists():
        p.write_bytes(os.urandom(32))
    return p.read_bytes()


def keyed_hash(kind, value, secret=None):
    secret = secret or _secret()
    return hmac.new(secret, f"{kind}:{normalize(kind, value)}".encode(), hashlib.sha256).hexdigest()


class LinkStore:
    def __init__(self, path=None, secret=None):
        self.path = str(path or (SERVER / "links.sqlite"))
        self.secret = secret
        self.db = sqlite3.connect(self.path)
        self.db.execute("CREATE TABLE IF NOT EXISTS links (h TEXT, kind TEXT, case_id TEXT, "
                        "UNIQUE(h, case_id))")
        self.db.commit()

    def add_case(self, case_id, text):
        found = extract(text)
        hashes = []
        for kind, vals in found.items():
            for v in vals:
                h = keyed_hash(kind, v, self.secret)
                self.db.execute("INSERT OR IGNORE INTO links VALUES (?,?,?)", (h, kind, case_id))
                hashes.append((kind, h))
        self.db.commit()
        return hashes

    def seen_elsewhere(self, case_id):
        out = {}
        for h, kind in self.db.execute("SELECT h, kind FROM links WHERE case_id=?", (case_id,)).fetchall():
            others = [r[0] for r in self.db.execute(
                "SELECT DISTINCT case_id FROM links WHERE h=? AND case_id<>?", (h, case_id))]
            if others:
                out[h[:10]] = {"kind": kind, "seen_in_other_cases": others}
        return out

    def case_groups(self):
        """Connected components of cases that share at least one hash."""
        rows = self.db.execute("SELECT h, case_id FROM links").fetchall()
        parent = {}

        def find(x):
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        by_h = {}
        for h, c in rows:
            by_h.setdefault(h, []).append(c)
        for cs in by_h.values():
            for c in cs[1:]:
                parent[find(c)] = find(cs[0])
        groups = {}
        for _, c in rows:
            groups.setdefault(find(c), set()).add(c)
        return [sorted(g) for g in groups.values()]
