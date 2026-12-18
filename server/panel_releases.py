"""Global desktop panel release rules. Account preferences remain unchanged."""

import re
import secrets

MANAGED_PANELS = frozenset(
    (
        "materials",
        "assembly",
        "geometry",
        "control_rods",
        "detectors",
        "coefficients",
        "analysis_outputs",
        "simulation",
        "settings",
        "plot",
        "console",
        "thermal_hydraulics",
        "surrogate_optimizer",
    )
)
ALIASES = {"core": "geometry", "th": "thermal_hydraulics"}
SCHEMA = """CREATE TABLE IF NOT EXISTS panel_releases (
    panel TEXT PRIMARY KEY NOT NULL,
    threshold TEXT NOT NULL,
    before_mode TEXT NOT NULL CHECK (before_mode IN ('account','closed')),
    after_mode TEXT NOT NULL CHECK (after_mode IN ('account','closed','public')),
    revision TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    CHECK (before_mode <> after_mode)
)"""


class RuleConflict(ValueError):
    pass


def parse_version(text):
    if isinstance(text, str) and re.fullmatch(r"v?[0-9]{1,9}(?:\.[0-9]{1,9}){3}", text.strip()):
        return list(map(int, text.strip().removeprefix("v").split(".")))
    return None


def validate_rule(panel, threshold, before, after):
    if not isinstance(panel, str) or panel not in MANAGED_PANELS:
        raise ValueError("Listeden bir panel seçin.")
    version = parse_version(threshold)
    if version is None:
        raise ValueError("Dört sayılı bir sürüm girin. Örneğin v2.4.85.100.")
    if before not in ("account", "closed") or after not in ("account", "closed", "public") or before == after:
        raise ValueError("Önceki ve sonraki sürümler için farklı erişim seçenekleri seçin.")
    return version


def compile_policy(base, rows, client_version):
    """Return a legacy snapshot and signed decisions on either side for offline updates."""
    if not rows:
        return base, {}
    current = parse_version(client_version)
    rules = {}
    restricted = set()
    for item in base:
        key = item.strip().lower()
        restricted.add(ALIASES.get(key, key))
    for row in rows:
        panel, before, after = row["panel"], row["before_mode"], row["after_mode"]
        threshold = validate_rule(panel, row["threshold"], before, after)
        decision = {"closed": True, "public": False, "account": panel in restricted}
        rules[panel] = {"threshold": threshold, "before": decision[before], "after": decision[after]}
        if current is None or decision[after if current >= threshold else before]:
            restricted.add(panel)
        else:
            restricted.discard(panel)
    return sorted(restricted), rules


def list_rules(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM panel_releases ORDER BY panel").fetchall()]


def preview_policy(base, rows, version):
    """Read-only projection of today's policy for a previously reported version."""
    if parse_version(version) is None:
        return None
    effective, _ = compile_policy(base, rows, version)
    opened = []
    if rows:
        account = {ALIASES.get(key, key) for key in (item.strip().lower() for item in base)}
        opened = sorted(account.difference(effective))
    return {"version": version, "restricted": list(effective), "opened": opened}


def change_rule(conn, body, author):
    panel, revision = body.get("panel"), body.get("revision")
    if not isinstance(panel, str) or panel not in MANAGED_PANELS:
        raise ValueError("Listeden bir panel seçin.")
    if not isinstance(revision, str) or (revision and not re.fullmatch(r"[a-f0-9]{32}", revision)):
        raise ValueError("Kuralı yeniden yükleyin.")
    if body.get("action") == "remove":
        result = conn.execute("DELETE FROM panel_releases WHERE panel=? AND revision=?", (panel, revision))
        changed = result.rowcount == 1
    elif body.get("action") == "save":
        before, after = body.get("before_mode"), body.get("after_mode")
        version = validate_rule(panel, body.get("threshold"), before, after)
        new_revision = secrets.token_hex(16)
        values = ("v" + ".".join(map(str, version)), before, after, new_revision, author, panel)
        if revision:
            result = conn.execute(
                "UPDATE panel_releases SET threshold=?, before_mode=?, after_mode=?, revision=?, updated_by=? "
                "WHERE panel=? AND revision=?",
                (*values, revision),
            )
            changed = result.rowcount == 1
        else:
            conn.execute(
                "INSERT INTO panel_releases (threshold,before_mode,after_mode,revision,updated_by,panel) "
                "VALUES (?,?,?,?,?,?) ON CONFLICT(panel) DO NOTHING",
                values,
            )
            # CPython sqlite3 returns rowcount == -1 for INSERT under tr_TR.UTF-8 locale.
            # Comparing the freshly minted revision works across all locales, SQLite versions and PostgreSQL.
            row = conn.execute("SELECT revision FROM panel_releases WHERE panel=?", (panel,)).fetchone()
            changed = row is not None and row["revision"] == new_revision
    else:
        raise ValueError("Geçersiz kural işlemi.")
    if not changed:
        raise RuleConflict("Kural başka bir oturumda değişti. Pencereyi yeniden açın.")
    return list_rules(conn)
