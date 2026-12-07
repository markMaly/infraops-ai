"""F87: explicit multi-site identities and scoped resource inventory."""
from .worker_diagnostics import log_worker_failure
import json
import ipaddress
import re
import sqlite3
import time
from contextlib import closing

KNOWN_SITES = frozenset(("bernolakovo", "malachov", "shared"))
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def site_architecture_enrollment(entries):
    if not isinstance(entries, list) or not 1 <= len(entries) <= 8:
        raise ValueError("Invalid site architecture enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"site_id", "display_name", "role", "cidr_hints"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"shared_domain"}:
            raise ValueError("Invalid site definition")
        site_id, display, role, cidrs = entry["site_id"], entry["display_name"], entry["role"], entry["cidr_hints"]
        if site_id not in KNOWN_SITES or site_id in seen:
            raise ValueError("Unsupported or duplicate site_id")
        if not isinstance(display, str) or not 1 <= len(display) <= 64:
            raise ValueError("Invalid display_name")
        if role not in ("primary", "secondary", "shared"):
            raise ValueError("Invalid site role")
        if not isinstance(cidrs, list) or len(cidrs) > 16 or any(
            not isinstance(c, str) or not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}", c) for c in cidrs
        ):
            raise ValueError("Invalid cidr_hints")
        cidrs=[str(ipaddress.IPv4Network(c,strict=True)) for c in cidrs]
        if len(set(cidrs))!=len(cidrs):
            raise ValueError('Duplicate network hints')
        shared = entry.get("shared_domain", False)
        if shared is not True and shared is not False:
            raise ValueError("Invalid shared_domain")
        expected={"bernolakovo":"primary","malachov":"secondary","shared":"shared"}[site_id]
        if role!=expected or shared!=(site_id=="shared"):
            raise ValueError("Site role or shared domain conflicts with site identity")
        seen.add(site_id)
        result.append({
            "site_id": site_id,
            "display_name": display,
            "role": role,
            "cidr_hints": list(cidrs),
            "shared_domain": bool(shared),
        })
    if "bernolakovo" not in seen or "malachov" not in seen:
        raise ValueError("Bernolakovo and Malachov site identities are required")
    return result


def bind_resource(site_id, resource_kind, resource_id, address=None):
    if site_id not in KNOWN_SITES:
        raise ValueError("Unknown site")
    if resource_kind not in ("device", "service", "incident", "topology"):
        raise ValueError("Invalid resource kind")
    if not isinstance(resource_id, str) or not _ID.fullmatch(resource_id):
        raise ValueError("Invalid resource id")
    if address is not None and (not isinstance(address, str) or not re.fullmatch(r"[\w.:-]{1,64}", address)):
        raise ValueError("Invalid address")
    # Globally unique identity prevents overlapping hostname/IP selection mistakes.
    return {
        "global_id": f"{site_id}:{resource_kind}:{resource_id}",
        "site_id": site_id,
        "resource_kind": resource_kind,
        "resource_id": resource_id,
        "address": address,
        "authority": "none",
    }


def resolve_resource_selection(candidates, preferred_site=None):
    """Reject ambiguous address/hostname overlaps across sites."""
    if not isinstance(candidates, list) or len(candidates) > 64:
        raise ValueError("Invalid candidates")
    by_address = {}
    selected = []
    seen=set()
    for item in candidates:
        if not isinstance(item, dict):
            raise ValueError("Invalid candidate")
        bound = bind_resource(item.get("site_id"), item.get("resource_kind"), item.get("resource_id"), item.get("address"))
        if bound["global_id"] in seen:
            raise ValueError("Duplicate scoped resource identity")
        seen.add(bound["global_id"])
        address = bound["address"]
        if address:
            try:
                canonical=str(ipaddress.ip_address(address))
            except ValueError:
                canonical=address.lower().rstrip(".")
            by_address.setdefault(canonical, []).append(bound)
        selected.append(bound)
    ambiguous = []
    for address, rows in by_address.items():
        sites = {r["site_id"] for r in rows}
        if len(sites) > 1 or len([r for r in rows if r["resource_kind"]=="device"])>1:
            ambiguous.append({"address": address, "sites": sorted(sites), "resources": [r["global_id"] for r in rows]})
    if preferred_site is not None and preferred_site not in KNOWN_SITES:
        raise ValueError("Invalid preferred_site")
    filtered = [r for r in selected if preferred_site is None or r["site_id"] == preferred_site]
    selected_ids={r["global_id"] for r in filtered}
    blocked=any(len(selected_ids.intersection(a["resources"]))>1 for a in ambiguous)
    return {
        "resources": filtered,
        "ambiguous_addresses": ambiguous,
        "selection_blocked": blocked,
        "identical_addressing_assumed": False,
        "authority": "none",
    }


def site_architecture_collect(database, enrollment, inventory, now=None):
    now = time.time() if now is None else now
    sites = site_architecture_enrollment(enrollment)
    if not isinstance(inventory, list) or len(inventory) > 256:
        raise ValueError("Invalid inventory")
    if any(not isinstance(r,dict) or r.get("site_id") not in {s["site_id"] for s in sites} for r in inventory):
        raise ValueError("Inventory resource site not enrolled")
    projection = resolve_resource_selection(inventory)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS site_architecture_latest (site_id TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        active={s["site_id"] for s in sites}
        for (site_id,) in db.execute("SELECT site_id FROM site_architecture_latest").fetchall():
            if site_id not in active:
                db.execute("DELETE FROM site_architecture_latest WHERE site_id=? AND observed<=?",(site_id,now))
        for site in sites:
            prior = db.execute("SELECT observed FROM site_architecture_latest WHERE site_id=?", (site["site_id"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            resources = [r for r in projection["resources"] if r["site_id"] == site["site_id"]]
            payload = {
                **site,
                "resources": resources,
                "resource_count": len(resources),
                "ambiguous_addresses": projection["ambiguous_addresses"],
                "selection_blocked": projection["selection_blocked"],
                "identical_addressing_assumed": False,
                "authority": "none",
            }
            db.execute(
                "INSERT OR REPLACE INTO site_architecture_latest VALUES (?,?,?)",
                (site["site_id"], now, json.dumps(payload)),
            )


def site_architecture_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='site_architecture_latest'").fetchone():
            return {"sites": [], "authority": "none", "identical_addressing_assumed": False}
        rows = db.execute("SELECT site_id,observed,result FROM site_architecture_latest ORDER BY site_id LIMIT 8").fetchall()
    sites = []
    for site_id, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 3600:
            value["status"] = "stale"
            value["selection_blocked"]=True
        value["authority"] = "none"
        sites.append({"site_id": site_id, "observed": stamp, **value})
    return {"sites": sites, "authority": "none", "identical_addressing_assumed": False}


def site_architecture_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_SITE_ARCHITECTURE_ENABLED") == "1":
                site_architecture_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_SITE_ARCHITECTURE_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_SITE_INVENTORY", "[]")),
                )
        except Exception as exc:
            log_worker_failure('site_architecture', exc)
        time.sleep(300)
