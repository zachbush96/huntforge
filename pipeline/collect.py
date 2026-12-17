"""Update the public canonical dataset from a bounded historical window."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from .queries import add_technique_pivots, generate_hunts, reviewed
from .sources import ADVISORY_FEEDS, ROOT, advisory, attack, canonical, digest, epss, kev, read_json, shadowserver, utc_now, write_json

CATALOG = ROOT / "data/catalog.json"
HUNTS = ROOT / "hunts/catalog.json"
PROFILE_CATALOG = ROOT / "profiles/catalog.json"
REPORT = ROOT / "reports/latest.json"
SOURCE_NAMES = {"cisa-kev": "CISA KEV", "first-epss": "FIRST EPSS", "cisa-advisories": "CISA Advisories",
                "microsoft": "Microsoft Security", "ncsc": "UK NCSC", "cert-fr": "CERT-FR", "unit-42": "Unit 42",
                "cisco-talos": "Cisco Talos", "fbi-flash": "FBI FLASH / IC3",
                "google-threat-intelligence": "Google Threat Intelligence", "securelist": "Securelist",
                "dfir-report": "The DFIR Report", "shadowserver": "Shadowserver", "greynoise": "GreyNoise",
                "mitre": "MITRE ATT&CK®"}


VOLATILE = {"in_window", "revision", "signature", "updated", "retrieved", "first_retrieved"}


def material_signature(row):
    return digest(canonical({k: v for k, v in row.items() if k not in VOLATILE}))


def apply_notes(records, old, retrieved_ids, changes):
    # Exact intake matches only. Never overlay a new publisher revision or create evidence for a hunt.
    notes = read_json(ROOT / "data/reviewed-notes.json")
    for identifier, note in notes.items():
        row = records.get(identifier)
        if row and material_signature(row) == note["intake"]:
            fields = note["fields"]
            if fields.keys() - {"title", "summary", "evidence", "tags", "cves", "actors", "software"}:
                raise ValueError("Reviewed notes cannot change record identity or validation")
            for ref in fields["evidence"]:
                if (ref["source"], ref["source_id"]) != (row["source"], row["source_id"]):
                    raise ValueError("Reviewed note source mismatch")
            records[identifier] = {**row, **fields}

    # CISA renamed the Dec 10 alert (301). Preserve its original ID and retire the duplicate once.
    original, alias = "HF-INT-0578992C795C5F", "HF-INT-507423F05A0CBF"
    if original in records and alias in records:
        row, duplicate = records[original], records[alias]
        if (row["evidence"][0]["url"] == duplicate["source_id"]
                and material_signature(duplicate) in {
                    "8ab751cc3dc0b7efef7aef89fc8a7a3523feddd7190647c38ee42d77a442129c",  # RSS
                    "1587157516e79416330580ac9cad7e06d8bc59221bc99810e5ca428043ba434b",  # Archive listing
                }):
            del records[alias]
            if alias in retrieved_ids:
                retrieved_ids.add(original)
            if alias in old:
                changes.append({"id": alias, "type": "intelligence", "action": "retired",
                                "revision": old[alias]["revision"], "title": duplicate["title"]})


def collection(start, end, previous, stamp, seed=None):
    status = {}
    earliest = start.isoformat()
    record_inputs = {}
    seed = seed or {}
    old = {item["id"]: item for item in previous.get("records", [])}
    seeded = {item["id"]: item for item in seed.get("records", []) if item["published"] <= end.isoformat()}
    retained = {**seeded, **old}
    old_sources = {item["id"]: item for catalog in (seed, previous) for item in catalog.get("sources", [])}

    def obtain(source, future, fallback):
        try:
            data, details = future.result()
            count = len(data["items"]) if source == "mitre" else len(data)
            if source in {"cisa-kev", "dfir-report"}:
                count = sum(item["in_window"] for item in data)
            status[source] = {"id": source, "name": SOURCE_NAMES[source], "state": "live", "retrieved": stamp,
                              "count": count, **details}
            return data
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, StopIteration, SyntaxError) as error:
            print(f"{source}: {type(error).__name__}: {error}")
            status[source] = {**old_sources.get(source, {}), "id": source, "name": SOURCE_NAMES[source],
                              "state": "cached" if fallback else "failed", "attempted": stamp,
                              "coverage": "unavailable", "error": type(error).__name__}
            return fallback

    with ThreadPoolExecutor(max_workers=5) as pool:
        kev_job = pool.submit(kev, start, end)
        attack_job = pool.submit(attack)
        jobs = {source: pool.submit(advisory, source, start, end) for source in ADVISORY_FEEDS}
        jobs["shadowserver"] = pool.submit(shadowserver, start, end)
        record_inputs["cisa-kev"] = obtain("cisa-kev", kev_job, [x for x in retained.values() if x["source"] == "cisa-kev"])
        cves = sorted({cve for row in record_inputs["cisa-kev"] if earliest <= row["published"] <= end.isoformat() for cve in row["cves"]})
        score_job = pool.submit(epss, start, end, cves)
        for source, job in jobs.items():
            record_inputs[source] = obtain(source, job, [x for x in retained.values() if x["source"] == source])
        references = obtain("mitre", attack_job, previous.get("reference", {"items": []}) if previous else {})
        scores = obtain("first-epss", score_job, previous.get("epss", {}))
    if not any(status[key]["state"] == "live" for key in record_inputs):
        raise RuntimeError("No live intelligence source succeeded. Retaining the previous release.")
    curated, indicators, reviewed_ids = reviewed()
    records = dict(retained)
    retrieved_ids = set()
    for source, inputs in record_inputs.items():
        for row in inputs:
            if row["published"] >= earliest or row["id"] in old or source == "dfir-report":
                records[row["id"]] = row
                if status[source]["state"] == "live":
                    retrieved_ids.add(row["id"])
    for row in curated:
        records[row["id"]] = row
        if row["id"] not in retained:
            retrieved_ids.add(row["id"])
    released = []
    changes = []
    apply_notes(records, old, retrieved_ids, changes)
    for identifier, row in sorted(records.items()):
        prior = old.get(identifier, {})
        provenance = prior or seeded.get(identifier, {})
        signature = material_signature(row)
        changed = prior.get("signature") != signature
        retrieved = stamp if identifier in retrieved_ids else provenance.get("retrieved")
        row = {**row, "signature": signature, "revision": prior.get("revision", 0) + changed,
               "first_retrieved": provenance.get("first_retrieved", retrieved), "retrieved": retrieved,
               "updated": stamp if changed else prior.get("updated"), "in_window": earliest <= row["published"] <= end.isoformat()}
        if changed:
            changes.append({"id": identifier, "type": "intelligence", "action": "updated" if prior else "created",
                            "revision": row["revision"], "title": row["title"]})
        released.append(row)
    return {"schema_version": 1, "updated": stamp, "window": {"from": earliest, "through": end.isoformat()},
            "records": released, "indicators": indicators, "epss": scores, "reference": references,
            "sources": sorted(status.values(), key=lambda x: list(SOURCE_NAMES).index(x["id"]))}, changes, reviewed_ids


def material_changes(hunts, previous):
    prior = {row["id"]: row for row in previous}
    current = {row["id"] for row in hunts}
    changes = [{"id": row["id"], "type": "hunt", "action": "retired", "revision": row["revision"], "title": row["title"]}
               for row in previous if row["id"] not in current]
    for row in hunts:
        old = prior.get(row["id"])
        if old and old["signature"] == row["signature"]:
            continue
        changes.append({"id": row["id"], "type": "hunt", "action": "updated" if old else "created",
                        "revision": row["revision"], "title": row["title"]})
    return changes


def update(as_of, initial_release=False, previous_catalog=None):
    started = utc_now()
    seed = read_json(CATALOG, {})
    previous = read_json(previous_catalog) if previous_catalog else seed
    if previous_catalog and (not isinstance(previous, dict) or "records" not in previous):
        raise ValueError("Previous publication catalog is missing or invalid. Retaining the previous release.")
    prior_hunts = read_json(HUNTS, [])
    start = as_of - timedelta(days=30)
    catalog, changes, reviewed_ids = collection(start, as_of, previous, started, seed if previous_catalog else None)
    profiles = read_json(PROFILE_CATALOG)
    add_technique_pivots(catalog["reference"]["items"], profiles)
    hunts, rejected = generate_hunts(catalog["records"], catalog["indicators"], reviewed_ids, profiles,
                                    catalog.get("reference", {}).get("items", []), prior_hunts, started)
    if not hunts:
        raise RuntimeError("No hunt passed mandatory validation. Retaining the previous release.")
    changes.extend(material_changes(hunts, prior_hunts))
    if initial_release:
        changes = [{"id": row["id"], "type": kind, "action": "created", "revision": row["revision"], "title": row["title"]}
                   for kind, rows in (("intelligence", catalog["records"]), ("hunt", hunts)) for row in rows]
    tombstones = {row["id"]: row for row in previous.get("tombstones", [])}
    for row in changes:
        if row["action"] == "retired":
            tombstones[row["id"]] = {**row, "retired_at": started}
        else:
            tombstones.pop(row["id"], None)
    catalog["changes"] = sorted(changes, key=lambda x: (x["type"], x["id"]))
    catalog["tombstones"] = sorted(tombstones.values(), key=lambda x: x["id"])
    report = {"schema_version": 1, "started": started, "finished": utc_now(), "accepted": len(hunts),
              "quarantined": rejected, "sources": catalog["sources"], "window": catalog["window"],
              "engine": {"type": "deterministic reviewed rules", "models": [], "calls": 0, "tokens": 0,
                         "cost_usd": 0, "daily_budget_usd": 0, "monthly_budget_usd": 0},
              "changes": len(changes), "status": "partial" if any(x["state"] != "live" for x in catalog["sources"]) else "passed"}
    # Queries and evidence are rendered from the same accepted, analyzed inputs.
    write_json(HUNTS, hunts)
    for hunt in hunts:
        for profile_id, variant in hunt["variants"].items():
            file = ROOT / "hunts" / "queries" / hunt["id"] / f"{profile_id}.kql"
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(variant["queries"][str(hunt["lookback"])]["table"].encode())
    write_json(CATALOG, catalog)
    write_json(REPORT, report)
    print(f"{start} through {as_of}: {sum(x['in_window'] for x in catalog['records'])} in-window records, {len(hunts)} hunts, {len(rejected)} quarantined")
    for source in catalog["sources"]:
        print(f"{source['name']}: {source['state']} / {source['coverage']} / {source.get('count', 0)}")
    for item in rejected:
        print(f"Quarantined {item['id']}: {item['reason']}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--as-of", type=date.fromisoformat)
    parser.add_argument("--initial-release", action="store_true")
    parser.add_argument("--previous-catalog", type=Path)
    args = parser.parse_args()
    day = args.as_of or datetime.now(ZoneInfo("America/New_York")).date()
    update(day, args.initial_release, args.previous_catalog)


if __name__ == "__main__":
    main()
