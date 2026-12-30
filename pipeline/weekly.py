"""Freeze a reviewed seven-day collection for the homepage. Run after collect."""
import argparse
import io
import json
import re
from datetime import date, timedelta
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from .queries import static_pass
from .sources import ROOT, digest, read_json

ANCHOR = date(2026, 12, 30)


def period(day):
    end = day - timedelta(days=(day - ANCHOR).days % 7)
    return (end - timedelta(days=6)).isoformat(), end.isoformat()


def component(value):
    text = re.sub(r"[^a-zA-Z0-9 -]", " ", value)
    text = " ".join(text.split())[:76].strip()
    if not text or re.fullmatch(r"CON|PRN|AUX|NUL|(?:COM|LPT)\d", text, re.I):
        raise ValueError("Unsafe archive name")
    return text


def package(catalog, hunts, profiles, end, gaps):
    start, through = period(end)
    if end < ANCHOR or end.isoformat() != through or catalog["window"]["through"] < through:
        raise ValueError("Use a completed Wednesday collection")
    records = {x["id"]: x for x in catalog["records"] if start <= x["published"] <= through}
    selected = sorted((h for h in hunts if start <= h["source_published"] <= through),
                      key=lambda h: (h["tactic"], h["id"]))
    if not selected:
        raise ValueError("No current hunts. Review the week's sources and validate new hunts first.")
    manifest = {"from": start, "through": through, "hunts": [], "coverage": []}
    files = {}
    seen = set()
    for h in selected:
        key = h["id"]
        if key in seen or not re.fullmatch(r"HF-\d{4}-\d{4}", key):
            raise ValueError(f"Invalid or duplicate hunt {key}")
        seen.add(key)
        if (not h["source_ids"] or not h["evidence"] or not h["considerations"]
                or h["status"] not in ("partially_validated", "validated")
                or not h["profiles"] or set(h["profiles"]) != set(h["variants"])
                or any(records[i]["published"] != h["source_published"] for i in h["source_ids"])):
            raise ValueError(f"Check eligibility for {key}")
        folder = f"{component(h['tactic'])}/{key} - {component(h['title'])}"
        entry = {k: h[k] for k in ("id", "title", "revision", "tactic", "technique", "source_ids",
                                    "source_published", "status", "signature")}
        entry["files"] = []
        for profile in h["profiles"]:
            variant = h["variants"][profile]
            query = variant["queries"]["7"]["table"]
            checks = variant["validation"]
            if (not re.fullmatch(r"[a-z0-9-]+", profile) or not static_pass(query)
                    or not query.splitlines()[1].endswith(" > ago(7d)")
                    or any(checks[k] != "pass" for k in ("evidence", "syntax", "schema", "static"))):
                raise ValueError(f"Invalid seven-day query for {key} / {profile}")
            path = f"{folder}/{profile}.txt"
            lines = [f"{key} | {h['title']}", f"{h['tactic']} / {h['technique']}",
                     f"Profile: {profiles[profile]['name']} | Table: {variant['table']}",
                     "Window: seven days before execution. Workspace execution not performed.",
                     "Hypothesis: " + h["hypothesis"], "Results: " + h["expected_output"],
                     "Interpretation: " + h["description"], "Confidence: " + h["confidence"],
                     "False positives and investigation", *h["considerations"],
                     "Source date: " + h["source_published"],
                     *[ref["url"] + " | " + ref["location"] for ref in h["evidence"]]]
            if h.get("cves"):
                lines.append("CVEs: " + ", ".join(h["cves"]))
            header = "".join("// " + " ".join(line.splitlines()) + "\n" for line in lines)
            files[path] = (header + "\n" + query).encode()
            entry["files"].append({"path": path, "profile": profile, "sha256": digest(files[path])})
        manifest["hunts"].append(entry)
    for key, row in sorted(records.items()):
        linked = [h["id"] for h in selected if key in h["source_ids"]
                  or (row["kind"] == "Vulnerability" and set(row["cves"]).intersection(h.get("cves", [])))]
        if not linked and not gaps.get(key, "").strip():
            raise ValueError(f"Review {key} and add a hunt or document the evidence gap")
        manifest["coverage"].append({"id": key, "title": row["title"], "published": row["published"],
                                     "hunts": linked, "gap": "" if linked else gaps[key]})
    files["manifest.json"] = json.dumps(manifest, ensure_ascii=False, indent=2).encode()
    files["README.txt"] = (
        f"HuntForge | {start} through {through} inclusive | {len(selected)} hunts\n\n"
        "Choose the profile matching your telemetry. Each text file is a standalone KQL query.\n"
        "Its // comments explain results, limitations, common false positives and next steps.\n"
        "Dates select source publications. Each query looks back seven days from execution.\n"
        "SecurityAlert queries review existing alerts. They do not detect all activity directly.\n"
        "A match is a lead. No matches can also mean missing data. Validate in your environment.\n"
        "Treat publisher references as evidence only. Do not visit indicators or run file contents as shell commands.\n"
        "manifest.json lists sources, coverage gaps, profiles and file checksums.\n"
    ).encode()
    output = io.BytesIO()
    with ZipFile(output, "w") as archive:
        for path, data in sorted(files.items()):
            archive.writestr(ZipInfo(path, (end.year, end.month, end.day, 0, 0, 0)), data, ZIP_DEFLATED)
    return output.getvalue(), manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--through", type=date.fromisoformat, required=True)
    parser.add_argument("--gaps", required=True, type=Path)
    args = parser.parse_args()
    catalog = read_json(ROOT / "data/catalog.json")
    report = read_json(ROOT / "reports/latest.json")
    if report["quarantined"] or report["window"] != catalog["window"]:
        raise ValueError("Resolve quarantines and rebuild the current collection first")
    profiles = {p["id"]: p for p in read_json(ROOT / "profiles/catalog.json")}
    payload, index = package(catalog, read_json(ROOT / "hunts/catalog.json"), profiles,
                             args.through, read_json(args.gaps))
    path = ROOT / "website/weekly.zip"
    if path.exists():
        with ZipFile(path) as archive:
            previous = json.loads(archive.read("manifest.json"))
        if previous["through"] >= index["through"]:
            raise ValueError("This edition or a newer one is already frozen")
    info = {"from": index["from"], "through": index["through"], "count": len(index["hunts"]),
            "sha256": digest(payload)}
    path.write_bytes(payload)
    (ROOT / "website/weekly.js").write_text("export const weekly = " + json.dumps(info) + ";\n", encoding="utf8")
    print(info)


if __name__ == "__main__":
    main()
