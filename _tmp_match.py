# -*- coding: utf-8 -*-
import json, io, re, glob, os, yaml

root = r"E:\BaiduNetdiskDownload\yuanbao\app-privacy-checker"
rep = json.load(io.open(os.path.join(root, "reports/anjuke/Anjuke_20261130_173107.json"), encoding="utf-8"))

rules = {}
for rf in glob.glob(os.path.join(root, "rules", "*.yaml")):
    data = yaml.safe_load(io.open(rf, encoding="utf-8"))
    for r in (data or {}).get("rules") or []:
        rules[r["id"]] = r

targets = ["PRIV-007","PRIV-009","PRIV-011","PRIV-013","PRIV-014","BEH-003","DATA-005","DATA-007","NET-003","BEH-014"]
for f in rep["results"]:
    if f["id"] not in targets:
        continue
    r = rules.get(f["id"], {})
    pats = r.get("patterns") or []
    print(f'\n=== {f["id"]} {f["name"]} ===')
    for it in (f.get("matched_items") or [])[:6]:
        hits = [p for p in pats if re.search(p, str(it), re.IGNORECASE)]
        print(f'  [{",".join(hits) or "?"}] {str(it)[:110]}')
