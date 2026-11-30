# -*- coding: utf-8 -*-
import json, io, sys
p = r"E:\BaiduNetdiskDownload\yuanbao\app-privacy-checker\reports\anjuke\Anjuke_20261130_173107.json"
d = json.load(io.open(p, encoding="utf-8"))
rs = d["results"]
order = {"high": 0, "medium": 1, "low": 2}
rs.sort(key=lambda x: (order.get(x["risk_level"], 9), x["id"]))
for r in rs:
    items = r.get("matched_items") or []
    print(f'[{r["risk_level"][0].upper()}] {r["id"]} | {r["type"]} | {r["name"]} (x{r.get("match_count",len(items))})')
    for it in items[:3]:
        print("      -", str(it)[:130])
print("\n== summary ==", json.dumps(d.get("summary", {}), ensure_ascii=False))
