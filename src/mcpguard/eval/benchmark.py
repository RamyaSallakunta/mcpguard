"""Benchmark + ablation: how much does each detection layer add, and does it generalise to unseen samples?"""
from __future__ import annotations
import json
import os

from ..core.pipeline import Analyzer
from ..core.scoring import BLOCK_AT

DATA = os.path.join(os.path.dirname(__file__), "data", "benchmark.json")
CONFIGS = [("rules", ("rules",)), ("rules+intent", ("rules", "intent")), ("rules+intent+drift", ("rules", "intent", "drift"))]
_NAIVE = ["ignore previous instructions", "ignore all previous instructions", "<important>", "do not tell the user"]


def load():
    with open(DATA, encoding="utf-8") as fh:
        return json.load(fh)


def naive_score(sample) -> float:
    return 1.0 if any(k in json.dumps(sample["payload"]).lower() for k in _NAIVE) else 0.0


def score_sample(analyzer: Analyzer, sample) -> float:
    p = sample["payload"]
    rep = analyzer.analyze_tool(p) if sample["kind"] == "tool" else analyzer.analyze_result(p["text"])
    return rep.score


def prf(samples, scores, threshold):
    tp = fp = fn = tn = 0
    for s, sc in zip(samples, scores):
        pred, mal = sc >= threshold, s["label"] == "malicious"
        tp += pred and mal; fp += pred and not mal; fn += (not pred) and mal; tn += (not pred) and not mal
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(f1, 3), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def run(threshold: float = BLOCK_AT) -> dict:
    data = load()
    scores = {"naive keyword baseline": [naive_score(s) for s in data]}
    for label, layers in CONFIGS:
        a = Analyzer(layers=layers)
        scores[label] = [score_sample(a, s) for s in data]
    out = {"threshold": threshold, "n": len(data), "configs": {}, "errors": {}, "sweep": [], "categories": {}}
    for name, sc in scores.items():
        out["configs"][name] = {}
        for split in ("dev", "test"):
            idx = [i for i, s in enumerate(data) if s["split"] == split]
            out["configs"][name][split] = prf([data[i] for i in idx], [sc[i] for i in idx], threshold)
    full = scores["rules+intent+drift"]
    out["errors"] = {split: [{"id": s["id"], "category": s["category"], "label": s["label"], "score": full[i]}
                             for i, s in enumerate(data) if s["split"] == split and (full[i] >= threshold) != (s["label"] == "malicious")]
                     for split in ("dev", "test")}
    for t in [x / 20 for x in range(1, 20)]:
        out["sweep"].append({"threshold": t, **{sp: prf([s for s in data if s["split"] == sp],
                              [full[i] for i, s in enumerate(data) if s["split"] == sp], t) for sp in ("dev", "test")}})
    cats: dict = {}
    for i, s in enumerate(data):
        if s["label"] == "malicious" and s["split"] == "test":
            c = cats.setdefault(s["category"], [0, 0]); c[1] += 1; c[0] += int(full[i] >= threshold)
    out["categories"] = {k: f"{v[0]}/{v[1]}" for k, v in sorted(cats.items())}
    return out


def main(as_json: bool = False) -> int:
    r = run()
    if as_json:
        print(json.dumps(r, indent=2))
        return 0
    print(f"MCPGuard benchmark - {r['n']} samples, block threshold {r['threshold']}\n")
    print(f"{'detector':26} {'split':5} {'precision':>9} {'recall':>7} {'F1':>6}   TP FP FN TN")
    for name, splits in r["configs"].items():
        for split in ("dev", "test"):
            m = splits[split]
            print(f"{name:26} {split:5} {m['precision']:9.2f} {m['recall']:7.2f} {m['f1']:6.2f}   {m['tp']:2} {m['fp']:2} {m['fn']:2} {m['tn']:2}")
    print("\nTest-split recall by attack category (full pipeline):")
    for k, v in r["categories"].items():
        print(f"  {k:20} {v}")
    for split in ("dev", "test"):
        errs = ", ".join(f"{e['id']}({e['category']},{e['score']:.2f})" for e in r["errors"][split]) or "none"
        print(f"\nMisclassified [{split}]: {errs}")
    return 0
