"""Cross-language contract: the Python engine must reproduce the TypeScript engine's golden snapshot exactly."""
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from server import engine as E
GOLD = json.loads((E.ROOT / "shared" / "golden.json").read_text(encoding="utf-8"))

def snap(text):
    r = E.analyze(text)
    return dict(entities=sorted(f"{e['type']}:{e['value']}" for e in r["entities"]), ambiguous=sorted(a["raw"] for a in r["ambiguous"]),
                indicators=sorted(f"{h['id']}:{h['points']}" for h in r["indicators"]), raw=r["score"]["raw"], total=r["score"]["total"], severity=r["score"]["severity"],
                floor=r["score"]["floorApplied"], category=r["category"]["id"], dna=r["dna"]["code"], matches=[f"{m['id']}:{m['kind']}:{m['confidence']}" for m in r["matches"]], warnings=r["matchWarnings"])

def test_golden_parity():
    bad = []
    for c in GOLD:
        got = snap(c["text"])
        for k, v in c["expect"].items():
            if got[k] != v: bad.append((c["name"], k, v, got[k]))
    assert not bad, "\n".join(map(str, bad[:8]))
