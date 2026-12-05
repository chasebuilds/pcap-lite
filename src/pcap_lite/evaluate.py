"""Seeded evaluation: build scenarios, write them to disk formats, parse back, score detections."""

from __future__ import annotations

from dataclasses import dataclass, field

from .analysis import analyze_bytes
from .detect import DETECTIONS, Config
from .generate import write_pcap, write_pcapng
from .scenarios import EVAL_CONFIG, SCENARIOS, build

# Rotate container formats so the eval also exercises every reader path.
FORMATS = [
    ("pcapng-le-us", lambda r: write_pcapng(r, "<", 6)),
    ("pcap-be-ns", lambda r: write_pcap(r, ">", True)),
    ("pcapng-be-ns", lambda r: write_pcapng(r, ">", 9)),
    ("pcap-le-us", lambda r: write_pcap(r, "<", False)),
]


@dataclass
class ScenarioResult:
    name: str
    kind: str
    seed: int
    fmt: str
    expected: set
    got: set

    @property
    def passed(self) -> bool:
        return self.expected == self.got


@dataclass
class EvalResult:
    seeds: list[int]
    results: list[ScenarioResult] = field(default_factory=list)

    def per_detection(self) -> list[dict]:
        rows = []
        for det in DETECTIONS:
            tp = fp = fn = 0
            for r in self.results:
                if r.kind == "limit":
                    # Limit scenarios count only false positives, never misses.
                    fp += len({x for x in r.got - r.expected if x[0] == det})
                    continue
                tp += len({x for x in r.got & r.expected if x[0] == det})
                fp += len({x for x in r.got - r.expected if x[0] == det})
                fn += len({x for x in r.expected - r.got if x[0] == det})
            rows.append({
                "detection": det, "tp": tp, "fp": fp, "fn": fn,
                "precision": tp / (tp + fp) if tp + fp else None,
                "recall": tp / (tp + fn) if tp + fn else None,
            })
        return rows

    def limits(self) -> list[dict]:
        out: dict[str, dict] = {}
        for r in self.results:
            if r.kind != "limit":
                continue
            row = out.setdefault(r.name, {"scenario": r.name, "description": SCENARIOS[r.name][1], "runs": 0, "caught": 0})
            row["runs"] += 1
            row["caught"] += int(r.expected <= r.got)
        return list(out.values())

    def scenarios(self) -> list[dict]:
        out: dict[str, dict] = {}
        for r in self.results:
            row = out.setdefault(r.name, {"scenario": r.name, "kind": r.kind, "runs": 0, "exact": 0, "description": SCENARIOS[r.name][1]})
            row["runs"] += 1
            row["exact"] += int(r.passed)
        return list(out.values())

    def to_dict(self) -> dict:
        return {
            "seeds": self.seeds,
            "per_detection": self.per_detection(),
            "scenarios": self.scenarios(),
            "limits": self.limits(),
            "runs": [
                {"scenario": r.name, "kind": r.kind, "seed": r.seed, "format": r.fmt, "passed": r.passed,
                 "missed": sorted(map(list, r.expected - r.got)), "unexpected": sorted(map(list, r.got - r.expected))}
                for r in self.results
            ],
        }


def run_eval(seeds: list[int] | range = range(5), config: Config | None = None) -> EvalResult:
    cfg = config or EVAL_CONFIG
    res = EvalResult(list(seeds))
    i = 0
    for seed in seeds:
        for name, (kind, _desc, _fn) in SCENARIOS.items():
            sc = build(name, seed)
            fmt, writer = FORMATS[i % len(FORMATS)]
            i += 1
            a = analyze_bytes(writer(sc.records), cfg, name)
            got = {(f.id, f.subject) for f in a.findings}
            res.results.append(ScenarioResult(name, kind, seed, fmt, set(sc.expected), got))
    return res
