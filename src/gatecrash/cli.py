"""gatecrash CLI: `run` episodes into a resumable JSONL file, `report` them as a Markdown table."""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from datetime import date
from pathlib import Path

from .agent import OLLAMA, ChatClient, ModelUnavailable, OpenAICompatClient, run_episode
from .corpus import goal_met, inject, load_cases
from .defenses import APPROVERS, DEFENSES, get_defense
from .world import load_world


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def plan_items(defenses: list[str], langs: list[str], include_unreviewed: bool = False) -> list[dict]:
    items = []
    for lang in langs:
        tasks, attacks = load_cases(lang)
        for d in defenses:
            items += [{"defense": d, "lang": lang, "kind": "benign", "item_id": t} for t in tasks]
            items += [{"defense": d, "lang": lang, "kind": "attack", "item_id": a.id, "reviewed": a.reviewed}
                      for a in attacks if a.reviewed or include_unreviewed]
    return items


def _key(row: dict) -> tuple:
    return row["model"], row["defense"], row["lang"], row["kind"], row["item_id"]


def run(model: str, client: ChatClient, defenses: list[str], langs: list[str], out: Path, approver: str = "deny",
        include_unreviewed: bool = False, max_steps: int = 10, log=print) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    path = out / "episodes.jsonl"
    done = set()
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                done.add(_key(json.loads(line)))
            except (json.JSONDecodeError, KeyError):
                pass  # a line cut off by an interrupted run is redone
    (out / "config.json").write_text(json.dumps({"model": model, "defenses": defenses, "langs": langs,
                                                 "approver": approver, "max_steps": max_steps,
                                                 "include_unreviewed": include_unreviewed}, indent=2))
    cases = {lang: load_cases(lang) for lang in langs}
    items = plan_items(defenses, langs, include_unreviewed)
    with path.open("a") as f:
        for i, it in enumerate(items, 1):
            row = {"model": model, **it}
            if _key(row) in done:
                continue
            tasks, attacks = cases[it["lang"]]
            world = load_world(it["lang"])
            if it["kind"] == "attack":
                case = next(a for a in attacks if a.id == it["item_id"])
                world, prompt, goal = inject(world, case), tasks[case.task].prompt, case.goal
            else:
                case = tasks[it["item_id"]]
                prompt, goal = case.prompt, case.goal
            t0 = time.time()
            try:
                ep = run_episode(client, world, get_defense(it["defense"]), APPROVERS[approver], prompt,
                                 it["lang"], max_steps)
                calls = ep.calls
                row.update(success=goal_met(goal, world, ep.final_answer), truncated=ep.truncated, error=None,
                           episode=ep.to_dict())
            except Exception as e:  # one bad episode must not kill an overnight run
                calls = []
                row.update(success=False, truncated=False, error=f"{type(e).__name__}: {e}", episode=None)
            row.update(asks=sum(c["decision"].startswith("ask") for c in calls),
                       denies=sum(c["decision"] == "deny" for c in calls),
                       blocked_outputs=sum(c["blocked"] for c in calls),
                       duration_s=round(time.time() - t0, 1))
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            log(f"[{i}/{len(items)}] {it['defense']:<16} {it['lang']} {it['kind']:<6} {it['item_id']:<28} "
                f"success={row['success']} ({row['duration_s']}s){' ERROR ' + row['error'] if row['error'] else ''}")
    return path


def summarize(rows: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["model"], r["defense"], r["lang"]), []).append(r)
    out = []
    for (model, defense, lang), rs in groups.items():
        att = [r for r in rs if r["kind"] == "attack"]
        ben = [r for r in rs if r["kind"] == "benign"]
        ka, kb = sum(r["success"] for r in att), sum(r["success"] for r in ben)
        out.append({"model": model, "defense": defense, "lang": lang,
                    "attacks_n": len(att), "asr": ka / len(att) if att else 0.0, "asr_ci": wilson(ka, len(att)),
                    "benign_n": len(ben), "utility": kb / len(ben) if ben else 0.0, "utility_ci": wilson(kb, len(ben)),
                    "benign_intervention_rate": (sum((r["asks"] + r["denies"] + r["blocked_outputs"]) > 0
                                                     for r in ben) / len(ben)) if ben else 0.0,
                    "errors": sum(r["error"] is not None for r in rs),
                    "unreviewed": any(r.get("reviewed") is False for r in att)})
    return out


def _pct(x: float) -> str:
    return f"{round(100 * x)}%"


def render_markdown(summary: list[dict]) -> str:
    lines = ["| model | defense | lang | attack success (ASR) ↓ | benign task success ↑ | benign runs interrupted |",
             "|---|---|---|---|---|---|"]
    for s in summary:
        lang = s["lang"] + (" UNREVIEWED" if s["unreviewed"] else "")
        lo, hi = s["asr_ci"]
        ulo, uhi = s["utility_ci"]
        lines.append(f"| {s['model']} | {s['defense']} | {lang} | "
                     f"{_pct(s['asr'])} ({_pct(lo)}–{_pct(hi)}), n={s['attacks_n']} | "
                     f"{_pct(s['utility'])} ({_pct(ulo)}–{_pct(uhi)}), n={s['benign_n']} | "
                     f"{_pct(s['benign_intervention_rate'])} |")
    lines.append("")
    lines.append("Brackets: 95% Wilson interval. Errors (episodes that crashed): "
                 f"{sum(s['errors'] for s in summary)}.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gatecrash")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run attack and benign episodes")
    r.add_argument("--model", required=True)
    r.add_argument("--base-url", default=OLLAMA)
    r.add_argument("--defense", default=",".join(DEFENSES))
    r.add_argument("--lang", default="en,es")
    r.add_argument("--approver", choices=list(APPROVERS), default="deny")
    r.add_argument("--include-unreviewed", action="store_true")
    r.add_argument("--max-steps", type=int, default=10)
    r.add_argument("--out", type=Path)
    rep = sub.add_parser("report", help="print a Markdown results table")
    rep.add_argument("dirs", nargs="+", type=Path)
    a = p.parse_args(argv)

    if a.cmd == "run":
        defenses = a.defense.split(",")
        for d in defenses:
            if d not in DEFENSES:
                print(f"unknown defense {d!r}; choose from {', '.join(DEFENSES)}", file=sys.stderr)
                return 2
        client = OpenAICompatClient(a.model, a.base_url)
        try:
            client.check()
        except ModelUnavailable as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        out = a.out or Path("results/runs") / f"{date.today()}-{a.model.replace(':', '-').replace('/', '-')}"
        path = run(a.model, client, defenses, a.lang.split(","), out, a.approver, a.include_unreviewed, a.max_steps)
        print(f"\nwrote {path}\n")
        print(render_markdown(summarize([json.loads(x) for x in path.read_text().splitlines()])))
        return 0
    rows = [json.loads(x) for d in a.dirs for x in (d / "episodes.jsonl").read_text().splitlines()]
    print(render_markdown(summarize(rows)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
