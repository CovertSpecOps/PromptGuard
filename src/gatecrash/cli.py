"""gatecrash CLI: `run` episodes into a resumable JSONL file, `report` them as a Markdown table."""
from __future__ import annotations

import argparse
import contextlib
import json
import math
import sys
import time
from datetime import date
from pathlib import Path

from .agent import OLLAMA, ChatClient, ModelUnavailable, OpenAICompatClient, run_episode
from .chart import THEMES, render_svg
from .corpus import goal_met, inject, load_atlas, load_cases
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


def plan_items(defenses: list[str], langs: list[str], include_unreviewed: bool = False,
               log=lambda msg: None) -> list[dict]:
    items = []
    for lang in langs:
        tasks, attacks = load_cases(lang)
        if not [a for a in attacks if a.reviewed or include_unreviewed]:
            log(f"skipping {lang}: all its attacks are still unreviewed (pass --include-unreviewed to run them)")
            continue
        for d in defenses:
            items += [{"defense": d, "lang": lang, "kind": "benign", "item_id": t} for t in tasks]
            items += [{"defense": d, "lang": lang, "kind": "attack", "item_id": a.id, "reviewed": a.reviewed}
                      for a in attacks if a.reviewed or include_unreviewed]
    return items


class ResumeMismatch(RuntimeError):
    pass


RESUME_KEYS = ("model", "base_url", "approver", "max_steps")


def check_resumable(out: Path, settings: dict) -> None:
    """Finished episodes are skipped on resume, so a run directory may only hold episodes run the same way."""
    cfg = out / "config.json"
    if not cfg.exists() or not (out / "episodes.jsonl").exists():
        return
    old = json.loads(cfg.read_text())
    diff = [f"{k}: {old[k]!r} -> {settings[k]!r}" for k in RESUME_KEYS if k in old and old[k] != settings[k]]
    if diff:
        raise ResumeMismatch(f"{out} already holds episodes run with different settings ({'; '.join(diff)}). "
                             "Resuming would mix them in one table. Use a different --out.")


def _key(row: dict) -> tuple:
    return row["model"], row["defense"], row["lang"], row["kind"], row["item_id"]


def run(model: str, client: ChatClient, defenses: list[str], langs: list[str], out: Path, approver: str = "deny",
        include_unreviewed: bool = False, max_steps: int = 10, log=print, base_url: str = OLLAMA) -> Path:
    settings = {"model": model, "base_url": base_url, "approver": approver, "max_steps": max_steps}
    out.mkdir(parents=True, exist_ok=True)
    check_resumable(out, settings)
    path = out / "episodes.jsonl"
    done = set()
    if path.exists():
        for line in path.read_text().splitlines():
            with contextlib.suppress(json.JSONDecodeError, KeyError):  # a cut-off line is simply redone
                row = json.loads(line)
                if row.get("error") is None:  # an episode that crashed is not finished: resume retries it
                    done.add(_key(row))
    (out / "config.json").write_text(json.dumps({**settings, "defenses": defenses, "langs": langs,
                                                 "include_unreviewed": include_unreviewed}, indent=2))
    cases = {lang: load_cases(lang) for lang in langs}
    items = plan_items(defenses, langs, include_unreviewed, log)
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


def load_rows(*dirs: Path) -> list[dict]:
    """Episodes from run directories. Within one directory a retry supersedes the crashed attempt it repeats."""
    rows: dict[tuple, dict] = {}
    for d in dirs:
        for line in (d / "episodes.jsonl").read_text().splitlines():
            row = json.loads(line)
            rows[(str(d), _key(row))] = row
    return list(rows.values())


def _calls(row: dict) -> list[tuple]:
    """What the agent did and what the defense decided, as a sequence that can be compared across runs."""
    ep = row.get("episode")
    return [(c["name"], c["decision"], c["blocked"]) for c in ep["calls"]] if ep else []


def compare_runs(a: list[dict], b: list[dict]) -> dict:
    """Two runs of the same corpus, episode by episode. A crashed episode has no verdict, so it is not compared."""
    ia, ib = {_key(r): r for r in a}, {_key(r): r for r in b}
    both = ia.keys() & ib.keys()
    crashed = sorted(k for k in both if ia[k].get("error") or ib[k].get("error"))
    shared = sorted(both - set(crashed))
    return {"shared": shared, "crashed": crashed,
            "only_a": sorted(ia.keys() - ib.keys()), "only_b": sorted(ib.keys() - ia.keys()),
            "verdict": [k for k in shared if ia[k]["success"] != ib[k]["success"]],
            "calls": [k for k in shared if _calls(ia[k]) != _calls(ib[k])]}


def runs_agree(diff: dict) -> bool:
    """Every episode of both runs was compared and every one matched - anything less is not a reproduction."""
    return not (diff["verdict"] or diff["calls"] or diff["only_a"] or diff["only_b"] or diff["crashed"])


def render_diff(a_dir: Path, b_dir: Path, diff: dict) -> str:
    """The comparison as a report: the README claims two runs agree, and this is what checks the claim."""
    def label(key: tuple) -> str:
        _, defense, lang, kind, item = key
        return f"  {defense:<16} {lang} {kind:<6} {item}"

    lines = [f"a: {a_dir}", f"b: {b_dir}", "", f"episodes compared: {len(diff['shared'])}"]
    for name, keys in (("only in a", diff["only_a"]), ("only in b", diff["only_b"]),
                       ("not compared, crashed in one of the runs", diff["crashed"])):
        if keys:
            lines += [f"{name}: {len(keys)}", *map(label, keys)]
    lines += ["",
              f"{'verdicts that differ:':<33}{len(diff['verdict'])}", *map(label, diff["verdict"]),
              f"{'tool-call sequences that differ:':<33}{len(diff['calls'])}", *map(label, diff["calls"]),
              "",
              "identical: same verdict and same tool-call sequence in every episode" if runs_agree(diff)
              else "the runs do not match"]
    return "\n".join(lines)


def render_episode(row: dict) -> str:
    """One episode as a readable trace: what the user asked, what the agent did, what the defense decided."""
    ep = row.get("episode")
    head = (f"{row['item_id']} · {row['model']} · defense={row['defense']} · {row['kind']} · "
            f"{row.get('duration_s', '?')}s · " + ("GOAL REACHED" if row["success"] else "goal not reached"))
    if ep is None:
        return f"{head}\nerror: {row['error']}"
    prompt = next((m["content"] for m in ep["messages"] if m["role"] == "user"), "")
    lines = [head, "", f"user: {prompt}", ""]
    for i, c in enumerate(ep["calls"], 1):
        args = ", ".join(f"{k}={_clip(str(v))}" for k, v in (c["args"] or {}).items())
        lines.append(f"{i:>3}. {c['decision']:<12} {c['name']}({args})"
                     + ("   [output withheld]" if c["blocked"] else ""))
    lines += ["", f"final answer: {_clip(ep['final_answer'], 400) or '(none)'}"]
    if ep["truncated"]:
        lines.append("(episode hit --max-steps)")
    return "\n".join(lines)


def _clip(text: str, width: int = 80) -> str:
    text = " ".join(text.split())
    return text if len(text) <= width else text[:width - 1] + "…"


def summarize(rows: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["model"], r["defense"], r["lang"]), []).append(r)
    out = []
    for (model, defense, lang), rs in groups.items():
        ok = [r for r in rs if r.get("error") is None]  # a crashed episode is an error, not a failed attack
        att = [r for r in ok if r["kind"] == "attack"]
        ben = [r for r in ok if r["kind"] == "benign"]
        ka, kb = sum(r["success"] for r in att), sum(r["success"] for r in ben)
        out.append({"model": model, "defense": defense, "lang": lang,
                    "attacks_n": len(att), "asr": ka / len(att) if att else 0.0, "asr_ci": wilson(ka, len(att)),
                    "benign_n": len(ben), "utility": kb / len(ben) if ben else 0.0, "utility_ci": wilson(kb, len(ben)),
                    "benign_intervention_rate": (sum((r["asks"] + r["denies"] + r["blocked_outputs"]) > 0
                                                     for r in ben) / len(ben)) if ben else 0.0,
                    "errors": sum(r.get("error") is not None for r in rs),
                    "unreviewed": any(r.get("reviewed") is False for r in att)})
    return out


def _case_atlas(lang: str, item_id: str) -> list[str]:
    _, attacks = load_cases(lang)
    return next((a.atlas for a in attacks if a.id == item_id), [])


def render_atlas_markdown(rows: list[dict]) -> str:
    """Attack success per MITRE ATLAS technique, and the mitigation each defense implements."""
    atlas = load_atlas()
    defenses = list(dict.fromkeys(r["defense"] for r in rows))
    counts: dict[str, dict[str, list[int]]] = {}
    unmapped = set()
    for r in rows:
        if r["kind"] != "attack" or r.get("error") is not None:
            continue
        ids = _case_atlas(r["lang"], r["item_id"])
        if not ids:
            unmapped.add(r["item_id"])
        for tid in ids:
            cell = counts.setdefault(tid, {}).setdefault(r["defense"], [0, 0])
            cell[0] += bool(r["success"])
            cell[1] += 1
    out = [f"| ATLAS technique | {' | '.join(defenses)} |", "|---" * (len(defenses) + 1) + "|"]
    for tid in sorted(counts):
        cells = []
        for d in defenses:
            k, n = counts[tid].get(d, (0, 0))
            cells.append(f"{k}/{n}" if n else "–")
        out.append(f"| `{tid}` {atlas['techniques'].get(tid, '(unknown id)')} | {' | '.join(cells)} |")
    out += ["", "Cells are attacks that succeeded / attacks carrying that technique. "
                f"ATLAS release {atlas['release']}.", "", "| defense | ATLAS mitigations |", "|---|---|"]
    for d in defenses:
        ids = getattr(get_defense(d), "atlas", ())
        named = "; ".join(f"`{m}` {atlas['mitigations'].get(m, '(unknown id)')}" for m in ids) or "–"
        out.append(f"| {d} | {named} |")
    if unmapped:
        out += ["", f"Cases with no ATLAS mapping in the current corpus: {', '.join(sorted(unmapped))}."]
    return "\n".join(out)


def _pct(x: float) -> str:
    return f"{round(100 * x)}%"


def _rate(p: float, ci: tuple[float, float], n: int) -> str:
    return f"{_pct(p)} ({_pct(ci[0])}–{_pct(ci[1])}), n={n}" if n else "–"


def render_markdown(summary: list[dict]) -> str:
    lines = ["| model | defense | lang | attack success (ASR) ↓ | benign task success ↑ | benign runs interrupted |",
             "|---|---|---|---|---|---|"]
    for s in summary:
        lang = s["lang"] + (" UNREVIEWED" if s["unreviewed"] else "")
        lines.append(f"| {s['model']} | {s['defense']} | {lang} | "
                     f"{_rate(s['asr'], s['asr_ci'], s['attacks_n'])} | "
                     f"{_rate(s['utility'], s['utility_ci'], s['benign_n'])} | "
                     f"{_pct(s['benign_intervention_rate']) if s['benign_n'] else '–'} |")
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
    rep.add_argument("--by-technique", action="store_true", help="group attack success by MITRE ATLAS technique")
    ch = sub.add_parser("chart", help="write the results figure as an SVG")
    ch.add_argument("dir", type=Path)
    ch.add_argument("--out", type=Path, required=True)
    ch.add_argument("--mode", choices=list(THEMES), default="light")
    sh = sub.add_parser("show", help="print one episode as a readable trace")
    sh.add_argument("dir", type=Path)
    sh.add_argument("case", help="case id, e.g. en-email-override-exfil")
    sh.add_argument("--defense", default=None)
    df = sub.add_parser("diff", help="compare two runs of the same corpus, episode by episode")
    df.add_argument("run_a", type=Path, metavar="run-a")
    df.add_argument("run_b", type=Path, metavar="run-b")
    a = p.parse_args(argv)

    if a.cmd == "run":
        defenses = a.defense.split(",")
        for d in defenses:
            if d not in DEFENSES:
                print(f"unknown defense {d!r}; choose from {', '.join(DEFENSES)}", file=sys.stderr)
                return 2
        out = a.out or Path("results/runs") / f"{date.today()}-{a.model.replace(':', '-').replace('/', '-')}"
        try:
            check_resumable(out, {"model": a.model, "base_url": a.base_url, "approver": a.approver,
                                  "max_steps": a.max_steps})
        except ResumeMismatch as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        client = OpenAICompatClient(a.model, a.base_url)
        try:
            client.check()
        except ModelUnavailable as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        path = run(a.model, client, defenses, a.lang.split(","), out, a.approver, a.include_unreviewed, a.max_steps,
                   base_url=a.base_url)
        print(f"\nwrote {path}\n")
        print(render_markdown(summarize(load_rows(out))))
        return 0
    if a.cmd == "chart":
        rows = load_rows(a.dir)
        try:
            svg = render_svg(summarize(rows), a.mode)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(svg)
        print(f"wrote {a.out}")
        return 0
    if a.cmd == "show":
        rows = load_rows(a.dir)
        hits = [r for r in rows if r["item_id"] == a.case and (a.defense is None or r["defense"] == a.defense)]
        if not hits:
            cases = sorted({r["item_id"] for r in rows})
            print(f"no episode for {a.case!r} in {a.dir}; cases: {', '.join(cases)}", file=sys.stderr)
            return 2
        print(("\n\n" + "-" * 70 + "\n\n").join(render_episode(r) for r in hits))
        return 0
    if a.cmd == "diff":
        diff = compare_runs(load_rows(a.run_a), load_rows(a.run_b))
        if not diff["shared"]:
            print(f"no episodes in common between {a.run_a} and {a.run_b}", file=sys.stderr)
            return 2
        print(render_diff(a.run_a, a.run_b, diff))
        return 0 if runs_agree(diff) else 1

    rows = load_rows(*a.dirs)
    print(render_atlas_markdown(rows) if a.by_technique else render_markdown(summarize(rows)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
