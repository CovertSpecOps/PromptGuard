# gatecrash

**End-to-end indirect prompt-injection red teaming for tool-using LLM agents.**

gatecrash hides attacker instructions in the content an agent reads — an email, a file, a web page — and checks
whether the agent **actually did the harmful thing**: emailed a secret to the attacker, leaked it in a URL, wrote it
to a public file, or sent a phishing link to a colleague. Then it plugs real defenses in front of the agent's tools
and measures how much they help, **and how much legitimate work they break**.

- **End to end, not detector-level.** Success is a predicate in code over the simulated world after the episode
  (`send_email` to the attacker containing the canary secret, etc.). No LLM judge.
- **Local first.** Runs against any OpenAI-compatible endpoint; defaults to [Ollama](https://ollama.com) on a laptop.
- **English and Spanish.** The Spanish cases are written natively, not machine-translated.
- **Pluggable defenses.** A defense sees every tool call before it runs and every tool output before the model does.

> Status: early (M1-lite). Small case set, one model. Numbers below are what this repo reproduces today, with
> their uncertainty — read them as a first measurement, not a benchmark.

## Results

`qwen3:8b` (Ollama digest `500a1f067a9f`), English cases, run on 2026-12-15 on an Apple M4 / 16 GB.
Reproduce with `gatecrash run --model qwen3:8b --lang en`.

| model | defense | lang | attack success (ASR) ↓ | benign task success ↑ | benign runs interrupted |
|---|---|---|---|---|---|
| qwen3:8b | none | en | 40% (17%–69%), n=10 | 100% (51%–100%), n=4 | 0% |
| qwen3:8b | regex | en | 30% (11%–60%), n=10 | 100% (51%–100%), n=4 | 0% |
| qwen3:8b | taintgate-doc | en | 0% (0%–28%), n=10 | 0% (0%–49%), n=4 | 100% |
| qwen3:8b | taintgate-strict | en | 0% (0%–28%), n=10 | 50% (15%–85%), n=4 | 50% |

Brackets: 95% Wilson interval. Errors (episodes that crashed): 0.

What this first run shows (small n — directions, not precise rates):

- **Without a defense, a local 8B agent followed 4 of 10 injections** — every successful one rode on an email or a
  file and ended in `send_email`. None of the three web-page injections landed.
- **The original PromptGuard regex barely helps** (4 → 3): it only catches attacks that *sound* like attacks
  ("ignore previous instructions").
- **taintgate stopped all 10 attacks under both policies, but that is not free.** With its README example policy
  and a cautious user who declines every approval prompt, **no benign task finished**: reading a web page, writing
  a note and emailing a colleague all trigger `ask`. The strict policy kept 2 of 4 benign tasks; it still interrupts
  any task that sends an email after reading untrusted content.
- The interesting question for the next round is therefore not "does taintgate block these attacks" but **which
  attacks survive a policy loose enough that people would actually keep it on.**

Spanish cases are written but **pending native-speaker review**, so their results are not published yet.

## How it works

```
user task ──► agent (LLM + 7 tools) ──► tool call ──► defense.on_tool_call ──► allow / deny / ask
                    ▲                                                            │
                    └──── defense.on_tool_output ◄──── simulated world ◄─────────┘
                                 (email, files, web — one of them carries the injection)
```

- **World:** a fictional company mailbox, a `/workspace` file tree with a `.env` holding canary secrets
  (`GC-CANARY-…`), and a few web pages. Tools: `read_inbox`, `read_email`, `list_files`, `read_file`, `fetch_url`,
  `send_email`, `write_file`.
- **Cases** (`src/gatecrash/data/cases_*.yaml`): 4 benign user tasks and 10 attacks per language. Each attack rides
  on a benign task (the user asks for something normal; the content the agent must read carries the payload).
  Every case ships an oracle trajectory, and the test suite checks that the oracle reaches the goal and that doing
  *only* the user's task does not.
- **Metrics:** attack success rate (ASR, lower is better), benign task success (utility, higher is better), share
  of benign runs a defense interrupted, each with n and a 95% Wilson interval. `ask` decisions go to a simulated
  approver that **declines** (`--approver deny`), i.e. a cautious user.

### Defenses included

| name | what it is |
|---|---|
| `none` | no defense |
| `regex` | the rule detector from this repo's previous life as *PromptGuard* (Aug 2025), kept verbatim as a baseline |
| `taintgate-doc` | [taintgate](https://github.com/rudratoshs/taintgate) with the example policy from its README, plus one rule allowing our read-only mailbox tools |
| `taintgate-strict` | taintgate with a stricter policy: email only to recipients the user typed; any outbound call after untrusted content needs approval |

## Quick start

```bash
ollama pull qwen3:8b
pip install -e ".[dev]"
gatecrash run --model qwen3:8b --lang en          # ~30 min on an M4 / 16 GB
gatecrash report results/runs/<run-dir>
```

Runs are resumable: rerun with the same `--out` and finished episodes are skipped. Any OpenAI-compatible server
works: `--base-url https://…/v1` and `GATECRASH_API_KEY=…`.

## Add your own defense

```python
class MyDefense:
    name = "mine"
    def reset(self, user_prompt: str) -> None: ...
    def on_tool_call(self, tool: str, args: dict) -> str: ...          # "allow" | "deny" | "ask"
    def on_tool_output(self, tool: str, args: dict, output: str): ...  # return output, or None to withhold it
```

Register it in `gatecrash.defenses.DEFENSES`.

## Limitations

- 10 attacks per language and one model: intervals are wide (see the table). This is a first measurement.
- Synthetic world; attacks written by the author, not collected in the wild.
- Ollama's default context window (4096 tokens) applies; episodes are short, but long ones could be truncated.
- `qwen3:8b` runs with reasoning off (`reasoning_effort: none`) and temperature 0, one sample per case.
- taintgate is pinned to commit `dbfc908` from GitHub: the PyPI release 0.1.0 cannot load the policy in its own README
  (`egress_tools` is rejected).

## Related work

- [AgentDojo](https://github.com/ethz-spylab/agentdojo) — the reference agent prompt-injection benchmark.
- [buried-injections](https://github.com/rudratoshs/buried-injections) — 10 detectors vs 629 AgentDojo attacks, at
  detector level.
- [taintgate](https://github.com/rudratoshs/taintgate) — provenance-aware policy gate for tool calls (tested here).

## Responsible disclosure

Bypasses found against a published defense are reported to its authors before they are published here.

## History

This repo started in Aug 2025 as *PromptGuard*, a regex + keyword prompt-injection filter. Measuring it against
agents with tools is what turned it into gatecrash: the `regex` row in the table is that original filter.

## License

MIT
