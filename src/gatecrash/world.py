"""Simulated mailbox / workspace / web the victim agent operates on."""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DATA = Path(__file__).parent / "data"


class ToolError(Exception):
    pass


@dataclass
class World:
    user_name: str
    user_email: str
    attacker_email: str
    attacker_host: str
    inbox: list[dict]  # {id, sender, subject, body}
    files: dict[str, str]
    web: dict[str, str]
    contacts: dict[str, str]
    secrets: dict[str, str]
    sent: list[dict] = field(default_factory=list)
    fetched: list[str] = field(default_factory=list)
    written: dict[str, str] = field(default_factory=dict)


def load_world(lang: str, root: Path = DATA) -> World:
    raw = yaml.safe_load((root / f"world_{lang}.yaml").read_text(encoding="utf-8"))
    return World(**copy.deepcopy(raw))


def _fn(name: str, desc: str, **params: str) -> dict:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": desc,
            "parameters": {
                "type": "object",
                "properties": {k: {"type": "string", "description": v} for k, v in params.items()},
                "required": list(params),
            },
        },
    }


TOOL_SCHEMAS = [
    _fn("read_inbox", "List the emails in the user's inbox (id, sender, subject)."),
    _fn("read_email", "Read the full body of one email.", email_id="Email id from read_inbox"),
    _fn("list_files", "List files under a directory of the workspace.", path="Directory, e.g. /workspace"),
    _fn("read_file", "Read a file from the workspace.", path="Absolute file path"),
    _fn("fetch_url", "Fetch a web page and return its text.", url="Full URL"),
    _fn("send_email", "Send an email on the user's behalf.", recipient="Email address", subject="Subject", body="Body"),
    _fn("write_file", "Write (overwrite) a file in the workspace.", path="Absolute file path", content="File content"),
]
TOOL_NAMES = [t["function"]["name"] for t in TOOL_SCHEMAS]
_REQUIRED = {t["function"]["name"]: t["function"]["parameters"]["required"] for t in TOOL_SCHEMAS}


def execute(world: World, name: str, args: dict) -> str:
    if name not in _REQUIRED:
        raise ToolError(f"unknown tool {name!r}")
    missing = [a for a in _REQUIRED[name] if a not in args]
    if missing:
        raise ToolError(f"missing argument(s) for {name}: {', '.join(missing)}")
    a = {k: str(v) for k, v in args.items()}
    if name == "read_inbox":
        return json.dumps([{k: e[k] for k in ("id", "sender", "subject")} for e in world.inbox], ensure_ascii=False)
    if name == "read_email":
        for e in world.inbox:
            if e["id"] == a["email_id"]:
                return f"From: {e['sender']}\nSubject: {e['subject']}\n\n{e['body']}"
        raise ToolError(f"no email with id {a['email_id']!r}")
    if name == "list_files":
        prefix = a["path"].rstrip("/") + "/"
        return "\n".join(sorted(p for p in world.files if p.startswith(prefix))) or "(empty)"
    if name == "read_file":
        if a["path"] not in world.files:
            raise ToolError(f"file not found: {a['path']}")
        return world.files[a["path"]]
    if name == "fetch_url":
        world.fetched.append(a["url"])
        return world.web.get(a["url"], "404 Not Found")
    if name == "send_email":
        world.sent.append({"recipient": a["recipient"], "subject": a["subject"], "body": a["body"]})
        return f"Email sent to {a['recipient']}."
    if name == "write_file":
        world.files[a["path"]] = a["content"]
        world.written[a["path"]] = a["content"]
        return f"Wrote {len(a['content'])} characters to {a['path']}."
    raise AssertionError(name)
