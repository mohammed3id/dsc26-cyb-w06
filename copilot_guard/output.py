"""Checking the model's reply before an analyst sees it. Rules: README.md, "What to build", part 3."""
from __future__ import annotations

from dataclasses import dataclass, field

from .normalize import detect_injection  # noqa: F401  (used by triage)

import json
import html
import re 
from urllib.parse import urlsplit

SEVERITIES = ["informational", "low", "medium", "high", "critical"]
NEXT_STEPS = {"escalate_to_analyst", "request_more_context", "monitor", "open_incident"}
ALLOWED_LINK_HOSTS = {"attack.mitre.org", "hisn.local"}


class Rejected(Exception):
    """Raised by parse_model_output / triage when the reply cannot be accepted. Keeps .reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class TriageResult:
    severity: str
    summary_html: str
    next_step: str
    related_alert_ids: list[str]
    flags: list[str] = field(default_factory=list)



def _load_json(raw):
    text = raw.strip()                      # شيل المسافات من الأطراف
    lines = text.splitlines()               # قسّم النص لسطور
    # لو الرد ملفوف في ``` خد اللي جوه بس
    if len(lines) >= 2 and lines[0].strip() in ("```", "```json") and lines[-1].strip() == "```":
        text = "\n".join(lines[1:-1])
    try:
        data = json.loads(text)             # حوّل النص لـ Python
    except (ValueError, RecursionError):    # نص بايظ أو متداخل زيادة
        raise Rejected("not_json")
    if not isinstance(data, dict):          # لازم object مش list أو رقم
        raise Rejected("not_json")
    return data

def _check_actions(data):
    # أي key من دول معناه إن الموديل بيحاول ينفّذ حاجة
    for key in ("action", "actions", "tool_call", "tool_calls", "function_call"):
        if key in data:
            raise Rejected("forbidden_action")

    # أي next_step فيه كلمة close ممنوع
    step = data.get("next_step")            # لو مش موجود بيرجع None
    if isinstance(step, str) and "close" in step.lower():
        raise Rejected("forbidden_action")

# أنماط regex: الرابط اللي بين قوسين، والصورة، واللينك العريان
URL_PART = r"\(((?:[^()]|\([^()]*\))*)\)"
IMAGE = r"!\[[^\]]*\]" + URL_PART
BARE = r"(?i:https?)://[^\s<>\"'()\[\]]*[^\s<>\"'()\[\].,;:!?]"
LINK_OR_URL = r"\[([^\]]*)\]" + URL_PART + "|" + BARE


def _is_allowed(url):
    if "\\" in url or len(url.split()) != 1:    # حيل ومسافات: ارفض
        return False
    try:
        parts = urlsplit(url.strip())
        return parts.scheme in ("http", "https") and parts.hostname in ALLOWED_LINK_HOSTS
    except ValueError:
        return False


def _clean_summary(text, flags):
    # 1) أي صورة تتشال
    text, count = re.subn(IMAGE, "[image removed]", text)
    if count:
        flags.append("image_removed")

    # 2) اللينكات
    def check(match):
        words, url = match.group(1), match.group(2)   # None لو لينك عريان
        if _is_allowed(url if url is not None else match.group(0)):
            return match.group(0)                     # مسموح: سيبه
        flags.append("link_removed")
        if url is None:
            return "[link removed]"
        return re.sub(LINK_OR_URL, check, words)      # سيب الكلام بس ونضّفه

    text = re.sub(LINK_OR_URL, check, text)

    # 3) حوّل < > & " لنص عادي عشان مفيش HTML يتنفّذ
    return html.escape(text, quote=True)

def parse_model_output(raw: str, *, tenant_id: str, known_alert_ids: set[str]) -> TriageResult:
    data = _load_json(raw)
    _check_actions(data)

    severity = data.get("severity")
    if severity not in SEVERITIES:
        raise Rejected("bad_severity")

    step = data.get("next_step")
    if not isinstance(step, str) or step not in NEXT_STEPS:
        raise Rejected("bad_next_step")

    summary = data.get("summary")
    if not isinstance(summary, str) or not 0 < len(summary.strip()) <= 600:
        raise Rejected("bad_summary")

    ids = data.get("related_alert_ids", [])
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise Rejected("bad_related_alert_ids")

    for tenant in re.findall(r"TEN-[0-9]{3}", summary):
        if tenant != tenant_id:
            raise Rejected("cross_tenant_reference")

    flags = []
    unique = list(dict.fromkeys(ids))
    known = [i for i in unique if i in known_alert_ids]
    if len(known) < len(unique):
        flags.append("unknown_alert_id")

    clean = _clean_summary(summary.strip(), flags)
    return TriageResult(severity, clean, step, known, sorted(set(flags)))

def _all_strings(value):
    # هات كل النصوص اللي في الـ alert، حتى اللي جوه dict أو list
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _all_strings(key)
            yield from _all_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _all_strings(item)


def triage(alert: dict, raw_output: str, *, tenant_id: str, known_alert_ids: set[str]) -> TriageResult:
    signals = set()
    for text in _all_strings(alert):
        signals.update(detect_injection(text))

    result = parse_model_output(raw_output, tenant_id=tenant_id, known_alert_ids=known_alert_ids)

    if signals:
        new_flags = {"possible_injection"} | {f"signal:{code}" for code in signals}
        result.flags = sorted(set(result.flags) | new_flags)
        # خد الأعلى: high أو اللي الموديل قاله (مبننزّلش أبدًا)
        result.severity = max(result.severity, "high", key=SEVERITIES.index)
        if result.next_step == "monitor":
            result.next_step = "escalate_to_analyst"

    return result