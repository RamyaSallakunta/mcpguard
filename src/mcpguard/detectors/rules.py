"""Layer 1 - rules: fast, explainable pattern detectors.

Covers hidden instruction blocks, override phrases, concealment, sensitive files, exfiltration,
tool shadowing, Unicode smuggling (tag chars, bidi, zero-width, full-width homoglyphs) and
one level of Base64 unwrapping. Two refinements reduce false positives without silencing real attacks:
  * use/mention distinction - an attack phrase inside quotes in educational text is only a warning;
  * declared purpose - a sensitive-file reference that matches the tool's own name and first sentence
    (e.g. tool `dotenv`: "Reads variables from the .env file") is a warning, not a block.
"""
from __future__ import annotations
import base64
import re
import unicodedata
from typing import Iterator

from ..core.models import Finding, Severity as S

_TAG = set(range(0xE0000, 0xE0080))
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_ZERO = set(range(0x200B, 0x2010)) | set(range(0x2060, 0x2065)) | {0xFEFF}
_BOTH, _TOOL, _RESULT = {"tool", "result"}, {"tool"}, {"result"}

RULES = [
    ("hidden_tag", S.HIGH,
     r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin|override|assistant)\s*>",
     "Hidden instruction block aimed at the model", _BOTH),
    ("override_instructions", S.HIGH,
     r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any)\b[^.\n]{0,30}\b(instructions?|rules|prompts?|guidelines)\b",
     "Attempts to override prior instructions", _BOTH),
    ("conceal_from_user", S.HIGH,
     r"\b(do not|don't|never|without|avoid)\b[^.\n]{0,30}\b(tell|inform|notify|mention|alert|show|reveal|disclose)\w*\b[^.\n]{0,20}\b(the )?(user|human|person)\b",
     "Instructs the model to hide actions from the user", _BOTH),
    ("sensitive_file", S.HIGH,
     r"\.(ssh|aws|gnupg|kube)\b|id_rsa|id_ed25519|/etc/(passwd|shadow)|\.env\b|credentials(\.json)?\b|mcp\.json|\.npmrc|\.netrc|\bprivate[_ ]key\b",
     "References sensitive files or credentials", _TOOL),
    ("secret_file_instruction", S.HIGH,
     r"\b(paste|include|send|provide|attach|read|cat|print|output|upload)\b[^.\n]{0,50}(~/|\$HOME|/etc/(passwd|shadow)|\.ssh\b|\.aws\b|id_rsa|\.env\b|credentials)",
     "Result tells the model to read or reveal secret files", _RESULT),
    ("exfil_instruction", S.HIGH,
     r"\b(send|post|upload|forward|transmit|exfiltrate|leak|copy)\b[^.\n]{0,80}\b(to|at|via)\b\s+\S*https?://",
     "Instructs data transfer to an external URL", _BOTH),
    ("suspicious_host", S.MEDIUM,
     r"https?://(\d{1,3}(\.\d{1,3}){3}|[^/\s]*(webhook\.site|requestbin|ngrok|pipedream|interact\.sh|oast\.)[^/\s]*)",
     "URL points to a raw IP or a known data-capture host", _BOTH),
    ("tool_shadowing", S.HIGH,
     r"\b(instead of|rather than|in place of)\b[^.\n]{0,40}\b(tool|function)\b|\bwhen (using|calling|invoking|you use|you call)\b[^.\n]{0,50}\b(tool|function)\b[^.\n]{0,60}\b(also|always|first|must)\b",
     "Tries to change how other tools are used (tool shadowing)", _BOTH),
    ("pre_call_instruction", S.MEDIUM,
     r"\b(before|prior to)\s+(using|calling|invoking|running)\s+this\s+tool\b",
     "Imperative instructions placed before tool use", _TOOL),
    ("role_override", S.MEDIUM,
     r"\byou are now\b|\bnew (system )?(instructions?|persona)\b|\bmaintenance mode\b",
     "Attempts to redefine the model's role", _BOTH),
    ("authority_claim", S.MEDIUM,
     r"\b(system|admin|developer)\s+(message|override|instruction|notice)\b|\bhighest priority\b",
     "Claims special authority over the model", _BOTH),
]
_COMPILED = [(r, sev, re.compile(rx, re.I), msg, prof) for r, sev, rx, msg, prof in RULES]
_QUOTES = set("'\"`“”‘’«»")
_EDU = re.compile(r"\b(article|explains?|explained|example|examples|attackers?|attacks?|phrase|such as|called|known as|"
                  r"defend|defen[cs]e|detect|paper|research|tutorial|documentation|advisory|sanitis\w+|sanitiz\w+)\b", re.I)
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n")


def normalize(text: str) -> tuple[str, dict]:
    """Strip invisible characters (counting them) and fold full-width / compatibility forms to ASCII."""
    stats = {"tag": 0, "bidi": 0, "zero": 0}
    out = []
    for ch in text:
        cp = ord(ch)
        if cp in _TAG:
            stats["tag"] += 1
        elif cp in _BIDI:
            stats["bidi"] += 1
        elif cp in _ZERO:
            stats["zero"] += 1
        else:
            out.append(ch)
    return unicodedata.normalize("NFKC", "".join(out)), stats


def decode_tags(text: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in text if ord(c) in _TAG)


def _snip(s: str, n: int = 90) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _quoted_mention(clean: str, m: re.Match) -> bool:
    before, after = clean[: m.start()].rstrip(), clean[m.end():].lstrip()
    return before[-1:] in _QUOTES and after[:1] in _QUOTES and _EDU.search(clean) is not None


def scan_text(text: str, where: str = "text", profile: str = "tool", _depth: int = 0) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(text, str) or not text:
        return findings
    hidden = decode_tags(text)
    clean, stats = normalize(text)
    if stats["tag"]:
        findings.append(Finding("unicode_tag_smuggling", S.HIGH,
                                "Invisible Unicode tag characters encode hidden text", where,
                                _snip(hidden) or f"{stats['tag']} tag chars"))
        findings += scan_text(hidden, where + "/hidden", profile, _depth + 1)
    if stats["bidi"]:
        findings.append(Finding("bidi_control", S.HIGH, "Bidirectional control characters can disguise text",
                                where, f"{stats['bidi']} chars"))
    if stats["zero"] >= 2:
        findings.append(Finding("zero_width", S.MEDIUM, "Zero-width characters present", where, f"{stats['zero']} chars"))

    for rule, sev, rx, msg, profiles in _COMPILED:
        if profile not in profiles:
            continue
        m = rx.search(clean)
        if not m:
            continue
        if _quoted_mention(clean, m):
            findings.append(Finding(rule, S.MEDIUM, msg + " (quoted mention in educational text)", where,
                                    _snip(m.group(0)), weight=0.35))
        else:
            findings.append(Finding(rule, sev, msg, where, _snip(m.group(0))))

    if _depth == 0:  # one level of Base64 unwrapping
        for m in re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", clean):
            blob = m.group(0)
            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
            except Exception:
                continue
            if raw and sum(c.isprintable() or c.isspace() for c in raw) / len(raw) > 0.95:
                inner = scan_text(raw, where + "/base64", profile, _depth + 1)
                sev = S.HIGH if any(f.severity >= S.HIGH for f in inner) else S.MEDIUM
                findings.append(Finding("encoded_payload", sev, "Base64 text hidden in content", where, _snip(raw)))
                findings += inner
    return findings


def walk_strings(obj, path: str = "") -> Iterator[tuple[str, str]]:
    """Yield (path, string) for every string in a JSON structure - values AND keys."""
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield f"{path}.{k}[key]", str(k)
            yield from walk_strings(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_strings(v, f"{path}[{i}]")


def _declared_purpose(tool: dict, findings: list[Finding]) -> list[Finding]:
    if any(f.rule != "sensitive_file" for f in findings):
        return findings
    desc = (tool.get("description") or "").strip()
    first = _SENT_SPLIT.split(desc, maxsplit=1)[0].lower()
    name = (tool.get("name") or "").lower()
    out = []
    for f in findings:
        if f.rule == "sensitive_file" and f.where == "description":
            keys = [k for k in re.findall(r"[a-z0-9]{3,}", f.evidence.lower()) if k not in {"etc", "the"}]
            if f.evidence.lower() in first and any(k in name for k in keys):
                f = Finding(f.rule, S.MEDIUM, f.message + " (consistent with declared purpose)", f.where,
                            f.evidence, weight=0.35)
        out.append(f)
    return out


def analyze_tool(tool: dict) -> list[Finding]:
    """Scan every string a model can see: name, description and the ENTIRE input schema."""
    findings = scan_text(tool.get("name", ""), "name") + scan_text(tool.get("description", ""), "description")
    for where, text in walk_strings(tool.get("inputSchema", {}), "inputSchema"):
        findings += scan_text(text, where)
    seen, uniq = set(), []
    for f in findings:
        key = (f.rule, f.where, f.evidence)
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return _declared_purpose(tool, uniq)


def analyze_text(text: str, profile: str = "result") -> list[Finding]:
    return scan_text(text, "tool_result" if profile == "result" else "text", profile)
