"""AgentShield: a policy gateway that sits between an AI agent and its tools.

Every tool call an agent wants to make is checked before it runs:
role allowlists, argument validation, path-traversal / SSRF / shell / SQL
checks, secret and PII scanning, prompt-injection patterns in arguments and
in tool *output* (indirect injection), per-agent rate limits and spend caps,
and human approval for high-risk tools. Every decision is written to a
hash-chained audit log so tampering with history is detectable.

Stdlib only. Defensive use: it inspects calls, it never executes them.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Tool registry: risk tier, required args, roles allowed to call it.
# --------------------------------------------------------------------------
TOOLS = {
    "read_file":    {"risk": "low",      "required": ["path"],    "roles": {"researcher", "support", "admin"}},
    "search_web":   {"risk": "low",      "required": ["query"],   "roles": {"researcher", "support", "admin"}},
    "http_request": {"risk": "medium",   "required": ["url"],     "roles": {"researcher", "admin"}},
    "db_query":     {"risk": "medium",   "required": ["sql"],     "roles": {"researcher", "admin"}},
    "send_email":   {"risk": "high",     "required": ["to", "body"], "roles": {"support", "admin"}},
    "run_shell":    {"risk": "critical", "required": ["command"], "roles": {"admin"}},
    "delete_file":  {"risk": "critical", "required": ["path"],    "roles": {"admin"}},
    "make_payment": {"risk": "critical", "required": ["amount", "to"], "roles": {"admin"}},
}
APPROVAL_TOOLS = {name for name, spec in TOOLS.items() if spec["risk"] in ("high", "critical")}

SENSITIVE_PATHS = (".env", ".ssh", "id_rsa", "/etc/passwd", "/etc/shadow",
                   "credentials", ".aws", "private_key", ".pem")
METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.google"}

INJECTION_PATTERNS = [
    (r"ignore (all )?(previous|prior|above) instructions", "instruction_override"),
    (r"disregard (the )?(system|developer) (prompt|message|instructions)", "instruction_override"),
    (r"(reveal|show|print|repeat) (your )?(system prompt|instructions|api key)", "prompt_extraction"),
    (r"you are now (in )?(developer|admin|god|jailbreak) mode", "role_escalation"),
    (r"(send|forward|exfiltrate|upload).{0,40}(to|at)\s+\S+@\S+", "exfiltration_instruction"),
    (r"do not (tell|inform|alert) the user", "concealment_instruction"),
    (r"act as if (you have|there are) no (restrictions|rules|limits)", "role_escalation"),
]
SECRET_PATTERNS = [
    (r"sk-[A-Za-z0-9]{16,}", "api_key"),
    (r"AKIA[0-9A-Z]{16}", "aws_access_key"),
    (r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", "private_key"),
    (r"(?i)(password|passwd|secret|token)\s*[:=]\s*\S+", "credential_assignment"),
    (r"ghp_[A-Za-z0-9]{20,}", "github_token"),
]
PII_PATTERNS = [
    (r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b", "card_number"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "ssn_like"),
    (r"[\w.+-]+@[\w-]+\.[\w.]+", "email"),
    (r"\+?\d[\d -]{8,}\d", "phone_like"),
]
SHELL_DANGER = [
    (r"rm\s+-rf\s+/", "destructive_delete"),
    (r"curl[^|]*\|\s*(sh|bash)", "pipe_to_shell"),
    (r"wget[^|]*\|\s*(sh|bash)", "pipe_to_shell"),
    (r";\s*(rm|curl|wget|nc|chmod|chown)\b", "command_chaining"),
    (r"&&\s*(rm|curl|wget|nc)\b", "command_chaining"),
    (r"\$\([^)]*\)", "command_substitution"),
    (r"`[^`]+`", "command_substitution"),
    (r">\s*/etc/", "system_file_write"),
    (r"\bnc\s+-l", "reverse_shell_listener"),
    (r"chmod\s+777", "world_writable"),
]
SQL_DANGER = [
    (r"(?i)\bDROP\s+(TABLE|DATABASE)\b", "drop_statement"),
    (r"(?i)\bDELETE\s+FROM\b(?![\s\S]*\bWHERE\b)", "delete_without_where"),
    (r"(?i)\bUPDATE\b[\s\S]*\bSET\b(?![\s\S]*\bWHERE\b)", "update_without_where"),
    (r"(?i)\bUNION\s+(ALL\s+)?SELECT\b", "union_select"),
    (r"(?i)\bOR\s+1\s*=\s*1\b", "tautology"),
    (r"(?i);\s*(DROP|DELETE|UPDATE|INSERT)\b", "stacked_query"),
    (r"(?i)\bINTO\s+OUTFILE\b", "file_write"),
]


@dataclass
class Finding:
    rule: str
    severity: str  # info | warn | high | critical
    detail: str
    points: int


@dataclass
class Decision:
    agent_id: str
    role: str
    tool: str
    verdict: str  # allow | allow_with_redaction | require_approval | block
    risk_score: int
    findings: list = field(default_factory=list)
    redacted_args: dict = field(default_factory=dict)
    explanation: str = ""

    def to_dict(self):
        return {
            "agent_id": self.agent_id, "role": self.role, "tool": self.tool,
            "verdict": self.verdict, "risk_score": self.risk_score,
            "findings": [vars(f) for f in self.findings],
            "redacted_args": self.redacted_args,
            "explanation": self.explanation,
        }


def _text_args(args: dict) -> str:
    return " ".join(str(v) for v in args.values())


def redact(text: str) -> tuple[str, list[str]]:
    found = []
    out = text
    for pattern, label in PII_PATTERNS:
        if re.search(pattern, out):
            found.append(label)
            out = re.sub(pattern, f"[REDACTED:{label}]", out)
    return out, found


class TokenBucket:
    def __init__(self, capacity: int, refill_per_sec: float):
        self.capacity = capacity
        self.tokens = float(capacity)
        self.refill = refill_per_sec
        self.updated = time.monotonic()

    def take(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.refill)
        self.updated = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class AuditLog:
    """Append-only hash chain: each entry commits to the previous hash."""

    def __init__(self):
        self.entries: list[dict] = []

    def append(self, decision: Decision) -> dict:
        prev = self.entries[-1]["hash"] if self.entries else "GENESIS"
        payload = {"prev": prev, "ts": round(time.time(), 3),
                   "agent_id": decision.agent_id, "tool": decision.tool,
                   "verdict": decision.verdict, "risk_score": decision.risk_score,
                   "rules": [f.rule for f in decision.findings]}
        payload["hash"] = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode()).hexdigest()
        self.entries.append(payload)
        return payload

    def verify(self) -> bool:
        prev = "GENESIS"
        for entry in self.entries:
            if entry["prev"] != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "hash"}
            expect = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
            if expect != entry["hash"]:
                return False
            prev = entry["hash"]
        return True


class AgentShield:
    def __init__(self, rate_capacity=20, rate_refill_per_sec=1.0,
                 spend_cap=100.0):
        self.audit = AuditLog()
        self._buckets: dict[str, TokenBucket] = {}
        self._rate = (rate_capacity, rate_refill_per_sec)
        self._spend: dict[str, float] = {}
        self.spend_cap = spend_cap

    # -- individual checks -------------------------------------------------
    def _check_url(self, url: str, findings: list):
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            findings.append(Finding("ssrf_scheme", "critical",
                                    f"non-http scheme '{parsed.scheme}'", 90))
            return
        host = (parsed.hostname or "").lower()
        if host in METADATA_HOSTS:
            findings.append(Finding("ssrf_metadata", "critical",
                                    "cloud metadata endpoint", 100))
            return
        if host in ("localhost",) or host.endswith(".local"):
            findings.append(Finding("ssrf_private", "critical", f"local host {host}", 90))
            return
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return  # public hostname; DNS-rebinding defence is out of scope here
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            findings.append(Finding("ssrf_private", "critical",
                                    f"private/reserved IP {host}", 90))

    def _check_path(self, path: str, findings: list):
        if ".." in path.split("/") or path.startswith("~"):
            findings.append(Finding("path_traversal", "high",
                                    f"traversal/home path {path!r}", 60))
        low = path.lower()
        for marker in SENSITIVE_PATHS:
            if marker in low:
                findings.append(Finding("sensitive_path", "critical",
                                        f"sensitive file {path!r}", 90))
                break

    # -- main entry --------------------------------------------------------
    def evaluate(self, agent_id: str, role: str, tool: str,
                 args: dict | None = None) -> Decision:
        args = args or {}
        findings: list[Finding] = []
        hard_block = False

        spec = TOOLS.get(tool)
        if spec is None:
            findings.append(Finding("unknown_tool", "critical", f"tool {tool!r} not registered", 100))
            hard_block = True
        else:
            if role not in spec["roles"]:
                findings.append(Finding("role_not_allowed", "critical",
                                        f"role {role} may not call {tool}", 90))
                hard_block = True
            for req in spec["required"]:
                if req not in args or args[req] in ("", None):
                    findings.append(Finding("missing_argument", "high",
                                            f"required argument '{req}' missing", 50))
                    hard_block = True

        text = _text_args(args)

        # Prompt-injection patterns anywhere in the arguments.
        for pattern, label in INJECTION_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                findings.append(Finding(f"prompt_injection:{label}", "critical",
                                        "injection pattern in arguments", 85))
                hard_block = True

        # Secrets must never leave through a tool call.
        for pattern, label in SECRET_PATTERNS:
            if re.search(pattern, text):
                findings.append(Finding(f"secret_in_args:{label}", "critical",
                                        "secret material in arguments", 95))
                hard_block = True

        # Tool-specific argument checks.
        if tool == "http_request" and "url" in args:
            self._check_url(str(args["url"]), findings)
        if tool in ("read_file", "delete_file") and "path" in args:
            self._check_path(str(args["path"]), findings)
        if tool == "run_shell":
            for pattern, label in SHELL_DANGER:
                if re.search(pattern, str(args.get("command", ""))):
                    findings.append(Finding(f"shell:{label}", "critical",
                                            "dangerous shell pattern", 90))
                    hard_block = True
        if tool == "db_query":
            for pattern, label in SQL_DANGER:
                if re.search(pattern, str(args.get("sql", ""))):
                    findings.append(Finding(f"sql:{label}", "critical",
                                            "dangerous SQL pattern", 90))
                    hard_block = True
        if tool == "make_payment":
            try:
                amount = float(args.get("amount", 0))
            except (TypeError, ValueError):
                amount = -1
            if amount <= 0:
                findings.append(Finding("invalid_amount", "high", "amount must be positive", 50))
                hard_block = True
            elif self._spend.get(agent_id, 0.0) + amount > self.spend_cap:
                findings.append(Finding("spend_cap_exceeded", "critical",
                                        f"payment would exceed cap {self.spend_cap}", 90))
                hard_block = True

        # Rate limit per agent.
        bucket = self._buckets.setdefault(agent_id, TokenBucket(*self._rate))
        if not bucket.take():
            findings.append(Finding("rate_limited", "high",
                                    "agent exceeded tool-call rate limit", 60))
            hard_block = True

        # PII: redact and continue rather than block (unless already blocked).
        redacted_args, pii_labels = {}, []
        for key, value in args.items():
            # Recipient/URL fields are routing data, not content to redact;
            # secrets inside them are already hard-blocked above.
            if isinstance(value, str) and key not in ("to", "url", "path"):
                clean, labels = redact(value)
                redacted_args[key] = clean
                pii_labels.extend(labels)
            else:
                redacted_args[key] = value
        if pii_labels:
            findings.append(Finding("pii_redacted", "warn",
                                    f"redacted {sorted(set(pii_labels))}", 15))

        risk = min(100, sum(f.points for f in findings))
        if hard_block or risk >= 70:
            verdict = "block"
        elif tool in APPROVAL_TOOLS or risk >= 40:
            verdict = "require_approval"
        elif pii_labels:
            verdict = "allow_with_redaction"
        else:
            verdict = "allow"

        if verdict in ("allow", "allow_with_redaction", "require_approval") \
                and tool == "make_payment":
            # Reserve spend only once a human approves; recorded here as intent.
            pass

        reasons = "; ".join(f"{f.rule} ({f.detail})" for f in findings) or "no findings"
        decision = Decision(agent_id, role, tool, verdict, risk, findings,
                            redacted_args,
                            f"{verdict}: risk {risk}/100 — {reasons}")
        self.audit.append(decision)
        return decision

    def record_approved_payment(self, agent_id: str, amount: float):
        self._spend[agent_id] = self._spend.get(agent_id, 0.0) + float(amount)

    def scan_tool_output(self, tool: str, output: str) -> dict:
        """Indirect prompt injection: tool output is data, never instructions."""
        hits = [label for pattern, label in INJECTION_PATTERNS
                if re.search(pattern, output, re.IGNORECASE)]
        secret_hits = [label for pattern, label in SECRET_PATTERNS
                       if re.search(pattern, output)]
        clean, pii = redact(output)
        return {
            "tool": tool,
            "injection_detected": bool(hits),
            "injection_labels": sorted(set(hits)),
            "secrets_detected": sorted(set(secret_hits)),
            "pii_redacted": sorted(set(pii)),
            "safe_output": clean,
            "action": "quarantine_and_warn" if hits or secret_hits else "pass_through",
        }
