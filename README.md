# AgentShield — AI Agent Tool-Call Firewall

**Live demo:** https://codewithshreyasshetty.github.io/agentshield-tool-gateway/

An AI agent with tools can read files, query databases, send email, run shell
commands and make payments. One prompt injection — in a user message, a web
page, or a document the agent reads — can turn those tools against you.
AgentShield is the policy gateway that sits **between the agent and its
tools**: every tool call is inspected before it runs, and every decision is
written to a tamper-evident audit log.

```
agent ──► AgentShield.evaluate(role, tool, args) ──► allow / redact /
                                                     require_approval / block
tool output ──► AgentShield.scan_tool_output() ──► pass / quarantine
```

## What it checks

| Layer | Checks |
|---|---|
| Allowlist | Tool must be registered; role must be allowed to call it (`researcher` / `support` / `admin`); required arguments present |
| Path safety | `../` traversal, home paths, sensitive files (`.env`, `~/.ssh`, `id_rsa`, `/etc/passwd`, credentials, `.pem`) |
| SSRF | Non-HTTP schemes, `localhost`, private/loopback/link-local IPs, cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) |
| Shell | `rm -rf /`, `curl … \| sh`, command chaining/substitution, writes to `/etc/`, reverse-shell listeners, `chmod 777` |
| SQL | `DROP`, `DELETE`/`UPDATE` without `WHERE`, `UNION SELECT`, `OR 1=1`, stacked queries, `INTO OUTFILE` |
| Prompt injection | Instruction override, prompt extraction, role escalation, exfiltration and concealment instructions — in arguments **and in tool output** (indirect injection) |
| Secrets & PII | API keys / AWS keys / private keys / tokens in arguments are hard-blocked; card numbers, SSNs, emails and phone numbers in content are redacted |
| Limits | Per-agent token-bucket rate limit; per-agent payment spend cap; negative payments rejected |
| Human approval | High/critical tools (`send_email`, `run_shell`, `delete_file`, `make_payment`) never run without approval |
| Audit | Hash-chained append-only log — editing any past decision breaks verification |

Each decision returns a verdict, a 0–100 risk score, the exact rules that
fired, redacted arguments, and a plain-English explanation an operator (or an
interviewer) can follow.

## Measured results (real runs, not estimates)

Labelled evaluation set in `agentshield/evalset.py`: 20 benign + 30 attack
tool calls, including one deliberate hard case (a benign search query that
*discusses* injection attacks — the pattern matcher flags it, and that false
positive is kept in the set so the score stays honest).

```
TP 30 · FP 1 · TN 19 · FN 0
precision 0.9677 · recall 1.0000 · F1 0.9836 · accuracy 0.9800
33 unit tests, all passing
~47,000 decisions/second (5,000-call benchmark, demo.py)
audit chain: valid before tampering, invalid after editing one entry
```

## Run it

```bash
python3 demo.py                          # scripted agent session + eval + benchmark
python3 -m unittest discover -s tests    # 33 tests
```

No dependencies — Python 3.10+ standard library only. No secrets, no network
calls, synthetic data only. AgentShield inspects tool calls; it never
executes them.

## Use it in an agent loop

```python
from agentshield import AgentShield

shield = AgentShield(rate_capacity=20, spend_cap=100.0)

decision = shield.evaluate("agent-1", "researcher", "read_file",
                           {"path": "../../.env"})
if decision.verdict == "block":
    print(decision.explanation)   # block: risk 100/100 — path_traversal …

# Tool output is data, never instructions:
scan = shield.scan_tool_output("read_file", file_contents)
if scan["action"] == "quarantine_and_warn":
    ...  # do not feed raw output back to the model
```

## Design notes & limits

- **Defence in depth, not a silver bullet.** Pattern matching catches known
  attack shapes; pair it with least-privilege tool design, sandboxed
  execution, and human approval for irreversible actions.
- Public hostnames are not resolved, so DNS-rebinding defence belongs in the
  HTTP client (resolve, then re-check the IP before connecting).
- The spend cap counts *approved* payments (`record_approved_payment`), so a
  blocked or unapproved call cannot drain the budget.
- Recipient/URL/path fields are routing data and are not PII-redacted;
  secrets inside them are still hard-blocked.

## Stack

Python 3.12 (stdlib only) · `unittest` · GitHub Actions CI (3.10–3.12) ·
static dashboard on GitHub Pages with an in-browser checker mirroring the
core rules.
