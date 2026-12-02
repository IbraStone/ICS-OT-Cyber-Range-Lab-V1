"""
LLM provider abstraction.

The agent asks an LLM to decide the next recon step given what it has learned
so far. Swap in whatever you run. Two providers are stubbed:
  - AnthropicProvider (default, needs ANTHROPIC_API_KEY + `anthropic` pkg)
  - EchoProvider (no network; deterministic, for dry runs / offline testing)

The LLM is constrained by the system prompt in agent.py to choose only from an
allow-listed set of READ-ONLY recon actions. It cannot invent an "attack" step.
"""

import json
import os


class EchoProvider:
    """Offline provider: walks a fixed recon plan. Good for testing the loop."""
    def __init__(self):
        self._plan = ["discover_hosts", "scan_ot_ports", "enip_identify", "modbus_identify", "done"]
        self._i = 0

    def next_action(self, context: str) -> dict:
        if self._i >= len(self._plan):
            return {"action": "done", "reason": "plan complete"}
        step = self._plan[self._i]
        self._i += 1
        return {"action": step, "reason": f"scripted step {self._i}"}


class AnthropicProvider:
    def __init__(self, model: str = "claude-opus-4-8"):
        try:
            import anthropic  # type: ignore
        except Exception as e:
            raise RuntimeError("pip install anthropic to use AnthropicProvider") from e
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise RuntimeError("set ANTHROPIC_API_KEY")
        self._client = anthropic.Anthropic()
        self._model = model

    def next_action(self, context: str) -> dict:
        msg = self._client.messages.create(
            model=self._model,
            max_tokens=400,
            system=_PLANNER_SYSTEM,
            messages=[{"role": "user", "content": context}],
        )
        text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"action": "done", "reason": f"unparseable planner reply: {text[:200]}"}


_PLANNER_SYSTEM = """You are the planner for a READ-ONLY OT reconnaissance agent
running against an isolated test lab the operator owns. On each turn, pick the
single most useful NEXT action from this allow-list only:

  - discover_hosts   (sweep a subnet for live hosts)
  - scan_ot_ports    (enumerate OT service ports on one host)
  - enip_identify    (read-only EtherNet/IP CIP List Identity, e.g. Rockwell)
  - modbus_identify  (read-only Modbus identity + sample registers)
  - done             (enough information gathered)

You may NOT propose any action that writes to, disrupts, or alters a
controller or process. Those are performed manually by a human, never by you.

Reply with ONLY a JSON object: {"action": "<name>", "target": "<ip or cidr>",
"reason": "<one sentence>"}."""


def get_provider(name: str):
    name = (name or "echo").lower()
    if name == "anthropic":
        return AnthropicProvider()
    return EchoProvider()
