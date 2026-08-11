from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List


class AccessControlError(PermissionError):
    """Raised when a publish or subscribe action violates the prototype policy."""


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def _mqtt_pattern_to_fnmatch(pattern: str) -> str:
    if pattern in ("#", "*"):
        return "*"

    parts = pattern.split("/")
    converted = []
    for part in parts:
        if part == "+":
            converted.append("*")
        elif part == "#":
            converted.append("*")
        else:
            converted.append(part)
    return "/".join(converted)


class AccessController:
    """Small JSON-backed role/topic authorization layer for the thesis prototype.

    Policy format:

    {
      "default_decision": "deny",
      "role_defaults": {
        "doctor": {"subscribe": ["hospital/patient/+/vitals"]}
      },
      "actors": {
        "device-001": {
          "role": "device",
          "publish": ["hospital/patient/p001/#"],
          "subscribe": []
        }
      }
    }

    Actor ids and topic rules support simple wildcards. MQTT-style + and # are
    accepted for topic policies and converted to fnmatch patterns.
    """

    def __init__(
        self,
        policy_path: str | Path | None = "config/access_policy.json",
        *,
        policy: Dict[str, Any] | None = None,
    ) -> None:
        self.policy_path = Path(policy_path) if policy_path else None
        if policy is not None:
            self.policy = policy
        elif self.policy_path and self.policy_path.exists():
            self.policy = json.loads(self.policy_path.read_text(encoding="utf-8"))
        else:
            self.policy = {"default_decision": "allow", "actors": {}, "role_defaults": {}}

        self.default_decision = str(self.policy.get("default_decision", "deny")).lower()
        self.actors: Dict[str, Dict[str, Any]] = dict(self.policy.get("actors", {}))
        self.role_defaults: Dict[str, Dict[str, Any]] = dict(self.policy.get("role_defaults", {}))

    def _matching_actor_specs(self, actor_id: str) -> Iterable[Dict[str, Any]]:
        for actor_pattern, spec in self.actors.items():
            if fnmatch.fnmatchcase(actor_id, actor_pattern):
                yield spec

    def _rules_for(self, actor_id: str, action: str) -> List[str]:
        rules: List[str] = []
        for spec in self._matching_actor_specs(actor_id):
            role = str(spec.get("role", ""))
            if role:
                rules.extend(_as_list(self.role_defaults.get(role, {}).get(action)))
            rules.extend(_as_list(spec.get(action)))

        if not rules and self.default_decision == "allow":
            return ["*"]
        return rules

    @staticmethod
    def _topic_matches(topic: str, pattern: str) -> bool:
        return fnmatch.fnmatchcase(topic, _mqtt_pattern_to_fnmatch(pattern))

    def can_publish(self, actor_id: str, topic: str) -> bool:
        return any(self._topic_matches(topic, rule) for rule in self._rules_for(actor_id, "publish"))

    def can_subscribe(self, actor_id: str, topic: str) -> bool:
        return any(self._topic_matches(topic, rule) for rule in self._rules_for(actor_id, "subscribe"))

    def assert_publish(self, actor_id: str, topic: str) -> None:
        if not self.can_publish(actor_id, topic):
            raise AccessControlError(f"publish denied: actor={actor_id} topic={topic}")

    def assert_subscribe(self, actor_id: str, topic: str) -> None:
        if not self.can_subscribe(actor_id, topic):
            raise AccessControlError(f"subscribe denied: actor={actor_id} topic={topic}")

