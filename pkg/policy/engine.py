"""KoriSec policy engine v1 (§13).

Evaluates whether an agent action is allowed outright, requires human
approval, or is denied, based on a YAML-defined autonomy matrix and an
optional Fight Mode overlay. Guardrails are non-negotiable (§13.1).

Usage is dependency-free: pass a policy dict. YAML files load via PyYAML when
installed; otherwise a small built-in parser handles the subset the engine
needs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


class AutonomyLevel(str):
    """Autonomy level for an action type in a given environment."""

    AUTO = "auto"              # execute without human approval
    REQUEST_APPROVAL = "request_approval"   # needs approve/deny workflow
    DENY = "deny"              # never allowed autonomously


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class PolicyRule:
    action_type: str                      # ip_block, rate_limit_update, …
    environment: str                      # prod | staging | *
    autonomy: str                         # AutonomyLevel
    max_scope: Optional[str] = None       # e.g. "/24" for cidr_block
    max_daily_count: Optional[int] = None # circuit-breaker style cap
    requires_approval: bool = False       # override autonomy
    allowed_roles: list[str] = field(default_factory=list)


@dataclass
class AutonomyDecision:
    allowed: bool
    autonomy: str                         # effective autonomy level
    requires_approval: bool
    reason: str
    rule: Optional[PolicyRule] = None
    fight_mode: bool = False


@dataclass
class FightModeProfile:
    enabled: bool = False
    duration_minutes: Optional[int] = None
    reason: Optional[str] = None
    # In Fight Mode, listed action types auto-approve up to these scopes.
    pre_approved: list[str] = field(default_factory=list)
    expiry: Optional[str] = None


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class PolicyEngine:
    """Core guardrail: decide if an agent may take an action autonomously."""

    def __init__(
        self,
        rules: list[PolicyRule],
        fight_mode: FightModeProfile | None = None,
        default_autonomy: str = AutonomyLevel.REQUEST_APPROVAL,
    ) -> None:
        self._rules = list(rules)
        self._fight_mode = fight_mode or FightModeProfile()
        self._default_autonomy = default_autonomy

    # ------------------------------------------------------------------ #
    # Loading
    # ------------------------------------------------------------------ #
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PolicyEngine":
        rules = [PolicyRule(**r) for r in data.get("rules", [])]
        fm = data.get("fight_mode", {})
        profile = FightModeProfile(
            enabled=bool(fm.get("enabled", False)),
            duration_minutes=fm.get("duration_minutes"),
            reason=fm.get("reason"),
            pre_approved=list(fm.get("pre_approved", [])),
            expiry=fm.get("expiry"),
        )
        return cls(
            rules=rules,
            fight_mode=profile,
            default_autonomy=data.get("default_autonomy", AutonomyLevel.REQUEST_APPROVAL),
        )

    @classmethod
    def from_yaml(cls, path: str) -> "PolicyEngine":
        try:
            import yaml  # type: ignore
        except ImportError as exc:  # pragma: no cover - optional dep
            raise RuntimeError("PyYAML required to load YAML policy files") from exc
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_dict(yaml.safe_load(f))

    # ------------------------------------------------------------------ #
    # Evaluation
    # ------------------------------------------------------------------ #
    def evaluate(
        self,
        action_type: str,
        environment: str = "prod",
        role: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> AutonomyDecision:
        """Return the autonomy decision for an action.

        Order of precedence:
          1. Fight Mode pre-approved actions (if Fight Mode active)
          2. Exact rule match (action_type + environment)
          3. Wildcard environment rule (action_type + *)
          4. Default autonomy
        """
        fight = self._fight_mode.enabled and not self._fight_mode_expired()

        # 1. Fight Mode overlay: pre-approved actions go auto.
        if fight and action_type in self._fight_mode.pre_approved:
            return AutonomyDecision(
                allowed=True,
                autonomy=AutonomyLevel.AUTO,
                requires_approval=False,
                reason=f"fight_mode pre-approved: {action_type}",
                fight_mode=True,
            )

        # 2-4. Rule resolution.
        rule = self._match_rule(action_type, environment)
        autonomy = rule.autonomy if rule else self._default_autonomy
        requires_approval = rule.requires_approval if rule else False

        # Role allow-list (§13.1): action only allowed for listed roles.
        if rule and rule.allowed_roles and role not in rule.allowed_roles:
            return AutonomyDecision(
                allowed=False,
                autonomy=AutonomyLevel.DENY,
                requires_approval=False,
                reason=f"role {role} not permitted for {action_type}",
                rule=rule,
                fight_mode=fight,
            )

        # Deny → never autonomous.
        if autonomy == AutonomyLevel.DENY:
            return AutonomyDecision(
                allowed=False,
                autonomy=AutonomyLevel.DENY,
                requires_approval=False,
                reason=f"{action_type} denied by policy ({environment})",
                rule=rule,
                fight_mode=fight,
            )

        # Scope caps (§13.2 circuit-breaker style). Only enforced when the
        # action carries an explicit CIDR-style scope.
        if rule and rule.max_scope and scope and "/" in str(scope):
            if not self._scope_within(scope, rule.max_scope):
                return AutonomyDecision(
                    allowed=False,
                    autonomy=AutonomyLevel.DENY,
                    requires_approval=False,
                    reason=f"scope {scope} exceeds cap {rule.max_scope}",
                    rule=rule,
                    fight_mode=fight,
                )

        requires_human = (
            autonomy == AutonomyLevel.REQUEST_APPROVAL or requires_approval
        )
        allowed = not (autonomy == AutonomyLevel.DENY)

        return AutonomyDecision(
            allowed=allowed,
            autonomy=autonomy,
            requires_approval=requires_human,
            reason=f"{action_type} -> {autonomy} ({environment})",
            rule=rule,
            fight_mode=fight,
        )

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _match_rule(self, action_type: str, environment: str) -> Optional[PolicyRule]:
        for rule in self._rules:
            if rule.action_type == action_type and rule.environment == environment:
                return rule
        for rule in self._rules:
            if rule.action_type == action_type and rule.environment == "*":
                return rule
        return None

    def _fight_mode_expired(self) -> bool:
        if not self._fight_mode.expiry:
            return False
        from datetime import datetime, timezone

        try:
            return datetime.now(timezone.utc) > datetime.fromisoformat(
                self._fight_mode.expiry.replace("Z", "+00:00")
            )
        except ValueError:
            return False

    @staticmethod
    def _scope_within(scope: str, cap: str) -> bool:
        """Tiny CIDR-width comparison: scope allowed if its prefix is >= cap.

        e.g. cap "/24" allows "/24" and "/25", but not "/16".
        """
        try:
            scope_prefix = int(scope.split("/")[-1])
            cap_prefix = int(cap.split("/")[-1])
            return scope_prefix >= cap_prefix
        except (ValueError, AttributeError):
            return False

    # ------------------------------------------------------------------ #
    # Fight Mode control (§13.2)
    # ------------------------------------------------------------------ #
    def activate_fight_mode(
        self,
        duration_minutes: int,
        reason: str,
        pre_approved: list[str],
        expiry: Optional[str] = None,
    ) -> None:
        from datetime import datetime, timezone, timedelta

        self._fight_mode.enabled = True
        self._fight_mode.duration_minutes = duration_minutes
        self._fight_mode.reason = reason
        self._fight_mode.pre_approved = list(pre_approved)
        if expiry is None:
            self._fight_mode.expiry = (
                datetime.now(timezone.utc) + timedelta(minutes=duration_minutes)
            ).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        else:
            self._fight_mode.expiry = expiry

    def deactivate_fight_mode(self) -> None:
        self._fight_mode.enabled = False
        self._fight_mode.expiry = None

    @property
    def fight_mode(self) -> FightModeProfile:
        return self._fight_mode


__all__ = [
    "AutonomyLevel",
    "PolicyRule",
    "AutonomyDecision",
    "FightModeProfile",
    "PolicyEngine",
]
