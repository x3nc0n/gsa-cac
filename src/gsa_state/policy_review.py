"""A small decision-table oracle for fixtures, not a GSA traffic/matching emulator."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Action = Literal["allow", "block"]
DefaultAction = Literal["allow", "block", "continue"]


@dataclass(frozen=True)
class Rule:
    priority: int
    action: Action
    matches: bool
    enabled: bool = True


@dataclass(frozen=True)
class WebProfile:
    priority: int
    model: Literal["v1", "v2"]
    rules: tuple[Rule, ...]
    default: DefaultAction | None = None
    baseline: bool = False


def evaluate_web(profiles: list[WebProfile]) -> Action:
    ordered = sorted(profiles, key=lambda profile: profile.priority)
    for profile in ordered:
        if profile.model == "v2":
            if profile.default not in {"allow", "block", "continue"}:
                raise ValueError("V2 requires a default action")
            if profile.baseline and profile.default == "continue":
                raise ValueError("Baseline cannot Continue")
            match = next(
                (
                    rule.action
                    for rule in sorted(profile.rules, key=lambda rule: rule.priority)
                    if rule.matches and rule.enabled
                ),
                None,
            )
            decision = match or profile.default
            if decision == "block":
                return "block"
            if decision == "allow":
                break
    for profile in ordered:
        if profile.model == "v1":
            for rule in sorted(profile.rules, key=lambda rule: rule.priority):
                if rule.matches and rule.enabled:
                    return rule.action
    return "allow"


@dataclass(frozen=True)
class PrivateProfile:
    priority: int
    applicable: bool
    destinations: frozenset[str]


def acquired_private_destinations(profiles: list[PrivateProfile]) -> frozenset[str]:
    applicable = [profile for profile in profiles if profile.applicable]
    if not applicable:
        return frozenset()
    if len({profile.priority for profile in applicable}) != len(applicable):
        raise ValueError("ambiguous equal-priority profiles require operator review")
    return min(applicable, key=lambda profile: profile.priority).destinations


def acquisition_class(
    *, microsoft_destination: bool, microsoft_acquired: bool, internet_acquired: bool
) -> Literal["microsoft", "internet", "direct"]:
    if microsoft_destination:
        return "microsoft" if microsoft_acquired else "direct"
    return "internet" if internet_acquired else "direct"


def private_app_access(*, forwarded: bool, entitled: bool, conditional_access: bool) -> bool:
    return forwarded and entitled and conditional_access


def migration_findings(
    *,
    forwarding_model_switch: bool = False,
    web_model_switch: bool = False,
    v1_fqdn_destinations: bool = False,
    stacked_v1_profiles: bool = False,
) -> list[str]:
    findings = []
    if forwarding_model_switch:
        findings.append("irreversible_forwarding_switch_manual_only")
    if web_model_switch:
        findings.append("web_migration_requires_separate_review")
        if v1_fqdn_destinations:
            findings.append("fqdn_to_url_and_subpath_matching_requires_traffic_tests")
        if stacked_v1_profiles:
            findings.append("terminal_v2_defaults_can_lose_stacked_v1_blocks")
    return findings
