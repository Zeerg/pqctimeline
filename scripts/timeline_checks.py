#!/usr/bin/env python3
"""
Overview rail and cutoff-date consistency checks for data/timeline.json and data/p256-cas.json.
Imported by scripts/validate.py.
"""

from __future__ import annotations

from typing import Callable

RAIL_DATE_TONES = ("accent", "muted")

# p256-cas.json date fields and the timeline milestone each must match, so the
# scanner, CA directory and Overview timeline always show the same dates.
P256_DATE_MILESTONES = {
    "cutoffDate": "chrome-p256-distrust-2027",
    "rolloverCliffDate": "p256-90day-rollover-cliff",
}


def _milestones_by_id(timeline: dict) -> dict[str, dict]:
    milestones = timeline.get("milestones")
    if not isinstance(milestones, list):
        return {}
    return {m["id"]: m for m in milestones if isinstance(m, dict) and isinstance(m.get("id"), str)}


def _non_empty_str(val) -> bool:
    return isinstance(val, str) and bool(val.strip())


def validate_rail(timeline: dict, err: Callable[[str], None]) -> None:
    rail = timeline.get("rail")
    if not isinstance(rail, list) or len(rail) == 0:
        err("data/timeline.json: 'rail' must be a non-empty array")
        return
    milestones = _milestones_by_id(timeline)
    for idx, card in enumerate(rail):
        ctx = f"data/timeline.json.rail[{idx}]"
        if not isinstance(card, dict):
            err(f"{ctx}: entry must be an object")
            continue
        for key in ("milestone", "target", "title", "sub"):
            if not _non_empty_str(card.get(key)):
                err(f"{ctx}: '{key}' must be a non-empty string")
        if _non_empty_str(card.get("milestone")) and card["milestone"] not in milestones:
            err(f"{ctx}: milestone '{card['milestone']}' does not match any milestones[].id")
        if "dateLabel" in card and not _non_empty_str(card.get("dateLabel")):
            err(f"{ctx}: 'dateLabel' must be a non-empty string when present")
        if "dateTone" in card and card.get("dateTone") not in RAIL_DATE_TONES:
            err(f"{ctx}: 'dateTone' must be one of {', '.join(RAIL_DATE_TONES)}")


def validate_p256_dates(p256: dict, timeline: dict, err: Callable[[str], None]) -> None:
    milestones = _milestones_by_id(timeline)
    for field, milestone_id in P256_DATE_MILESTONES.items():
        milestone = milestones.get(milestone_id)
        if milestone is None:
            err(f"data/timeline.json: milestone '{milestone_id}' is required to cross-check data/p256-cas.json.{field}")
            continue
        if p256.get(field) != milestone.get("date"):
            err(
                f"data/p256-cas.json.{field} ({p256.get(field)}) must equal "
                f"data/timeline.json milestone '{milestone_id}' date ({milestone.get('date')})"
            )
