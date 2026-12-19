"""Tra cuu va kiem tra ma MITRE ATT&CK (technique, mitigation).

Dung o 2 noi:
- load_analyses.py: chan du lieu sai truoc khi ghi vao CSDL.
- agent (sau nay): kiem tra ket qua LLM tra ve, chong "bia" ma MITRE.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
REFERENCE_PATH = BASE_DIR / "data" / "mitre" / "mitre_reference.json"

TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
MITIGATION_RE = re.compile(r"^M\d{4}$")


@lru_cache(maxsize=1)
def load_reference(path: Path = REFERENCE_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def technique_info(technique_id: str) -> dict | None:
    return load_reference()["techniques"].get(technique_id)


def mitigation_info(mitigation_id: str) -> dict | None:
    return load_reference()["mitigations"].get(mitigation_id)


def technique_url(technique_id: str) -> str:
    # T1595.002 -> https://attack.mitre.org/techniques/T1595/002/
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def mitigation_url(mitigation_id: str) -> str:
    return f"https://attack.mitre.org/mitigations/{mitigation_id}/"


def validate_analysis(technique_id: str | None, mitigation_ids: list[str]) -> list[str]:
    """Tra ve danh sach loi (rong = hop le)."""
    errors: list[str] = []

    if not technique_id:
        if mitigation_ids:
            errors.append("Co mitigation_ids nhung thieu attack_technique.")
        return errors

    if not TECHNIQUE_RE.match(technique_id):
        errors.append(f"Ma technique sai dinh dang: {technique_id!r}")
        return errors

    tech = technique_info(technique_id)
    if tech is None:
        errors.append(
            f"Technique {technique_id} khong co trong mitre_reference.json "
            "(ma bia, hoac can bo sung vao bang tra cuu)."
        )
        return errors

    allowed = set(tech["mitigations"])
    for mid in mitigation_ids:
        if not MITIGATION_RE.match(mid):
            errors.append(f"Ma mitigation sai dinh dang: {mid!r}")
        elif mid not in allowed:
            errors.append(
                f"{mid} khong phai mitigation cua {technique_id} "
                f"(hop le: {', '.join(sorted(allowed))})"
            )
    return errors
