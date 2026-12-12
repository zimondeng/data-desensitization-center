from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from app.eval_records import process_sample


@dataclass
class _MaskResult:
    masked_payload: dict[str, Any]
    hit_counts: dict[str, int]


class _MaskEngine:
    def mask_structured_record(
        self,
        payload: dict[str, Any],
        snapshot: object,
        *,
        column_role_override: dict[str, str] | None = None,
    ) -> _MaskResult:
        del snapshot, column_role_override
        masked = deepcopy(payload)
        hits = 0

        def replace(value: Any) -> Any:
            nonlocal hits
            if isinstance(value, str):
                hits += value.count("Alice")
                return value.replace("Alice", "<PERSON_1>")
            if isinstance(value, dict):
                return {key: replace(item) for key, item in value.items()}
            if isinstance(value, list):
                return [replace(item) for item in value]
            return value

        masked = replace(masked)
        return _MaskResult(masked_payload=masked, hit_counts={"private_person": hits})


def test_process_sample_masks_standard_fields_with_row_consistency_and_safe_output() -> None:
    sample = {
        "question": "Alice asks",
        "answer": "Alice answers",
        "reference": "Alice is listed",
        "context": "public context",
        "code": "case-1",
        "tags": ["support"],
        "extra": {"source": "Alice"},
    }

    result = process_sample(sample, _MaskEngine(), object())

    assert result["rows"] == [
        {
            "question": "<PERSON_1> asks",
            "answer": "<PERSON_1> answers",
            "reference": "<PERSON_1> is listed",
            "context": "public context",
            "code": "case-1",
            "tags": ["support"],
            "extra": {"column_1": "<PERSON_1>"},
        }
    ]
    assert result["invalid"] == 0
    assert result["changed"] == 1
    assert result["replacements"] == 4
    assert result["hits"] == {"private_person": 4}
    assert "Alice" not in repr(result)
    assert sample["question"] == "Alice asks"
