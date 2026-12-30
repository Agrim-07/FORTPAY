"""The request body: the shared contract file is valid, and bad input is refused before the model sees it."""
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from fraud_model.features import FEATURES, TransferSignals

CONTRACT = Path(__file__).resolve().parents[1] / "contract" / "example-signals.json"


def test_the_contract_file_has_exactly_the_model_features():
    example = json.loads(CONTRACT.read_text())
    assert sorted(example) == sorted(FEATURES)
    assert len(TransferSignals(**example).as_row()) == len(FEATURES)


def test_booleans_become_zero_or_one_in_feature_order():
    row = TransferSignals(**json.loads(CONTRACT.read_text())).as_row()
    assert row[FEATURES.index("deviceIsNew")] == 1.0
    assert row[FEATURES.index("amountPaise")] == 150_000.0


@pytest.mark.parametrize("change", [{"amountPaise": 0}, {"hourIst": 24}, {"transfersLastHour": -1},
                                    {"surprise": 1}, {"deviceIsNew": "maybe"}])
def test_impossible_or_unknown_values_are_refused(change):
    with pytest.raises(ValidationError):
        TransferSignals(**(json.loads(CONTRACT.read_text()) | change))
