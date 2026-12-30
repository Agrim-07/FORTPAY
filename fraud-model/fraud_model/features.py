"""The 11 transfer signals, in the order the model sees them, and the request body the service accepts.

The JSON names match the Java record dev.fortpay.fraud.TransferSignals; contract/example-signals.json pins them and
tests on both sides read it, so renaming a field on one side fails a test instead of silently scoring garbage.
"""
from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

FEATURES = [
    "amountPaise", "balancePaise", "amountToBalance", "transfersLastHour", "amountLast24hPaise", "recipientIsNew",
    "amountToMedian", "accountAgeDays", "deviceIsNew", "countryIsNew", "hourIst",
]

MAX_PAISE = 10_000_000_000      # Rs 10 crore: far above any FortPay limit; anything bigger is not a real request


class TransferSignals(BaseModel):
    """Validated input. extra="forbid": an unknown field is an error (a typo on the Java side shows up at once).
    Python names are snake_case; the JSON names are the camelCase aliases (amount_paise <-> amountPaise)."""

    model_config = ConfigDict(extra="forbid", alias_generator=to_camel, validate_by_name=False, validate_by_alias=True)

    amount_paise: int = Field(gt=0, le=MAX_PAISE)
    balance_paise: int = Field(ge=0, le=MAX_PAISE)
    amount_to_balance: float = Field(ge=0)
    transfers_last_hour: int = Field(ge=0, le=10_000)
    amount_last24h_paise: int = Field(ge=0, le=MAX_PAISE, alias="amountLast24hPaise")   # to_camel would say "24H"
    recipient_is_new: bool
    amount_to_median: float = Field(ge=0)
    account_age_days: float = Field(ge=0)
    device_is_new: bool
    country_is_new: bool
    hour_ist: int = Field(ge=0, le=23)

    def as_row(self) -> list[float]:
        """The values in FEATURES order (booleans as 0/1), ready for model.predict_proba."""
        by_alias = self.model_dump(by_alias=True)
        return [float(by_alias[name]) for name in FEATURES]
