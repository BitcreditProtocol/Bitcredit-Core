//! Shared monetary types and E-Bill monetary operations
//! Legacy blockchain representations are in base::legacy_money

use super::super::{CurrencyV1, ProtocolValidationError, SumV1};
pub use bcr_common::core::amount::{Amount, ExchangeRate, RatedAmount};
pub use bcr_common::ecash::CurrencyUnit;
use bcr_common::ecash::DEFAULT_CURRENCY_UNIT;
use bcr_common::rust_decimal::{Decimal, RoundingStrategy};

/// Returns the amount in satoshis
pub fn as_sat(amount: &Amount) -> Result<u64, ProtocolValidationError> {
    if amount.unit != DEFAULT_CURRENCY_UNIT {
        return Err(ProtocolValidationError::InvalidCurrency);
    }
    Ok(amount.amount)
}

/// Converts a canonical legacy SAT sum to the shared monetary amount
/// The legacy reference exchange rate is not interpreted as a payment-time exchange rate
pub fn legacy_sat_amount(sum: &SumV1) -> Result<Amount, ProtocolValidationError> {
    if sum.currency() != &CurrencyV1::sat() {
        return Err(ProtocolValidationError::InvalidCurrency);
    }
    Ok(Amount {
        amount: sum.amount(),
        unit: DEFAULT_CURRENCY_UNIT,
    })
}

/// Projects a legacy nominal amount into the shared monetary representation without changing its denomination or interpreting the historical reference exchange rate
pub fn legacy_nominal_amount(sum: &SumV1) -> Result<Amount, ProtocolValidationError> {
    let currency = sum.currency();
    let unit = CurrencyUnit::new(&currency.code().to_ascii_lowercase())
        .map_err(|_| ProtocolValidationError::InvalidCurrency)?;
    if unit.decimals() != Some(u32::from(currency.decimals())) {
        return Err(ProtocolValidationError::InvalidCurrency);
    }
    Ok(Amount {
        amount: sum.amount(),
        unit,
    })
}

/// Creates the legacy monetary representation for newly authored SAT payloads while legacy (v1) issuing is enabled
pub fn legacy_sat_sum_for_write(amount: &Amount) -> Result<SumV1, ProtocolValidationError> {
    validate_bill_amount(amount)?;
    SumV1::new_sat(as_sat(amount)?)
}

/// The exchange rate for payments that are already denominated in satoshis
pub fn sat_identity_rate() -> ExchangeRate {
    ExchangeRate {
        rate: Decimal::ONE,
        base: DEFAULT_CURRENCY_UNIT,
        quote: DEFAULT_CURRENCY_UNIT,
    }
}

pub fn validate_bill_currency(unit: CurrencyUnit) -> Result<(), ProtocolValidationError> {
    bill_currency_decimals(unit)?;
    Ok(())
}

/// Adds nominal amounts without converting currencies
pub fn checked_add_amounts(left: Amount, right: Amount) -> Result<Amount, ProtocolValidationError> {
    if left.unit != right.unit {
        return Err(ProtocolValidationError::InvalidCurrency);
    }
    let amount = left.checked_add(&right).ok_or_else(|| {
        ProtocolValidationError::InvalidAmount("amount addition overflow".to_owned())
    })?;
    Ok(amount)
}

/// Currency scales supported by the E-Bill monetary protocol.
///
/// Keep these semantics stable for V2 payloads, independently
/// of additional currencies supported by bcr-common.
fn bill_currency_decimals(unit: CurrencyUnit) -> Result<u32, ProtocolValidationError> {
    if unit == DEFAULT_CURRENCY_UNIT || unit == CurrencyUnit::new("usd").expect("valid unit") {
        return unit
            .decimals()
            .ok_or(ProtocolValidationError::InvalidCurrency);
    }
    Err(ProtocolValidationError::InvalidCurrency)
}

/// Validates a monetary amount used in a new bill payload.
pub fn validate_bill_amount(amount: &Amount) -> Result<(), ProtocolValidationError> {
    bill_currency_decimals(amount.unit)?;
    if amount.amount == 0 {
        return Err(ProtocolValidationError::InvalidAmount(
            "bill amount can't be 0".to_string(),
        ));
    }
    if amount.unit == DEFAULT_CURRENCY_UNIT && amount.amount > bitcoin::Amount::MAX_MONEY.to_sat() {
        return Err(ProtocolValidationError::InvalidAmount(
            "sat amount exceeds maximum bitcoin amount".to_string(),
        ));
    }
    Ok(())
}

/// Calculate the SAT settlement amount for a payment request, rounding upwards once
/// The exchange rate is quoted in SAT per natural unit of the bill currency
pub fn calculate_settlement_amount(
    amount: Amount,
    rate: ExchangeRate,
) -> Result<Amount, ProtocolValidationError> {
    validate_bill_amount(&amount)?;

    if rate.base != amount.unit || rate.quote != DEFAULT_CURRENCY_UNIT {
        return Err(ProtocolValidationError::InvalidCurrency);
    }

    if amount.unit == DEFAULT_CURRENCY_UNIT && rate.rate != Decimal::ONE {
        return Err(ProtocolValidationError::InvalidSum);
    }

    let settlement_amount = amount
        .to_rate(rate)?
        .convert(RoundingStrategy::ToPositiveInfinity)?;

    validate_bill_amount(&settlement_amount)?;
    Ok(settlement_amount)
}

/// Validates the consistency of the nominal amount, exchange rate and recorded settlement amount
pub fn validate_settlement_amount(
    rated_amount: &RatedAmount,
    settlement_amount: &Amount,
) -> Result<(), ProtocolValidationError> {
    let expected = calculate_settlement_amount(rated_amount.amount(), rated_amount.rate())?;
    if expected != *settlement_amount {
        return Err(ProtocolValidationError::InvalidSum);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bcr_common::rust_decimal::RoundingStrategy;

    use super::*;
    use crate::protocol::ExchangeRateV1;

    #[test]
    fn legacy_sat_amount_preserves_minor_units() {
        let sum = SumV1::new(
            1500,
            CurrencyV1::sat(),
            "1021.00".parse::<ExchangeRateV1>().unwrap(),
        )
        .unwrap();
        let original_bytes = borsh::to_vec(&sum).unwrap();
        let amount = legacy_sat_amount(&sum).unwrap();
        assert_eq!(
            amount,
            Amount {
                amount: 1500,
                unit: DEFAULT_CURRENCY_UNIT,
            },
        );
        assert_eq!(as_sat(&amount).unwrap(), 1500,);
        // Conversion must not change the original legacy monetary representation
        assert_eq!(borsh::to_vec(&sum).unwrap(), original_bytes,);
    }

    #[test]
    fn legacy_sat_amount_allows_zero() {
        let sum = SumV1::new_sat_zero_allowed(0);
        let amount = legacy_sat_amount(&sum).unwrap();
        assert_eq!(amount.amount, 0);
        assert_eq!(amount.unit, DEFAULT_CURRENCY_UNIT,);
    }

    #[test]
    fn legacy_sat_amount_rejects_other_currencies() {
        let sum = SumV1::new(
            1500,
            CurrencyV1::new("USD", 2).unwrap(),
            ExchangeRateV1::sat(),
        )
        .unwrap();
        assert_eq!(
            legacy_sat_amount(&sum),
            Err(ProtocolValidationError::InvalidCurrency),
        );
    }

    #[test]
    fn legacy_sat_amount_rejects_incorrect_scale() {
        let sum = SumV1::new(
            1500,
            CurrencyV1::new("SAT", 2).unwrap(),
            ExchangeRateV1::sat(),
        )
        .unwrap();
        assert_eq!(
            legacy_sat_amount(&sum),
            Err(ProtocolValidationError::InvalidCurrency),
        );
    }

    #[test]
    fn as_sat_does_not_reinterpret_fiat_amounts() {
        let amount = Amount {
            amount: 10_000,
            unit: CurrencyUnit::new("usd").unwrap(),
        };
        assert_eq!(
            as_sat(&amount),
            Err(ProtocolValidationError::InvalidCurrency),
        );
    }

    #[test]
    fn sat_identity_rate_preserves_amount() {
        let amount = Amount {
            amount: 1500,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        let rate = sat_identity_rate();
        assert_eq!(rate.rate, Decimal::ONE);
        assert_eq!(rate.base, amount.unit);
        assert_eq!(rate.quote, amount.unit);
        let rated = amount.to_rate(rate).unwrap();
        assert_eq!(rated.amount(), amount);
        assert_eq!(
            rated.convert(RoundingStrategy::ToPositiveInfinity).unwrap(),
            amount
        );
    }

    fn usd_amount(amount: u64) -> Amount {
        Amount {
            amount,
            unit: CurrencyUnit::new("usd").unwrap(),
        }
    }

    fn usd_sat_rate(rate: &str) -> ExchangeRate {
        ExchangeRate {
            rate: Decimal::from_str_exact(rate).unwrap(),
            base: CurrencyUnit::new("usd").unwrap(),
            quote: DEFAULT_CURRENCY_UNIT,
        }
    }

    #[test]
    fn settlement_amount_uses_exact_ceiling() {
        for (amount, rate, expected) in [
            (100_000, "100", 100_000),
            (100, "100.1", 101),
            (100, "100.5", 101),
            (100, "100.9", 101),
            (100, "101", 101),
            (1, "0.00001", 1),
            (10000, "1005.005", 100_501),
        ] {
            let settlement =
                calculate_settlement_amount(usd_amount(amount), usd_sat_rate(rate)).unwrap();
            assert_eq!(settlement.amount, expected);
            assert_eq!(settlement.unit, DEFAULT_CURRENCY_UNIT);
        }
    }

    #[test]
    fn settlement_amount_rejects_invalid_rates() {
        for rate in ["0", "-1"] {
            assert!(matches!(
                calculate_settlement_amount(usd_amount(100), usd_sat_rate(rate),),
                Err(ProtocolValidationError::InvalidAmount(_))
            ));
        }
    }

    #[test]
    fn settlement_amount_rejects_wrong_rate_direction() {
        let mut rate = usd_sat_rate("100");
        std::mem::swap(&mut rate.base, &mut rate.quote);
        assert_eq!(
            calculate_settlement_amount(usd_amount(100), rate,),
            Err(ProtocolValidationError::InvalidCurrency),
        );
    }

    #[test]
    fn settlement_amount_requires_sat_identity_rate() {
        let amount = Amount {
            amount: 1500,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        assert_eq!(
            calculate_settlement_amount(amount, sat_identity_rate(),),
            Ok(amount),
        );
        let mut rate = sat_identity_rate();
        rate.rate = Decimal::new(2, 0);
        assert_eq!(
            calculate_settlement_amount(amount, rate),
            Err(ProtocolValidationError::InvalidSum),
        );
    }

    #[test]
    fn settlement_amount_rejects_zero_and_overflow() {
        assert!(matches!(
            calculate_settlement_amount(usd_amount(0), usd_sat_rate("100"),),
            Err(ProtocolValidationError::InvalidAmount(_))
        ));
        assert!(matches!(
            calculate_settlement_amount(usd_amount(u64::MAX), usd_sat_rate("1000000"),),
            Err(ProtocolValidationError::InvalidAmount(_))
        ));
    }

    #[test]
    fn settlement_amount_rejects_above_bitcoin_maximum() {
        let amount = Amount {
            amount: bitcoin::Amount::MAX_MONEY.to_sat() + 1,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        assert!(matches!(
            calculate_settlement_amount(amount, sat_identity_rate(),),
            Err(ProtocolValidationError::InvalidAmount(_))
        ));
    }

    #[test]
    fn recorded_settlement_amount_must_match_conversion() {
        let rated = usd_amount(100).to_rate(usd_sat_rate("100.5")).unwrap();
        let mut settlement = Amount {
            amount: 101,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        assert_eq!(validate_settlement_amount(&rated, &settlement), Ok(()),);

        settlement.amount = 100;
        assert_eq!(
            validate_settlement_amount(&rated, &settlement),
            Err(ProtocolValidationError::InvalidSum),
        );

        settlement.amount = 102;
        assert_eq!(
            validate_settlement_amount(&rated, &settlement),
            Err(ProtocolValidationError::InvalidSum),
        );

        settlement.amount = 101;
        settlement.unit = CurrencyUnit::new("usd").unwrap();
        assert_eq!(
            validate_settlement_amount(&rated, &settlement),
            Err(ProtocolValidationError::InvalidSum),
        );
    }

    #[test]
    fn legacy_nominal_amount_preserves_currency_and_minor_units() {
        for (currency, unit) in [
            (CurrencyV1::sat(), DEFAULT_CURRENCY_UNIT),
            (
                CurrencyV1::new("USD", 2).unwrap(),
                CurrencyUnit::new("usd").unwrap(),
            ),
        ] {
            let legacy =
                SumV1::new(1500, currency, "1021.00".parse::<ExchangeRateV1>().unwrap()).unwrap();
            let original_bytes = borsh::to_vec(&legacy).unwrap();
            assert_eq!(
                legacy_nominal_amount(&legacy).unwrap(),
                Amount { amount: 1500, unit },
            );
            assert_eq!(borsh::to_vec(&legacy).unwrap(), original_bytes,);
        }
    }

    #[test]
    fn legacy_nominal_amount_rejects_incompatible_scale() {
        let legacy = SumV1::new(
            1500,
            CurrencyV1::new("SAT", 2).unwrap(),
            ExchangeRateV1::sat(),
        )
        .unwrap();
        assert_eq!(
            legacy_nominal_amount(&legacy),
            Err(ProtocolValidationError::InvalidCurrency),
        );
    }

    #[test]
    fn legacy_nominal_amount_preserves_zero() {
        let legacy = SumV1::new_sat_zero_allowed(0);
        assert_eq!(
            legacy_nominal_amount(&legacy).unwrap(),
            Amount {
                amount: 0,
                unit: DEFAULT_CURRENCY_UNIT,
            },
        );
    }

    #[test]
    fn legacy_sat_writer_accepts_only_valid_sat_amounts() {
        let sat = Amount {
            amount: 1500,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        let legacy = legacy_sat_sum_for_write(&sat).unwrap();
        assert_eq!(legacy, SumV1::new_sat(1500).unwrap());
        let usd = Amount {
            amount: 1500,
            unit: CurrencyUnit::new("usd").unwrap(),
        };
        assert_eq!(
            legacy_sat_sum_for_write(&usd),
            Err(ProtocolValidationError::InvalidCurrency),
        );
        let zero = Amount {
            amount: 0,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        assert!(legacy_sat_sum_for_write(&zero).is_err());
    }

    #[test]
    fn checked_amount_addition_preserves_denomination() {
        let left = Amount {
            amount: 1500,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        let right = Amount {
            amount: 2000,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        assert_eq!(
            checked_add_amounts(left, right).unwrap(),
            Amount {
                amount: 3500,
                unit: DEFAULT_CURRENCY_UNIT,
            },
        );
        let usd = Amount {
            amount: 2000,
            unit: CurrencyUnit::new("usd").unwrap(),
        };
        assert_eq!(
            checked_add_amounts(left, usd),
            Err(ProtocolValidationError::InvalidCurrency),
        );
    }

    #[test]
    fn checked_amount_addition_rejects_overflow() {
        let left = Amount {
            amount: u64::MAX,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        let right = Amount {
            amount: 1,
            unit: DEFAULT_CURRENCY_UNIT,
        };
        assert!(matches!(
            checked_add_amounts(left, right),
            Err(ProtocolValidationError::InvalidAmount(_)),
        ));
    }
}
