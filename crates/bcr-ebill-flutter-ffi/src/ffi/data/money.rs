use bcr_common::rust_decimal::Decimal;
use bcr_ebill_core::protocol::ProtocolValidationError;
use bcr_ebill_core::protocol::money::{
    Amount, CurrencyUnit, ExchangeRate, RatedAmount, validate_bill_currency,
};

/// An amount expressed in the smallest unit of its currency
/// Examples:
/// - 1500 sat = 1500 sat
/// - 10000 usd = 100.00 USD
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmountFfi {
    pub amount: u64,
    pub unit: String,
}

impl From<Amount> for AmountFfi {
    fn from(value: Amount) -> Self {
        Self {
            amount: value.amount,
            unit: value.unit.to_string(),
        }
    }
}

/// Exchange rate expressed in natural currency units
/// One base unit is worth `rate` quote units
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeRateFfi {
    pub rate: String,
    pub base: String,
    pub quote: String,
}

impl From<ExchangeRate> for ExchangeRateFfi {
    fn from(value: ExchangeRate) -> Self {
        Self {
            rate: value.rate.to_string(),
            base: value.base.to_string(),
            quote: value.quote.to_string(),
        }
    }
}

impl TryFrom<ExchangeRateFfi> for ExchangeRate {
    type Error = ProtocolValidationError;

    fn try_from(value: ExchangeRateFfi) -> Result<Self, Self::Error> {
        let rate = Decimal::from_str_exact(&value.rate)
            .map_err(|_| ProtocolValidationError::InvalidSum)?;
        if rate <= Decimal::ZERO {
            return Err(ProtocolValidationError::InvalidSum);
        }
        Ok(Self {
            rate,
            base: parse_bill_currency(&value.base)?,
            quote: parse_bill_currency(&value.quote)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatedAmountFfi {
    pub amount: AmountFfi,
    pub rate: ExchangeRateFfi,
}

impl From<RatedAmount> for RatedAmountFfi {
    fn from(value: RatedAmount) -> Self {
        Self {
            amount: value.amount().into(),
            rate: value.rate().into(),
        }
    }
}

impl TryFrom<RatedAmountFfi> for RatedAmount {
    type Error = ProtocolValidationError;

    fn try_from(value: RatedAmountFfi) -> Result<Self, Self::Error> {
        let amount: Amount = value.amount.try_into()?;
        let rate: ExchangeRate = value.rate.try_into()?;
        Ok(amount.to_rate(rate)?)
    }
}

pub(crate) fn parse_bill_currency(unit: &str) -> Result<CurrencyUnit, ProtocolValidationError> {
    let unit = CurrencyUnit::new(&unit.to_ascii_lowercase())
        .map_err(|_| ProtocolValidationError::InvalidCurrency)?;
    validate_bill_currency(unit)?;
    Ok(unit)
}

impl TryFrom<AmountFfi> for Amount {
    type Error = ProtocolValidationError;

    fn try_from(value: AmountFfi) -> Result<Self, Self::Error> {
        Ok(Self {
            amount: value.amount,
            unit: parse_bill_currency(&value.unit)?,
        })
    }
}
