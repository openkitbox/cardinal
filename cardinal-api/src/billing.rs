//! Exact money arithmetic and rate helpers (no I/O, no runtime state).

use crate::store::CreditKind;

/// Basis points meaning a 1.0× multiplier.
pub const UNIT_BP: i128 = 10_000;
/// Micro-USD per USD.
pub const MICROUS_PER_USD: f64 = 1_000_000.0;
/// Micro-USD per USD as an integer.
pub const MICROUS_PER_USD_INT: i64 = 1_000_000;
/// Decimal places of a USD amount in micro-USD.
const USD_SCALE_DIGITS: usize = 6;
/// Decimal places of a rate multiplier in basis points.
const RATE_SCALE_DIGITS: usize = 4;

/// Largest rate multiplier an operator may set on a user or group:
/// 1_000_000 bp = 100×. Far beyond any real price, and it keeps
/// `cost × rate` well inside `i64` for every plausible cost.
pub const MAX_RATE_BP: i64 = 1_000_000;

/// Effective rate from its two sources: the user override when set, else the
/// group rate.
#[must_use]
pub fn effective_rate_bp(user_rate_bp: Option<i64>, group_rate_bp: i64) -> i64 {
    user_rate_bp.unwrap_or(group_rate_bp)
}

/// Parse a decimal USD string (`"10"`, `"0.5"`, `"-1.25"`) into micro-USD
/// exactly, without going through a float. Accepts one leading `-` and at
/// most six fractional digits; anything else (empty, `+`, exponent, more
/// digits, out of range) is `None`.
#[must_use]
pub fn parse_usd(text: &str) -> Option<i64> {
    let (negative, unsigned) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let micro = parse_fixed(unsigned, USD_SCALE_DIGITS)?;
    if negative {
        micro.checked_neg()
    } else {
        Some(micro)
    }
}

/// Parse a decimal rate multiplier (`"1.25"` = 1.25×) into basis points
/// (12_500) exactly, without going through a float. Surrounding whitespace
/// is ignored (the input is a text field). Accepts at most four fractional
/// digits and values in `0..=100` (`MAX_RATE_BP`); a sign, an exponent, a
/// `×` suffix, a bare `.` edge (`"1."`, `".5"`) or any other text is `None`.
#[must_use]
pub fn parse_rate(text: &str) -> Option<i64> {
    parse_fixed(text.trim(), RATE_SCALE_DIGITS).filter(|rate_bp| *rate_bp <= MAX_RATE_BP)
}

/// Render basis points as a multiplier with trailing fractional zeros
/// trimmed: 12_500 → `"1.25×"`, 10_000 → `"1×"`, 0 → `"0×"`.
#[must_use]
pub fn format_rate(rate_bp: i64) -> String {
    let sign = if rate_bp < 0 { "-" } else { "" };
    let magnitude = rate_bp.unsigned_abs();
    let per_unit = UNIT_BP.unsigned_abs();
    let whole = u128::from(magnitude) / per_unit;
    let fraction = u128::from(magnitude) % per_unit;
    if fraction == 0 {
        return format!("{sign}{whole}×");
    }
    let digits = format!("{fraction:0width$}", width = RATE_SCALE_DIGITS);
    format!("{sign}{whole}.{}×", digits.trim_end_matches('0'))
}

/// Value of an unsigned decimal with at most `scale_digits` fractional
/// digits, scaled by `10^scale_digits` (`"1.25"`, 4 → 12_500). Both the whole
/// and (when a `.` is present) the fractional part must be non-empty runs
/// of ASCII digits; overflow is `None`.
fn parse_fixed(text: &str, scale_digits: usize) -> Option<i64> {
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) if !fraction.is_empty() => (whole, fraction),
        Some(_) => return None,
        None => (text, ""),
    };
    if whole.is_empty() || fraction.len() > scale_digits {
        return None;
    }
    let unit = 10_i64.checked_pow(u32::try_from(scale_digits).ok()?)?;
    let mut value = digits_value(whole)?.checked_mul(unit)?;
    if !fraction.is_empty() {
        let scale = 10_i64.checked_pow(u32::try_from(scale_digits - fraction.len()).ok()?)?;
        value = value.checked_add(digits_value(fraction)?.checked_mul(scale)?)?;
    }
    Some(value)
}

/// Value of a non-empty run of ASCII digits, `None` on any other byte or on
/// overflow.
fn digits_value(digits: &str) -> Option<i64> {
    digits.bytes().try_fold(0_i64, |value, byte| {
        if !byte.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(i64::from(byte - b'0'))
    })
}

/// Render micro-USD as a USD string with exactly six decimals
/// (`-1_250_000` → `"-1.250000"`).
#[must_use]
pub fn format_usd(microus: i64) -> String {
    let sign = if microus < 0 { "-" } else { "" };
    let magnitude = microus.unsigned_abs();
    let per_usd = MICROUS_PER_USD_INT.unsigned_abs();
    format!(
        "{sign}{}.{:0width$}",
        magnitude / per_usd,
        magnitude % per_usd,
        width = USD_SCALE_DIGITS
    )
}

/// Validate a manual balance change and return its signed micro-USD amount,
/// or the client-facing reason it is refused: a top-up must be positive; an
/// adjustment must be non-zero and carry a note explaining it.
pub fn credit_amount(kind: CreditKind, amount_usd: &str, note: &str) -> Result<i64, &'static str> {
    let Some(amount) = parse_usd(amount_usd.trim()) else {
        return Err("amount_usd must be a decimal USD string with at most 6 decimals");
    };
    match kind {
        CreditKind::Topup if amount <= 0 => Err("top-up amount must be positive"),
        CreditKind::Adjust if amount == 0 => Err("adjustment amount must not be zero"),
        CreditKind::Adjust if note.trim().is_empty() => Err("adjustment requires a note"),
        CreditKind::Topup | CreditKind::Adjust => Ok(amount),
    }
}
