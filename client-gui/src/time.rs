//! Jiff time helpers and shared date-picker defaults for the GUI.

use gpui_kit::component::calendar::Date as PickerDate;
use gpui_kit::component::date_picker::DatePickerState;
use jiff::civil::{Date, Time, Weekday};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};

pub(crate) fn picker_date(value: PickerDate) -> Option<Date> {
    value.start()
}

pub(crate) fn picker_value(date: Option<Date>) -> PickerDate {
    PickerDate::Single(date)
}

pub(crate) fn monday_picker(state: DatePickerState) -> DatePickerState {
    state.first_day_of_week(Weekday::Monday)
}

pub(crate) fn local_timestamp(date: Date, time: Time, zone: TimeZone) -> Option<Timestamp> {
    zone.to_ambiguous_timestamp(time.to_datetime(date))
        .unambiguous()
        .ok()
}

pub(crate) fn date(at: Timestamp, zone: TimeZone) -> Date {
    at.to_zoned_datetime(zone).date()
}

pub(crate) fn format(at: Timestamp, zone: TimeZone, pattern: &str) -> String {
    at.to_zoned_datetime(zone).strftime(pattern).to_string()
}

pub(crate) fn offset(at: Timestamp, zone: TimeZone) -> SignedDuration {
    SignedDuration::from_secs(i64::from(at.to_zoned_datetime(zone).offset().seconds()))
}

pub(crate) fn now() -> Timestamp {
    Timestamp::now()
}
