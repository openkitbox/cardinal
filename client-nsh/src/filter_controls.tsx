//! Shared toolbar controls for the overview and request ledger. Pages own
//! filter state and decide when a selection triggers a query.
import { type JSX, Text, View } from "nsh";
import { DatePicker, Select, type DatePickerValue } from "nsh/base";
import { Button } from "./ui";

const periods = [{ days: 0, label: "今天" }, { days: 7, label: "7 天" }, { days: 30, label: "30 天" }, { days: 90, label: "90 天" }];

export function FilterToolbar(props: { children?: JSX.Element }): JSX.Element {
  return <View style={{ flexDirection: "row", gap: 6, alignItems: "center", flexWrap: "wrap", justifyContent: "flex-end", minWidth: 0, flexShrink: 1 }}>{props.children}</View>;
}

export function PeriodControls(props: {
  period: number;
  custom: DatePickerValue;
  onPeriod: (days: number) => void;
  onDateChange: (value: DatePickerValue) => void;
  onDateStart?: (value: DatePickerValue) => void;
  idPrefix: string;
}): JSX.Element {
  return <>
    <Each of={periods}>{item => <Button label={item().label} variant="ghost" selected={props.custom === null && props.period === item().days} onPress={() => props.onPeriod(item().days)} />}</Each>
    <DatePicker testID={`${props.idPrefix}-custom`} range numberOfMonths={2} value={props.custom} onChangeStart={({ value }) => props.onDateStart?.(value)} onChange={({ value }) => props.onDateChange(value)} style={{ width: 170, flexShrink: 0 }} popupClass="bg-popover border border-border rounded-md p-3" itemClass="h-8 w-8 items-center justify-center rounded-md selected:bg-primary selected:text-primary-foreground focus:bg-accent" headerClass="flex-row items-center justify-between" rowClass="flex-row" renderItem={item => <Text testID={item.kind === "day" && !item.outside ? `${props.idPrefix}-date-${item.date}` : undefined} class="text-xs" style={{ numberOfLines: 1 }}>{item.kind === "weekday" ? ["日", "一", "二", "三", "四", "五", "六"][item.value] : item.kind === "previous" ? "‹" : item.kind === "next" ? "›" : item.kind === "monthToggle" ? `${item.month}月` : String(item.value)}</Text>} trigger={<Button label={Array.isArray(props.custom) ? props.custom.filter(Boolean).join(" 至 ") : "自定义"} variant="quiet" width={170} />} />
  </>;
}

interface Choice { value: string; title: string; group?: string }
export function Filter(props: { value: string; options: Choice[]; onChange: (value: string) => void; label: string; width?: number; testID?: string }): JSX.Element {
  return <Select testID={props.testID} style={{ width: props.width, flexShrink: 0 }} accessibilityLabel={props.label} cover={false} value={props.value} items={props.options} onChange={({ value }) => props.onChange(value ?? "")}
    popupClass="rounded-md border border-border bg-popover p-1" itemClass="rounded-md px-2 py-1.5 text-xs focus:bg-accent selected:bg-secondary" popupStyle={{ minWidth: 180, maxHeight: 320 }}
    trigger={<Button label={props.options.find(item => item.value === props.value)?.title ?? props.label} variant="quiet" width={props.width} />} />;
}
