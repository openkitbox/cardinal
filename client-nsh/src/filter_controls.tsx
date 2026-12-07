//! Shared toolbar controls for the overview and request ledger. Pages own
//! filter state and decide when a selection triggers a query.
import { type JSX, Text, View } from "nsh";
import { DatePicker, Menu, MenuItem, MenuSeparator, type DatePickerValue } from "nsh/base";
import { Button, Segment } from "./ui";

const periods = [[0, "今天"], [7, "7 天"], [30, "30 天"], [90, "90 天"]] as const;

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
    <Segment idPrefix={`${props.idPrefix}-period`} options={periods} value={props.custom === null ? props.period : null} onChange={props.onPeriod} />
    <DatePicker testID={`${props.idPrefix}-custom`} range numberOfMonths={2} value={props.custom} onChangeStart={({ value }) => props.onDateStart?.(value)} onChange={({ value }) => props.onDateChange(value)} style={{ flexShrink: 0 }} popupClass="bg-popover border border-border rounded-md p-3" itemClass="h-8 w-8 items-center justify-center rounded-md selected:bg-primary selected:text-primary-foreground focus:bg-accent" headerClass="flex-row items-center justify-between" rowClass="flex-row" renderItem={item => <Text testID={item.kind === "day" && !item.outside ? `${props.idPrefix}-date-${item.date}` : undefined} class="text-xs" style={{ numberOfLines: 1 }}>{item.kind === "weekday" ? ["日", "一", "二", "三", "四", "五", "六"][item.value] : item.kind === "previous" ? "‹" : item.kind === "next" ? "›" : item.kind === "monthToggle" ? `${item.month}月` : String(item.value)}</Text>} trigger={<Button label={Array.isArray(props.custom) ? props.custom.filter(Boolean).join(" 至 ") : "自定义"} variant="quiet" />} />
  </>;
}

interface Choice { value: string; title: string; group?: string }
export function Filter(props: { value: string; options: Choice[]; onChange: (value: string) => void; label: string; width?: number; testID?: string }): JSX.Element {
  return <Menu style={{ width: props.width, flexShrink: 0 }} accessibilityLabel={props.label}
    placement="bottom" align="end" offset={4} margin={8}
    popupClass="bg-popover border border-border rounded-md shadow-md" popupStyle={{ minWidth: 200, paddingVertical: 4 }}
    trigger={<Button testID={props.testID} label={props.options.find(item => item.value === props.value)?.title ?? props.label} variant="quiet" width={props.width} />}>
    <Each of={props.options} key={item => item.value}>{(item, index) => <>
      <If when={index() > 0 && item().group !== props.options[index() - 1]?.group}>
        <MenuSeparator class="bg-border" style={{ height: 1, marginVertical: 3 }} />
      </If>
      <If when={item().group !== undefined && item().group !== props.options[index() - 1]?.group}>
        <Text testID={props.testID ? `${props.testID}-group-${index()}` : undefined} class="text-[11px] text-muted-foreground" style={{ paddingHorizontal: 8, paddingVertical: 3 }}>{item().group}</Text>
      </If>
      <MenuItem testID={props.testID ? `${props.testID}-option-${item().value}` : undefined}
        class="flex-row items-center rounded-sm px-2 hover:bg-secondary focus:bg-secondary" style={{ height: 26 }} checked={props.value === item().value}
        indicatorClass="w-4 opacity-0 checked:opacity-100" indicator={<Text class="text-xs text-foreground">✓</Text>}
        onSelect={() => props.onChange(item().value)}>
        <Text class="text-xs text-foreground">{item().title}</Text>
      </MenuItem>
    </>}</Each>
  </Menu>;
}
