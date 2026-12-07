//! Small primitives. Visual values come from `theme.json` tokens through
//! Tailwind classes so light/dark stay consistent.
//!
//! Control flow here uses `<If>` / `<Each>` rather than `if` statements in the
//! component body: NSH tracks signals in JSX, not in a component's one-shot
//! function body.

import { type JSX, Text, View, signal, Scroll } from "nsh";

export const PAGE_MARGIN = 24;

/** The standard page scroll surface. The page owns its body and toolbar. */
export function PageBody(props: { children?: JSX.Element }): JSX.Element {
  return <Scroll style={{ flex: 1, minHeight: 0 }}><View testID="page-body" style={{ padding: PAGE_MARGIN, gap: 16, width: "100%", minWidth: 0 }}>{props.children}</View></Scroll>;
}

export interface Column {
  title: string;
  width: number;
  render: (row: Record<string, unknown>) => string;
}

const buttonHeight = 26;
const segmentPadding = 2;
const segmentHeight = buttonHeight - 2 * segmentPadding;

export function Button(props: {
  label: string;
  onPress?: () => void;
  variant?: "primary" | "quiet" | "danger" | "ghost" | "segment";
  disabled?: boolean;
  selected?: boolean;
  glyph?: string;
  width?: number;
  testID?: string;
}): JSX.Element {
  const tone = () => {
    if (props.variant === "segment") return props.selected ? "bg-background border-transparent" : "border-transparent hover:bg-muted";
    if (props.variant === "ghost") return props.selected ? "bg-secondary border-transparent" : "border-transparent hover:bg-secondary";
    if (props.selected) return "bg-secondary border-border";
    if (props.variant === "quiet") return "bg-background border-border text-foreground hover:bg-secondary";
    if (props.variant === "danger") return "bg-destructive border-destructive text-primary-foreground";
    return "bg-primary border-primary text-primary-foreground";
  };
  const textClass = () => props.variant === "quiet" || props.variant === "ghost" || props.variant === "segment" || props.selected ? "text-xs font-medium text-foreground" : "text-xs font-medium text-primary-foreground";
  return (
    <View
      testID={props.testID}
      onPress={props.disabled ? undefined : props.onPress}
      style={{ width: props.width, paddingHorizontal: 8, height: props.variant === "segment" ? segmentHeight : buttonHeight, borderRadius: props.variant === "segment" ? segmentHeight / 2 : 6, borderWidth: 1, alignSelf: "flex-start", flexShrink: 0, flexDirection: "row", gap: 4, alignItems: "center", justifyContent: "center", opacity: props.disabled ? 0.5 : 1 }}
      class={tone()}
    >
      <If when={props.glyph !== undefined}><Text class={textClass()}>{props.glyph}</Text></If>
      <Text class={textClass()} style={{ numberOfLines: 1, flexShrink: 1 }}>{props.label}</Text>
    </View>
  );
}

/** Mutually exclusive choices; selection is owned by the caller. */
export function Segment<T extends string | number>(props: {
  options: readonly (readonly [T, string])[];
  value: T | null;
  onChange: (value: T) => void;
  idPrefix?: string;
}): JSX.Element {
  return <View testID={props.idPrefix} class="bg-secondary" style={{ flexDirection: "row", padding: segmentPadding, borderRadius: buttonHeight / 2, gap: 2, alignSelf: "flex-start", flexShrink: 0 }}>
    <Each of={props.options}>{(item, index) => <Button testID={props.idPrefix ? `${props.idPrefix}-${index()}` : undefined} label={item()[1]} variant="segment" selected={props.value === item()[0]} onPress={() => props.onChange(item()[0])} />}</Each>
  </View>;
}

/** Destructive actions are two-step: the first press only arms the button.
 *  Keeps one careless click from deleting a provider/route/key. */
export function ConfirmButton(props: { label: string; onConfirm: () => void; confirmLabel?: string }): JSX.Element {
  const armed = signal(false);
  return (
    <If when={armed()} else={<Button label={props.label} variant="danger" onPress={() => armed.set(true)} />}>
      <View style={{ flexDirection: "row", gap: 4 }}>
        <Button label={props.confirmLabel ?? "确认删除"} variant="danger" onPress={() => { armed.set(false); props.onConfirm(); }} />
        <Button label="取消" variant="quiet" onPress={() => armed.set(false)} />
      </View>
    </If>
  );
}

export function Badge(props: { label: string; tone?: "ok" | "error" | "muted" | "info"; testID?: string }): JSX.Element {
  const tone = () => {
    if (props.tone === "ok") return "bg-card text-success";
    if (props.tone === "error") return "bg-card text-destructive";
    if (props.tone === "info") return "bg-accent text-accent-foreground";
    return "bg-secondary text-muted-foreground";
  };
  return (
    <View testID={props.testID} style={{ paddingHorizontal: 6, paddingVertical: 1, borderRadius: 4, alignSelf: "flex-start", flexShrink: 0 }} class={tone()}>
      <Text class="text-[11px]" style={{ numberOfLines: 1 }}>{props.label}</Text>
    </View>
  );
}

export function Card(props: { title?: string; detail?: string; actions?: JSX.Element; children?: JSX.Element }): JSX.Element {
  return (
    <View class="gap-4 rounded-(--radius-card) border border-border bg-card p-4" style={{ minWidth: 0 }}>
      <If when={props.title !== undefined || props.actions !== undefined}>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 10 }}>
          <View style={{ flex: 1, gap: 2 }}>
            <If when={props.title !== undefined}>
              <Text class="text-sm font-semibold text-card-foreground">{props.title}</Text>
            </If>
            <If when={props.detail !== undefined}>
              <Text class="text-[11px] text-muted-foreground">{props.detail}</Text>
            </If>
          </View>
          {props.actions}
        </View>
      </If>
      {props.children}
    </View>
  );
}

export function Stat(props: { label: string; value: string; hint?: string; glyph?: string; tone?: "primary" | "success" | "warning" | "danger" }): JSX.Element {
  const tile = () => {
    if (props.tone === "success") return "bg-card text-success";
    if (props.tone === "warning") return "bg-card text-warning";
    if (props.tone === "danger") return "bg-card text-destructive";
    return "bg-accent text-primary";
  };
  return (
    <View class="gap-2 rounded-(--radius-card) border border-border bg-card px-4 py-3" style={{ minWidth: 0, flex: 1 }}>
      <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
        <If when={props.glyph !== undefined}>
          <View style={{ width: 20, height: 20, borderRadius: 5, alignItems: "center", justifyContent: "center" }} class={tile()}>
            <Text class="text-[11px] font-semibold">{props.glyph}</Text>
          </View>
        </If>
        <Text class="text-[11px] text-muted-foreground">{props.label}</Text>
      </View>
      <Text class="text-xl font-semibold text-card-foreground">{props.value}</Text>
      <If when={props.hint !== undefined}>
        <Text class="text-[11px] text-muted-foreground">{props.hint}</Text>
      </If>
    </View>
  );
}

export function PageHeader(props: { title: string; detail: string; actions?: JSX.Element }): JSX.Element {
  return (
    <View style={{ flexDirection: "row", alignItems: "center", gap: 12, marginBottom: 12 }}>
      <View style={{ flex: 1, gap: 2 }}>
        <Text class="text-base font-semibold text-foreground">{props.title}</Text>
        <Text class="text-[11px] text-muted-foreground">{props.detail}</Text>
      </View>
      {props.actions}
    </View>
  );
}

export function Table(props: {
  columns: Column[];
  rows: Array<Record<string, unknown>>;
  empty?: string;
  onRow?: (row: Record<string, unknown>) => void;
  selected?: (row: Record<string, unknown>) => boolean;
}): JSX.Element {
  const size = 25;
  const page = signal(0);
  const count = () => props.rows.length;
  const last = () => Math.max(0, Math.ceil(count() / size) - 1);
  const current = () => Math.min(page(), last());
  const visible = () => props.rows.slice(current() * size, (current() + 1) * size);
  return (
    <View class="overflow-hidden rounded-(--radius) border border-border bg-background">
      <View style={{ flexDirection: "row", alignItems: "center", paddingHorizontal: 12, height: 40 }} class="border-b border-border bg-background">
        <Each of={props.columns}>{(column) => (
          <Text class="text-[13px] text-muted-foreground" style={{ width: column().width, numberOfLines: 1 }}>
            {column().title}
          </Text>
        )}</Each>
      </View>
      <If when={props.rows.length === 0}>
        <View style={{ padding: 18, alignItems: "center" }}>
          <Text class="text-xs text-muted-foreground">{props.empty ?? "暂无数据"}</Text>
        </View>
      </If>
      <Each of={visible()} key="index">{(row, index) => (
        <View
          onPress={props.onRow ? () => props.onRow?.(row()) : undefined}
          style={{
            flexDirection: "row",
            paddingHorizontal: 12,
            alignItems: "center",
            height: 46,
            borderTopWidth: index() === 0 ? 0 : 1,
          }}
          class={props.selected?.(row()) ? "border-border bg-accent hover:bg-accent" : "border-border bg-background hover:bg-secondary"}
        >
          <Each of={props.columns}>{(column) => (
            <Text class="text-[13px] text-foreground" style={{ width: column().width, numberOfLines: 1 }}>
              {column().render(row())}
            </Text>
          )}</Each>
        </View>
      )}</Each>
      <If when={count() > size}>
        <View class="border-t border-border bg-secondary" style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between", padding: 8 }}>
          <Text class="text-xs text-muted-foreground">{`${current() * size + 1}–${Math.min(count(), (current() + 1) * size)} / ${count()}`}</Text>
          <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
            <Button label="上一页" variant="quiet" disabled={current() === 0} onPress={() => page.set(Math.max(0, current() - 1))} />
            <Text class="text-xs text-foreground">{current() + 1} / {last() + 1}</Text>
            <Button label="下一页" variant="quiet" disabled={current() === last()} onPress={() => page.set(Math.min(last(), current() + 1))} />
          </View>
        </View>
      </If>
    </View>
  );
}

export function StateView(props: { loading: boolean; error: string; children?: JSX.Element; empty?: boolean; emptyText?: string }): JSX.Element {
  return (
    <If
      when={props.loading}
      else={
        <If
          when={props.error !== ""}
          else={
            <If when={props.empty} else={props.children ?? <View />}>
              <View style={{ padding: 28, alignItems: "center" }}>
                <Text class="text-xs text-muted-foreground">{props.emptyText ?? "暂无数据"}</Text>
              </View>
            </If>
          }
        >
          <View class="rounded-(--radius) border border-destructive bg-card p-4" style={{ gap: 6 }}>
            <Text class="text-sm font-semibold text-destructive">网关请求失败</Text>
            <Text class="text-xs text-muted-foreground">{props.error}</Text>
          </View>
        </If>
      }
    >
      <View style={{ padding: 28, alignItems: "center" }}>
        <Text class="text-xs text-muted-foreground">加载中…</Text>
      </View>
    </If>
  );
}
