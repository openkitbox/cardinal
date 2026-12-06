//! Cardinal Console 的视觉原语。所有颜色走 theme.json 的 token；布局用
//! 固定/弹性混合，避免在 NSH 里依赖浏览器才有的 CSS。

import { type JSX, Overlay, Scroll, Text, View, signal, windowSize } from "nsh";
import { Input } from "nsh/base";
import { Button } from "./ui";

export type Tone = "primary" | "success" | "warning" | "danger" | "muted";

const tileTone: Record<Tone, string> = {
  primary: "bg-accent text-primary",
  success: "bg-card text-success",
  warning: "bg-card text-warning",
  danger: "bg-card text-destructive",
  muted: "bg-secondary text-muted-foreground",
};
const barTone: Record<Tone, string> = {
  primary: "bg-primary",
  success: "bg-success",
  warning: "bg-warning",
  danger: "bg-destructive",
  muted: "bg-muted-foreground",
};

/** 20×20 的图标底座。用文字符号而不是图标字体，跨平台输出一致。 */
export function IconTile(props: { glyph: string; tone?: Tone; size?: number }): JSX.Element {
  const tone = props.tone ?? "primary";
  const size = props.size ?? 24;
  return (
    <View
      style={{ width: size, height: size, borderRadius: 6, alignItems: "center", justifyContent: "center" }}
      class={tileTone[tone]}
    >
      <Text class="text-xs font-semibold">{props.glyph}</Text>
    </View>
  );
}

export function SectionHeading(props: { eyebrow: string; title: string; detail?: string; actions?: JSX.Element }): JSX.Element {
  return (
    <View style={{ flexDirection: "row", alignItems: "flex-end", gap: 12, marginBottom: 10 }}>
      <View style={{ flex: 1, gap: 2 }}>
        <Text class="text-base font-semibold text-foreground">{props.title}</Text>
        <If when={props.detail !== undefined}>
          <Text class="text-[11px] text-muted-foreground">{props.detail}</Text>
        </If>
      </View>
      {props.actions}
    </View>
  );
}

/** 细进度条：用于配额、额度、健康度。 */
export function Meter(props: { value: number; tone?: Tone; height?: number }): JSX.Element {
  const width = () => Math.max(0, Math.min(100, props.value));
  return (
    <View style={{ height: props.height ?? 5, borderRadius: 999, overflow: "hidden" }} class="bg-secondary">
      <View style={{ width: `${width()}%`, height: "100%", borderRadius: 999 }} class={barTone[props.tone ?? "primary"]} />
    </View>
  );
}

/** 右侧抽屉。本体是根视图上的 fixed overlay，列表继续留在原位。 */
export function Drawer(props: {
  open: boolean;
  title: string;
  detail?: string;
  onClose: () => void;
  children?: JSX.Element;
  footer?: JSX.Element;
  width?: number;
}): JSX.Element {
  return (
    <If when={props.open}>
      <Overlay
        testID="console-drawer"
        style={{ top: 0, right: 0, bottom: 0, width: Math.min(props.width ?? 440, Math.max(280, windowSize().width - 24)), borderLeftWidth: 1 }}
        class="border-border bg-popover"
        onPressOutside={props.onClose}
        onCancel={props.onClose}
      >
        <View style={{ flex: 1 }}>
          <View style={{ flexDirection: "row", alignItems: "flex-start", gap: 10, paddingHorizontal: 16, paddingTop: 16, paddingBottom: 12 }} class="border-b border-border">
            <View style={{ flex: 1, gap: 2 }}>
              <Text class="text-sm font-semibold text-foreground">{props.title}</Text>
              <If when={props.detail !== undefined}>
                <Text class="text-[11px] text-muted-foreground">{props.detail}</Text>
              </If>
            </View>
            <View onPress={props.onClose} style={{ paddingHorizontal: 6, paddingVertical: 3, borderRadius: 4 }} class="bg-secondary">
              <Text class="text-xs text-muted-foreground">关闭</Text>
            </View>
          </View>
          <Scroll style={{ flex: 1, padding: 16 }}>
            {props.children}
          </Scroll>
          <If when={props.footer !== undefined}>
            <View style={{ padding: 12 }} class="border-t border-border bg-secondary">
              {props.footer}
            </View>
          </If>
        </View>
      </Overlay>
    </If>
  );
}

/** 长列表选择器：输入即筛选，点选后收起。短列表仍用 OptionField。 */
export function SearchSelect(props: {
  label: string;
  value: string;
  options: readonly string[];
  onChange: (value: string) => void;
  placeholder?: string;
  width?: number;
}): JSX.Element {
  const query = signal("");
  const open = signal(false);
  const matches = () => props.options.filter((option) => option.toLowerCase().includes(query().toLowerCase().trim()));
  return (
    <View class="gap-1" style={{ width: props.width ?? 220, minWidth: 0 }}>
      <Text class="text-[11px] text-muted-foreground">{props.label}</Text>
      <View onPress={() => open.set(!open())} style={{ paddingHorizontal: 8, borderRadius: 6, borderWidth: 1, height: 30, justifyContent: "center" }} class="border-border bg-input">
        <Text class="text-xs text-foreground">{props.value || props.placeholder || "—"}</Text>
      </View>
      <If when={open()}>
        <View class="gap-1 rounded-(--radius) border border-border bg-popover p-2">
          <Input
            class="rounded-(--radius) border border-border bg-input text-foreground"
            style={{ paddingHorizontal: 8, paddingVertical: 5, fontSize: 12 }}
            placeholder="搜索…"
            value={query()}
            onChange={(event) => query.set(event.value)}
          />
          <Scroll style={{ maxHeight: 176 }}>
            <Each of={matches()}>{(option) => (
              <View
                onPress={() => { props.onChange(option()); query.set(""); open.set(false); }}
                style={{ paddingHorizontal: 8, paddingVertical: 6, borderRadius: 4 }}
                class={props.value === option() ? "bg-accent" : "bg-popover"}
              >
                <Text class="text-xs text-foreground">{option()}</Text>
              </View>
            )}</Each>
          </Scroll>
          <If when={matches().length === 0}>
            <Text class="text-[11px] text-muted-foreground">没有匹配项</Text>
          </If>
        </View>
      </If>
    </View>
  );
}

/** 列表项左侧的状态圆点。 */
export function StatusDot(props: { tone: Tone; label?: string }): JSX.Element {
  return (
    <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
      <View style={{ width: 7, height: 7, borderRadius: 4 }} class={barTone[props.tone]} />
      <If when={props.label !== undefined}>
        <Text class="text-[11px] text-muted-foreground">{props.label}</Text>
      </If>
    </View>
  );
}

export function EmptyState(props: { title: string; detail?: string; action?: JSX.Element }): JSX.Element {
  return (
    <View style={{ padding: 32, alignItems: "center", gap: 8 }}>
      <View style={{ width: 36, height: 36, borderRadius: 10, alignItems: "center", justifyContent: "center" }} class="bg-secondary">
        <Text class="text-sm text-muted-foreground">◇</Text>
      </View>
      <Text class="text-sm font-medium text-foreground">{props.title}</Text>
      <If when={props.detail !== undefined}>
        <Text class="text-[11px] text-muted-foreground">{props.detail}</Text>
      </If>
      {props.action}
    </View>
  );
}

export function ToolbarButton(props: { label: string; onPress: () => void; active?: boolean }): JSX.Element {
  return (
    <Button label={props.label} variant={props.active ? "primary" : "quiet"} onPress={props.onPress} />
  );
}
