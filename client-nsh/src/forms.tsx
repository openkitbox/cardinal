//! Shared form primitives for the management editors. Deliberately compact:
//! dense rows, 12px inputs and inline errors.

import { type JSX, Text, View, keymap } from "nsh";
import { Input } from "nsh/base";
import { Badge, Button } from "./ui";

export function Field(props: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  masked?: boolean;
  width?: number;
  multiline?: boolean;
}): JSX.Element {
  return (
    <View class="gap-1" style={{ width: props.width ?? 200, minWidth: 0 }}>
      <Text class="text-[11px] text-muted-foreground">{props.label}</Text>
      <Input
        class="rounded-(--radius) border border-border bg-input text-foreground"
        style={{ paddingHorizontal: 8, paddingVertical: 4, fontSize: 13, height: props.multiline ? 72 : 30 }}
        value={props.value}
        placeholder={props.placeholder}
        masked={props.masked}
        multiline={props.multiline}
        onChange={(event) => props.onChange(event.value)}
      />
    </View>
  );
}

/** Short option lists become segmented pills; long ones stay a cycling button.
 *  Both are plain views, so they behave the same on every NSH target and in
 *  headless tests — no native popover to keep in sync. */
export function OptionField(props: {
  label: string;
  value: string;
  options: readonly string[];
  onChange: (value: string) => void;
  width?: number;
}): JSX.Element {
  const segmented = props.options.length <= 5 && props.options.every((option) => option.length <= 12);
  const next = () => {
    const index = props.options.indexOf(props.value);
    props.onChange(props.options[(index + 1) % props.options.length] ?? props.options[0] ?? "");
  };
  return (
    <View class="gap-1" style={{ width: props.width ?? 160, minWidth: 0 }}>
      <Text class="text-[11px] text-muted-foreground">{props.label}</Text>
      <If when={segmented}>
        <View style={{ flexDirection: "row", gap: 2 }} class="rounded-(--radius) border border-border bg-secondary p-0.5">
          <Each of={props.options}>{(option) => (
            <View
              onPress={() => props.onChange(option())}
              style={{ flexGrow: 1, paddingHorizontal: 4, height: 26, borderRadius: 4, alignItems: "center", justifyContent: "center" }}
              class={props.value === option() ? "bg-background" : "bg-secondary"}
            >
              <Text style={{ numberOfLines: 1 }} class={props.value === option() ? "text-xs text-foreground" : "text-xs text-muted-foreground"}>
                {option()}
              </Text>
            </View>
          )}</Each>
        </View>
      </If>
      <If when={!segmented}>
        <View onPress={next} class="rounded-(--radius) border border-border bg-input px-2 py-1.5" style={{ minHeight: 30 }}>
          <Text class="text-xs text-foreground">{props.value || "—"}</Text>
        </View>
      </If>
    </View>
  );
}

export function FormPanel(props: {
  title: string;
  detail?: string;
  error?: string;
  busy?: boolean;
  onCancel: () => void;
  onSave: () => void;
  extra?: JSX.Element;
  children?: JSX.Element;
}): JSX.Element {
  keymap.bind("escape", () => { if (!props.busy) props.onCancel(); });
  return (
    <View class="gap-4 rounded-(--radius-card) border border-border bg-card p-4">
      <View style={{ flexDirection: "row", alignItems: "center", gap: 10 }}>
        <View style={{ flex: 1, gap: 2 }}>
          <Text class="text-sm font-semibold text-foreground">{props.title}</Text>
          <If when={props.detail !== undefined}>
            <Text class="text-[11px] text-muted-foreground">{props.detail}</Text>
          </If>
        </View>
        {props.extra}
      </View>
      {props.children}
      <If when={props.error !== undefined && props.error !== ""}>
        <Text class="text-xs text-destructive">{props.error}</Text>
      </If>
      <View style={{ flexDirection: "row", gap: 8 }}>
        <Button label={props.busy ? "保存中…" : "保存"} onPress={props.onSave} disabled={props.busy} />
        <Button label="取消" variant="quiet" onPress={props.onCancel} />
      </View>
    </View>
  );
}

export function StatusBadge(props: { enabled: boolean; on?: string; off?: string }): JSX.Element {
  return <Badge label={props.enabled ? (props.on ?? "启用") : (props.off ?? "停用")} tone={props.enabled ? "ok" : "muted"} />;
}
