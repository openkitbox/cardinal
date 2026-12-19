//! Search is local. Filtering never changes the selection or the account draft.
import { computed, type JSX, Scroll, signal, Text, View } from "nsh";
import { Input } from "nsh/base";
import type { Provider } from "../api";
import { Brand } from "./account_cards";
import { providerChoices, type ProviderSelection } from "./catalog";

function PickerRow(props: {
  id: string;
  name: string;
  label: string;
  selected: boolean;
  onPress: () => void;
}): JSX.Element {
  return <View
    testID={props.id}
    role="button"
    accessibilityLabel={props.label}
    onPress={props.selected ? undefined : props.onPress}
    class={props.selected ? "rounded-md bg-accent" : "rounded-md hover:bg-secondary"}
    style={{ flexDirection: "row", alignItems: "center", height: 30, flexShrink: 0, paddingHorizontal: 8, gap: 8 }}
  >
    <Brand name={props.name} />
    <Text class={props.selected ? "text-[13px] font-semibold text-primary" : "text-[13px] text-foreground"} style={{ flex: 1, numberOfLines: 1 }}>
      {props.label}
    </Text>
    <If when={props.selected}><Text class="text-xs text-primary">✓</Text></If>
  </View>;
}

export function ProviderPicker(props: {
  providers: readonly Provider[];
  selection: ProviderSelection;
  onSelect: (selection: ProviderSelection) => void;
}): JSX.Element {
  const search = signal("");
  const choices = computed(() => providerChoices(props.providers, search()));
  return <View testID="provider-picker" class="border-r border-border" style={{ width: 190, flexShrink: 0, minHeight: 0, padding: 8, gap: 6 }}>
    <Input
      testID="provider-search"
      placeholder="搜索供应商"
      value={search()}
      onChange={e => search.set(e.value)}
      class="rounded-md border border-border bg-input text-foreground"
      style={{ width: "100%", height: 28, flexShrink: 0, paddingHorizontal: 8, fontSize: 12 }}
    />
    <Scroll testID="provider-scroll" style={{ flex: 1, minHeight: 0 }}>
      <View style={{ width: "100%" }}>
        <Each of={choices().brands} key={b => b.key}>{brand => <PickerRow
          id={`provider-${brand().key}`} name={brand().key} label={brand().label}
          selected={props.selection === brand().key} onPress={() => props.onSelect(brand().key)}
        />}</Each>
        <If when={choices().custom.length > 0}>
          <Text class="text-[11px] text-muted-foreground" style={{ paddingHorizontal: 8, paddingVertical: 6 }}>自定义供应商</Text>
          <Each of={choices().custom} key={p => p.id}>{row => <PickerRow
            id={`provider-custom-${row().id}`} name={row().name} label={row().name}
            selected={props.selection === row().id} onPress={() => props.onSelect(row().id)}
          />}</Each>
        </If>
        <If when={!choices().brands.length && !choices().custom.length}>
          <Text class="text-xs text-muted-foreground" style={{ padding: 8 }}>未找到供应商</Text>
        </If>
      </View>
    </Scroll>
    <View class="border-t border-border" style={{ paddingTop: 6, flexShrink: 0 }}>
      <PickerRow id="provider-custom-new" name="＋" label="新建自定义供应商" selected={props.selection === "custom"} onPress={() => props.onSelect("custom")} />
    </View>
  </View>;
}
