//! Gateway keys: one table and inline editor. Plaintext is only displayed and
//! copied, never included in notifications or errors. Expiry days follow the
//! fixed GUI offset (or the current system offset); PATCH omits unchanged terms.

import { type JSX, Clipboard, Scroll, Text, View, signal } from "nsh";
import { Checkbox, DatePicker, Input, Select } from "nsh/base";
import { type Bootstrap, type Gateway, type GatewayKey, type UserRow } from "../api";
import { displayOffsetMinutes, displayTimestamp } from "../format";
import { notify } from "../toast";
import { Button, Card, PageBody, StateView } from "../ui";
import { usePageActions } from "../page_actions";

interface KeyDraft {
  id: number | null;
  label: string;
  userId: number | null;
  expiry: string;
  quota: string;
  aliases: string[] | null;
  enabled: boolean;
}

const columns = [
  { title: "Label", width: 96 }, { title: "归属", width: 64 },
  { title: "Key", width: 356 }, { title: "状态", width: 36 },
  { title: "过期时间", width: 72 }, { title: "已用 / 额度", width: 132 },
  { title: "创建时间", width: 108 }, { title: "最后使用", width: 108 },
  { title: "操作", width: 88 },
];
const tableWidth = columns.reduce((sum, column) => sum + column.width, 0) + 8 * 4 + 18;

function exactUsd(micros: number): string {
  const abs = Math.abs(micros);
  const fraction = String(abs % 1_000_000).padStart(6, "0").replace(/0{1,4}$/, "");
  return `${micros < 0 ? "-" : ""}$${Math.floor(abs / 1_000_000)}.${fraction}`;
}

function draftFrom(row: GatewayKey | undefined, ownerId: number | null, timezone?: string): KeyDraft {
  return row ? {
    id: row.id, label: row.label, userId: row.user_id,
    expiry: row.expires_at ? displayTimestamp(row.expires_at, timezone).slice(0, 10) : "",
    quota: row.quota_microus === null ? "" : (row.quota_microus / 1_000_000).toFixed(6),
    aliases: row.route_aliases ?? null, enabled: row.enabled,
  } : { id: null, label: "", userId: ownerId, expiry: "", quota: "", aliases: null, enabled: true };
}

function UserPicker(props: { users: UserRow[]; selected: number | null; filter?: boolean; onChange: (id: number | null) => void }): JSX.Element {
  const label = () => props.selected === null ? (props.filter ? "全部用户" : "owner（默认）") : props.users.find(user => user.id === props.selected)?.login ?? `#${props.selected}`;
  return <Select
    value={props.selected === null ? "" : String(props.selected)}
    items={[{ value: "", title: props.filter ? "全部用户" : "owner（默认）" }, ...props.users.map(user => ({ value: String(user.id), title: user.login }))]}
    onChange={({ value }) => props.onChange(value ? Number(value) : null)} cover={false}
    style={{ alignSelf: "flex-start" }} popupStyle={{ minWidth: 180, maxHeight: 240 }}
    popupClass="rounded-md border border-border bg-background p-1" itemClass="rounded-sm px-2 py-1 text-xs text-foreground focus:bg-accent selected:bg-secondary"
    trigger={<Button label={label()} variant="quiet" />}
  />;
}

function KeyInput(props: { value: string; onChange: (s: string) => void; placeholder?: string; width?: number; testID?: string; autoFocus?: boolean; height?: number }): JSX.Element {
  return <Input testID={props.testID} autoFocus={props.autoFocus} class="rounded-md border border-border bg-input text-foreground focus-visible:border-ring" style={{ height: props.height ?? 26, paddingHorizontal: 8, fontSize: 12, width: props.width, flex: props.width === undefined ? 1 : undefined, minWidth: 0 }} value={props.value} placeholder={props.placeholder} onChange={({ value }) => props.onChange(value)} />;
}

/** The picker owns calendar navigation; the editor owns only the ISO civil day. */
function ExpiryPicker(props: { value: string; timezone?: string; onChange: (day: string) => void }): JSX.Element {
  return <DatePicker
    value={props.value || null}
    onChange={({value}) => { if (value === null || typeof value === "string") props.onChange(value ?? ""); }}
    firstDayOfWeek={1}
    disabledMatcher={{before: displayTimestamp(new Date(Date.now()).toISOString(), props.timezone).slice(0, 10)}}
    accessibilityLabel="选择过期日期" previousAccessibilityLabel="上个月" nextAccessibilityLabel="下个月"
    cleanable clearButtonAccessibilityLabel="清除过期时间"
    style={{width:200}} offset={4}
    popupClass="rounded-md border border-border bg-popover p-3"
    calendarClass="gap-2" headerClass="flex-row items-center justify-between" rowClass="flex-row justify-between"
    itemClass="group h-8 min-w-8 items-center justify-center rounded-md text-xs text-foreground hover:bg-accent selected:bg-primary selected:text-primary-foreground data-outside:text-muted-foreground disabled:opacity-40"
    renderItem={item => <Text testID={item.kind === "day" ? `expiry-day-${item.date}` : undefined} class="text-xs group-selected:text-primary-foreground">{item.kind === "weekday" ? ["日","一","二","三","四","五","六"][item.value] : item.kind === "month" || item.kind === "monthToggle" ? `${item.value}月` : item.kind === "previous" ? "‹" : item.kind === "next" ? "›" : String(item.value)}</Text>}
    trigger={<View class="rounded-md border border-border bg-input" style={{height:22, flexDirection:"row", alignItems:"center", paddingHorizontal:8, gap:4}}><Text class={props.value ? "text-xs text-foreground" : "text-xs text-muted-foreground"} style={{flex:1}}>{props.value ? props.value.replace(/-/g,"/") : "永不过期"}</Text><If when={!props.value}><Text class="text-xs text-muted-foreground">▦</Text></If></View>}
    clearButtonStyle={{position:"absolute",right:4,width:20,height:20,justifyContent:"center",alignItems:"center"}}
    clearButton={<Text class="text-xs text-muted-foreground">×</Text>}
  />;
}

function FormRow(props: { label: string; children?: JSX.Element; top?: boolean }): JSX.Element {
  return <View style={{ flexDirection: "row", alignItems: props.top ? "flex-start" : "center", gap: 8 }}><Text class="text-xs text-muted-foreground" style={{ width: 72, flexShrink: 0 }}>{props.label}</Text>{props.children}</View>;
}

function Check(props: { label: string; checked: boolean; disabled?: boolean; onChange: (checked: boolean) => void }): JSX.Element {
  return <Checkbox checked={props.checked} disabled={props.disabled} onChange={({checked}) => props.onChange(checked)} class="flex-row items-center gap-1" style={{ alignSelf: "flex-start" }} indicatorClass="items-center justify-center rounded-sm border border-border bg-background checked:bg-primary checked:border-primary disabled:opacity-50" indicatorStyle={{width:13,height:13}} indicator={<Text style={{fontSize:11}} class="text-primary-foreground">{props.checked ? "✓" : ""}</Text>}><Text class={props.disabled ? "text-xs text-muted-foreground" : "text-xs text-foreground"}>{props.label}</Text></Checkbox>;
}

function Cell(props: { width: number; text: string; tone?: string; keyText?: boolean }): JSX.Element {
  return <Text class={props.tone ?? "text-muted-foreground"} style={{ width: props.width, flexShrink: 0, numberOfLines: 1, fontSize: props.keyText ? 11 : 12, fontFamily: props.keyText ? "monospace" : undefined }}>{props.text}</Text>;
}

function RowAction(props: { id: string; label: string; glyph: string; onPress: () => void; disabled?: boolean }): JSX.Element {
  return <View testID={props.id} role="button" accessibilityLabel={props.label} tooltip={<Text class="text-xs">{props.label}</Text>} onPress={props.disabled ? undefined : props.onPress} class="rounded-sm hover:bg-secondary" style={{ width: 24, height: 24, alignItems: "center", justifyContent: "center", opacity: props.disabled ? 0.5 : 1 }}>
    <If when={props.glyph === "copy"} else={<Text class="text-muted-foreground" style={{fontSize: 14}}>{props.glyph}</Text>}>
      <View style={{width: 14, height: 14}}>
        <View class="border border-muted-foreground rounded-sm" style={{position: "absolute", left: 1, top: 1, width: 9, height: 10}} />
        <View class="border border-muted-foreground bg-background rounded-sm" style={{position: "absolute", left: 4, top: 4, width: 9, height: 10}} />
      </View>
    </If>
  </View>;
}

export function KeysPage(props: { gateway: Gateway; bootstrap: () => Bootstrap | undefined; reload: () => void; timezone?: string; initialUserId?: number | null }): JSX.Element {
  const search = signal("");
  const userFilter = signal<number | null>(props.initialUserId ?? null);
  const users = signal<UserRow[]>([]);
  const draft = signal<KeyDraft | null>(null);
  const original = signal<KeyDraft | null>(null);
  const error = signal("");
  const busy = signal(false);
  const loadUsers = () => void props.gateway.users().then(page => users.set(page.items)).catch(() => notify("加载用户失败", "error"));
  loadUsers();
  const keys = () => props.bootstrap()?.gateway_keys ?? [];
  const rows = () => keys().filter(row => (userFilter() === null || row.user_id === userFilter()) && row.label.includes(search().trim()));
  const refresh = () => { loadUsers(); props.reload(); };
  const open = (row?: GatewayKey) => {
    if (busy()) return;
    const value = draftFrom(row, (users().find(user => user.login === "owner") ?? users()[0])?.id ?? null, props.timezone);
    error.set(""); original.set(value); draft.set(value);
  };
  const update = (change: Partial<KeyDraft>) => draft.update(value => value ? { ...value, ...change } : value);
  const close = () => { if (!busy()) { draft.set(null); error.set(""); } };
  const routes = () => props.bootstrap()?.routes.map(route => route.alias) ?? [];
  const staleRoutes = () => (draft()?.aliases ?? []).filter(alias => !routes().includes(alias));
  const toggleAlias = (alias: string, checked: boolean) => {
    const aliases = draft()?.aliases;
    if (aliases !== null && aliases !== undefined) update({ aliases: checked ? [...aliases, alias] : aliases.filter(item => item !== alias) });
  };
  const save = async () => {
    const value = draft(), before = original();
    if (!value || !before || busy()) return;
    const label = value.label.trim();
    if (!label) { error.set("label 不能为空"); return; }
    const body: Record<string, unknown> = { label };
    const creating = value.id === null;
    if (creating || value.expiry !== before.expiry) {
      const expiry = value.expiry.trim();
      if (expiry && (!/^\d{4}-\d{2}-\d{2}$/.test(expiry) || !Number.isFinite(Date.parse(`${expiry}T23:59:59Z`)) || new Date(`${expiry}T23:59:59Z`).toISOString().slice(0, 10) !== expiry)) { error.set("日期格式应为 YYYY-MM-DD"); return; }
      const instant = expiry ? Date.parse(`${expiry}T23:59:59Z`) - displayOffsetMinutes(props.timezone) * 60_000 : null;
      if (instant !== null && instant <= Date.now()) { error.set("过期时间必须晚于现在"); return; }
      body.expires_at = instant === null ? null : new Date(instant).toISOString().replace(".000Z", "Z");
    }
    if (creating || value.quota !== before.quota) body.quota_usd = value.quota.trim() || null;
    if (creating || value.aliases !== before.aliases) body.route_aliases = value.aliases;
    if (creating) body.user_id = value.userId;
    else if (value.enabled !== before.enabled) body.enabled = value.enabled;
    busy.set(true); error.set("");
    try {
      if (value.id === null) await props.gateway.createGatewayKey(body);
      else await props.gateway.patchGatewayKey(value.id, body);
      draft.set(null); notify(creating ? "密钥已创建" : "密钥已更新"); props.reload();
    } catch { error.set("保存 Key 失败"); }
    finally { busy.set(false); }
  };
  const toggle = async (row: GatewayKey) => {
    if (busy()) return;
    busy.set(true);
    try { await props.gateway.setGatewayKeyEnabled(row.id, !row.enabled); notify(row.enabled ? "Key 已暂停" : "Key 已启用"); props.reload(); }
    catch { notify("更新 Key 状态失败", "error"); }
    finally { busy.set(false); }
  };
  const copy = async (row: GatewayKey) => {
    try { if (await Clipboard.writeText(row.key) === "failed") notify("复制失败", "error"); }
    catch { notify("复制失败", "error"); }
  };
  usePageActions("密钥", () => <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
    <KeyInput value={search()} onChange={search.set} placeholder="搜索 label" width={130} />
    <UserPicker users={users()} selected={userFilter()} filter onChange={userFilter.set} />
    <View testID="key-new"><Button glyph="＋" label="新增 Key" variant="quiet" disabled={busy()} onPress={() => open()} /></View>
    <Button label="刷新" variant="quiet" onPress={refresh} />
  </View>);
  return <PageBody>
    <If when={draft() !== null}>
      <View testID="key-editor" class="rounded-md border border-border bg-card p-4" style={{ gap: 10 }}>
        <Text class="text-[13px] font-medium text-foreground">{draft()?.id === null ? "新增 Key" : "编辑 Key"}</Text>
        <If when={draft()?.id === null}><FormRow label="归属用户"><UserPicker users={users()} selected={draft()?.userId ?? null} onChange={id => update({ userId: id })} /></FormRow></If>
        <FormRow label="Label"><KeyInput testID="key-label" autoFocus value={draft()?.label ?? ""} onChange={label => update({ label })} placeholder="label（标识 key 的归属）" /></FormRow>
        <FormRow label="可见路由" top>
          <View style={{ gap: 6, flex: 1, minWidth: 0 }}>
            <View style={{ flexDirection: "row", gap: 8 }}>
              <Button label="继承用户权限" variant="quiet" onPress={() => update({ aliases: null })} />
              <Button label="自定义白名单" variant="quiet" onPress={() => { if (draft()?.aliases === null) update({aliases: []}); }} />
            </View>
            <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
              <Each of={routes()}>{alias => <Check label={alias()} checked={draft()?.aliases?.includes(alias()) ?? false} disabled={draft()?.aliases === null} onChange={checked => toggleAlias(alias(), checked)} />}</Each>
              <Each of={staleRoutes()}>{alias => <Check label={`${alias()}（已删除）`} checked onChange={checked => toggleAlias(alias(), checked)} />}</Each>
            </View>
            <If when={draft()?.aliases?.length === 0}><Text class="text-xs text-destructive">该 Key 将不能调用任何路由</Text></If>
          </View>
        </FormRow>
        <FormRow label="过期时间"><ExpiryPicker value={draft()?.expiry ?? ""} timezone={props.timezone} onChange={expiry => update({expiry})} /><Text class="text-xs text-muted-foreground">所选日期 23:59:59（界面时区）</Text></FormRow>
        <FormRow label="额度 USD"><KeyInput testID="key-quota" value={draft()?.quota ?? ""} onChange={quota => update({quota})} placeholder="不限（USD，如 10 或 0.5）" width={200} /></FormRow>
        <If when={draft()?.id !== null}><FormRow label="状态"><Check label="启用" checked={draft()?.enabled ?? false} onChange={enabled => update({enabled})} /></FormRow></If>
        <If when={error() !== ""}><Text class="text-xs text-destructive">{error()}</Text></If>
        <View style={{ flexDirection: "row", gap: 4 }}><Button label={busy() ? "保存中…" : "保存"} variant="primary" disabled={busy()} onPress={() => void save()} /><Button label="取消" variant="ghost" onPress={close} /></View>
      </View>
    </If>
    <StateView loading={props.bootstrap() === undefined} error="" >
      <If when={rows().length === 0} else={
        <Scroll testID="key-scroll" horizontal style={{ height: 34 + rows().length * 40 + 2, minWidth: 0 }}>
          <View testID="key-table" class="rounded-md border border-border bg-background" style={{ minWidth: tableWidth, flexShrink: 0 }}>
            <View class="border-b border-border" style={{ height: 34, flexDirection: "row", alignItems: "center", paddingHorizontal: 8, gap: 4 }}>
              <Each of={columns}>{column => <Cell width={column().width} text={column().title} />}</Each>
            </View>
            <Each of={rows()}>{row => <View class="border-b border-border" style={{ height: 40, flexDirection: "row", alignItems: "center", paddingHorizontal: 8, gap: 4 }}>
              <Cell width={96} text={row().label} tone="text-foreground" />
              <Cell width={64} text={row().login} />
              <Cell width={356} text={row().key} keyText />
              <Cell width={36} text={row().enabled ? "启用" : "暂停"} tone={row().enabled ? "text-success" : "text-destructive"} />
              <Cell width={72} text={row().expires_at ? displayTimestamp(row().expires_at, props.timezone).slice(0, 10) : "永不过期"} tone={row().expires_at && Date.parse(row().expires_at ?? "") <= Date.now() ? "text-destructive" : "text-muted-foreground"} />
              <Cell width={132} text={`${exactUsd(row().spent_microus)} / ${row().quota_microus === null ? "不限" : exactUsd(row().quota_microus ?? 0)}`} tone={row().quota_microus !== null && row().spent_microus >= (row().quota_microus ?? 0) ? "text-destructive" : "text-muted-foreground"} />
              <Cell width={108} text={displayTimestamp(row().created_at, props.timezone).slice(0, 16)} />
              <Cell width={108} text={displayTimestamp(row().last_used_at, props.timezone).slice(0, 16)} />
              <View style={{ width: 88, flexShrink: 0, flexDirection: "row", gap: 4 }}>
                <RowAction id={`key-copy-${row().id}`} label="复制完整 Key" glyph="copy" onPress={() => void copy(row())} />
                <RowAction id={`key-edit-${row().id}`} label="编辑" glyph="✏" disabled={busy()} onPress={() => open(row())} />
                <RowAction id={`key-toggle-${row().id}`} label={row().enabled ? "暂停" : "启用"} glyph={row().enabled ? "Ⅱ" : "▷"} disabled={busy()} onPress={() => void toggle(row())} />
              </View>
            </View>}</Each>
          </View>
        </Scroll>
      }><Card title={keys().length === 0 ? "暂无 Key" : "没有匹配的 Key"}><Text class="text-xs text-muted-foreground">{keys().length === 0 ? "点右上角「新增 Key」创建。" : "换个用户或搜索词试试。"}</Text></Card></If>
    </StateView>
  </PageBody>;
}
