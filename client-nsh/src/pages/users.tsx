//! Users and pricing groups. The shell owns the toolbar; this page owns its
//! filters, editable drafts, and list refreshes. Ledger writes remain separate.
import { type JSX, Clipboard, Text, View, effect, signal } from "nsh";
import { Checkbox, Input, Select } from "nsh/base";
import { type Bootstrap, type Gateway, type GroupRow, type UserRow } from "../api";
import { displayTimestamp, errorText } from "../format";
import { notify } from "../toast";
import { FormPanel } from "../forms";
import { Button, PageBody, StateView } from "../ui";
import { usePageActions } from "../page_actions";


interface UserDraft {
  original: UserRow | null;
  login: string;
  displayName: string;
  groupId: number | null;
  rate: string;
  override: boolean;
  concurrent: string;
  routes: string[] | null;
  enabled: boolean;
}
interface GroupDraft {
  original: GroupRow | null;
  name: string;
  rate: string;
  routes: string[] | null;
}
export function rateLabel(value: number | null | undefined): string {
  return value == null ? "—" : `${value / 10000}×`;
}
export function balanceLabel(value: number | null | undefined, exact = false): string {
  if (value == null) return "—";
  const magnitude = exact ? Math.abs(value) : Math.round(Math.abs(value) / 100) * 100;
  const fraction = String(magnitude % 1000000).padStart(6, "0").replace(/0+$/, "").padEnd(2, "0");
  return `${value < 0 && magnitude ? "-" : ""}$${Math.floor(magnitude / 1000000)}.${fraction}`;
}
export function userTime(value?: string, timezone?: string): string {
  const formatted = displayTimestamp(value, timezone);
  return /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(formatted) ? formatted.slice(0,16) : formatted;
}
function groupLabel(name: string): string { return name === "internal" ? "internal（内部免费）" : name; }
function parseRate(value: string): number | null {
  const text = value.trim();
  if (!/^\d+(?:\.\d{1,4})?$/.test(text) || Number(text) > 100) return null;
  return Math.round(Number(text) * 10000);
}
function sameRoutes(a: string[] | null, b: string[] | null): boolean {
  return a === b || (a !== null && b !== null && a.length === b.length && a.every((v, i) => v === b[i]));
}
function toggled(routes: string[] | null, alias: string, checked: boolean): string[] | null {
  if (routes === null) return null;
  return checked ? [...routes.filter((v) => v !== alias), alias] : routes.filter((v) => v !== alias);
}
function InlineInput(props: { value: string; onChange: (value: string) => void; width: number; placeholder?: string; disabled?: boolean }): JSX.Element {
  return <Input class="rounded-md border border-border bg-input text-foreground" style={{ width: props.width, height: 30, paddingHorizontal: 8, fontSize: 12, opacity: props.disabled ? 0.5 : 1 }} value={props.value} placeholder={props.placeholder} readonly={!!props.disabled} onChange={(e) => props.onChange(e.value)} />;
}
export function EditorRow(props: { label: string; children?: JSX.Element }): JSX.Element {
  return <View style={{ flexDirection: "row", alignItems: "center", gap: 8, flexWrap: "wrap" }}><Text class="text-xs text-muted-foreground" style={{ width: 100 }}>{props.label}</Text>{props.children}</View>;
}
function Segments(props: { items: string[]; value: string; onChange: (value: string) => void; idPrefix: string }): JSX.Element {
  return <View class="rounded-md bg-secondary" style={{ flexDirection: "row", padding: 1, gap: 2, flexShrink: 0 }}><Each of={props.items}>{(item, index) => <Button testID={`${props.idPrefix}-${index()}`} label={item()} variant="segment" selected={props.value === item()} onPress={() => props.onChange(item())}/>}</Each></View>;
}
function GroupPicker(props: { groups: GroupRow[]; selected: number | null; onChange: (id: number | null) => void; filter?: boolean }): JSX.Element {
  const options = () => [...(props.filter ? [{ value: "all", title: "全部用户组" }] : []), ...props.groups.map((group) => ({ value: String(group.id), title: groupLabel(group.name) }))];
  const label = () => props.selected == null ? (props.filter ? "全部用户组" : "请选择用户组") : groupLabel(props.groups.find(g => g.id === props.selected)?.name ?? `#${props.selected}`);
  return <Select testID={props.filter ? "users-group-filter" : "user-group-picker"} items={options()} value={props.selected == null ? (props.filter ? "all" : null) : String(props.selected)} onChange={e => props.onChange(e.value === null || e.value === "all" ? null : Number(e.value))} cover={false} popupClass="rounded-md border border-border bg-background" itemClass="p-2 hover:bg-accent" itemStyle={{fontSize:12}} trigger={<Button label={label()} variant="quiet" />} />;
}
function Check(props: { label: string; checked: boolean; disabled?: boolean; onChange: (checked: boolean) => void }): JSX.Element {
  return <Checkbox checked={props.checked} disabled={props.disabled} onChange={e=>props.onChange(e.checked)} style={{flexDirection:"row",alignItems:"center",gap:5,opacity:props.disabled?0.6:1}} indicatorClass={props.checked?"rounded-sm border border-primary bg-primary":"rounded-sm border border-border bg-background"} indicatorStyle={{width:14,height:14,alignItems:"center",justifyContent:"center"}} indicator={<If when={props.checked}><Text class="text-[11px] text-primary-foreground">✓</Text></If>}><Text class="text-xs text-foreground">{props.label}</Text></Checkbox>;
}
function RoutePicker(props: { routes: string[] | null; aliases: string[]; group?: boolean; onChange: (routes: string[] | null) => void }): JSX.Element {
  const options = () => [...props.aliases, ...(props.routes ?? []).filter(alias => !props.aliases.includes(alias))];
  return <EditorRow label={props.group ? "默认可见路由" : "可见路由"}><View style={{flex:1,minWidth:0,gap:8}}>
    <If when={!props.group}><View style={{flexDirection:"row",gap:8}}><Button label="继承用户组" variant={props.routes === null ? "primary" : "quiet"} onPress={() => props.onChange(null)} /><Button label="自定义白名单" variant={props.routes !== null ? "primary" : "quiet"} onPress={() => props.onChange(props.routes ?? [])} /></View></If>
    <View style={{flexDirection:"row",flexWrap:"wrap",gap:12,alignItems:"center"}}>
      <If when={props.group}><Check label="全部路由" checked={props.routes === null} onChange={checked=>props.onChange(checked ? null : [])}/></If>
      <Each of={options()}>{alias=><Check label={props.aliases.includes(alias()) ? alias() : `${alias()}（已删除）`} checked={(!!props.group && props.routes === null) || (props.routes?.includes(alias()) ?? false)} disabled={props.routes===null} onChange={checked=>props.onChange(toggled(props.routes,alias(),checked))}/>}</Each>
    </View>
    <If when={!props.group && props.routes?.length === 0}><Text class="text-xs text-destructive">该用户将不能调用任何路由</Text></If>
  </View></EditorRow>;
}

const userWidths = [110, 0, 122, 96, 96, 44, 44, 108, 64];
const groupWidths = [160, 72, 0, 56, 40];
export function UserCell(props: { width: number; value?: string; tone?: string; wrap?: boolean; children?: JSX.Element }): JSX.Element {
  return <View style={props.width ? { width: props.width, flexShrink: 0 } : { flex: 1, minWidth: 0 }}><If when={props.value !== undefined}><Text class={`text-xs ${props.tone ?? "text-muted-foreground"}`} style={props.wrap ? {} : {numberOfLines:1}}>{props.value}</Text></If>{props.children}</View>;
}
export function TableHeader(props: { widths: number[]; labels: string[] }): JSX.Element {
  return <View class="border-b border-border" style={{flexDirection:"row",alignItems:"center",height:34,paddingHorizontal:12,gap:12}}><Each of={props.labels}>{(label,index)=><UserCell width={props.widths[index()] ?? 0} value={label()} />}</Each></View>;
}
function ActionIcon(props: { id: string; label: string; glyph: string; onPress: () => void }): JSX.Element {
  return <View testID={props.id} accessibilityLabel={props.label} tooltip={props.label} onPress={props.onPress} class="rounded hover:bg-secondary" style={{width:28,height:24,alignItems:"center",justifyContent:"center"}}><Text class="text-xs text-muted-foreground">{props.glyph}</Text></View>;
}

export function UsersPage(props: { gateway: Gateway; reload: () => void; bootstrap?: () => Bootstrap | undefined; timezone?: string; onShowKeys?: (id: number) => void }): JSX.Element {
  const users = signal<UserRow[]>([]), groups = signal<GroupRow[]>([]);
  const loading = signal(true), loadError = signal(""), error = signal(""), busy = signal(false);
  const segment = signal("用户"), search = signal(""), status = signal("全部"), groupFilter = signal<number | null>(null);
  const page = signal(0), userDraft = signal<UserDraft | null>(null), groupDraft = signal<GroupDraft | null>(null);
  const detailId = signal<number | null>(null), confirmInternal = signal(false);
  const ledgerRevision = signal(0);
  const fallback = signal<Bootstrap | undefined>(undefined);
  const bootstrap = () => props.bootstrap?.() ?? fallback();
  const aliases = () => bootstrap()?.routes.map(route=>route.alias) ?? [];
  const detail = () => users().find(user=>user.id===detailId());
  const load = async () => {
    loading.set(true);
    loadError.set("");
    ledgerRevision.update(value=>value+1);
    try {
      const [u,g] = await Promise.all([props.gateway.users(),props.gateway.groups(), props.bootstrap ? Promise.resolve() : props.gateway.bootstrap().then(fallback.set)]);
      users.set(u.items); groups.set(g.items);
    } catch (cause) { loadError.set(errorText(cause)); } finally { loading.set(false); }
  };
  void load();
  const ensureBootstrap = () => { if (!bootstrap()) void props.gateway.bootstrap().then(fallback.set).catch(cause=>error.set(errorText(cause))); };
  const filtered = () => users().filter(user=>(status()==="全部" || user.enabled===(status()==="启用")) && (groupFilter()===null || user.group_id===groupFilter()) && (!search().trim() || user.login.includes(search().trim())));
  const last = () => Math.max(0, Math.ceil(filtered().length/25)-1);
  const current = () => Math.min(page(),last());
  const visible = () => filtered().slice(current()*25,(current()+1)*25);
  const updateUser = (patch: Partial<UserDraft>) => userDraft.update(d=>d ? {...d,...patch}:d);
  const updateGroup = (patch: Partial<GroupDraft>) => { confirmInternal.set(false); groupDraft.update(d=>d ? {...d,...patch}:d); };
  const editUser = (row?: UserRow) => {
    if(busy())return; error.set(""); ensureBootstrap();
    userDraft.set({original:row??null,login:row?.login??"",displayName:row?.display_name??"",groupId:row?.group_id??null,rate:row?.rate_bp==null?"":String(row.rate_bp/10000),override:row?.rate_bp!=null,concurrent:row?.max_concurrent==null?"":String(row.max_concurrent),routes:row?.route_aliases??null,enabled:row?.enabled??true});
  };
  const editGroup = (row?: GroupRow) => {
    if(busy())return; error.set(""); confirmInternal.set(false); ensureBootstrap(); groupDraft.set({original:row??null,name:row?.name??"",rate:String((row?.rate_bp??10000)/10000),routes:row?.route_aliases??null});
  };
  const saveUser = async () => {
    const draft=userDraft(); if(!draft || busy()) return;
    const original=draft.original, login=draft.login.trim(), display=draft.displayName.trim(), rate=draft.override?parseRate(draft.rate):null;
    const concurrent=draft.concurrent.trim()?Number(draft.concurrent):null;
    if (!login) {error.set("登录名不能为空");return;}
    if (draft.groupId===null) {error.set("请选择用户组");return;}
    if (draft.override && rate===null) {error.set("倍率须为 0–100，最多 4 位小数");return;}
    if ((concurrent===null && original?.max_concurrent!=null) || (concurrent!==null && (!/^\d+$/.test(draft.concurrent.trim()) || !Number.isInteger(concurrent) || concurrent<=0 || concurrent>2147483647))) {error.set("并发上限须为正整数");return;}
    const body:Record<string,unknown>={};
    if(!original || display!==(original.display_name??""))body.display_name=display;
    if(!original || draft.groupId!==original.group_id)body.group_id=draft.groupId;
    if(!original || rate!==(original.rate_bp??null))body.rate_bp=rate;
    if(concurrent!==null && (!original || concurrent!==original.max_concurrent))body.max_concurrent=concurrent;
    if(!original || !sameRoutes(draft.routes,original.route_aliases??null))body.route_aliases=draft.routes;
    if(original && original.enabled!==draft.enabled)body.enabled=draft.enabled;
    busy.set(true); error.set("");
    try {if(original){if(Object.keys(body).length)await props.gateway.patchUser(original.id,body);}else await props.gateway.createUser({...body,login});userDraft.set(null);notify("用户已保存");await load();props.reload();}
    catch(cause){error.set(errorText(cause));}finally{busy.set(false);}
  };
  const saveGroup = async () => {
    const draft=groupDraft();if(!draft || busy())return;
    const name=draft.name.trim(),rate=parseRate(draft.rate), original=draft.original;
    if(!name){error.set("用户组名称不能为空");return;}
    if(rate===null){error.set("倍率须为 0–100，最多 4 位小数");return;}
    if(draft.routes?.length===0){error.set("至少勾选一条路由，或选「全部路由」");return;}
    const pricingChanged=!original || rate!==original.rate_bp, routesChanged=!original || !sameRoutes(draft.routes,original.route_aliases??null);
    if(original?.name==="internal" && (pricingChanged||routesChanged) && !confirmInternal()){confirmInternal.set(true);return;}
    const body:Record<string,unknown>={};if(!original||name!==original.name)body.name=name;if(pricingChanged)body.rate_bp=rate;if(routesChanged)body.route_aliases=draft.routes;
    busy.set(true);error.set("");
    try{if(original){if(Object.keys(body).length)await props.gateway.patchGroup(original.id,body);}else await props.gateway.createGroup(body);groupDraft.set(null);notify("用户组已保存");await load();props.reload();}
    catch(cause){error.set(errorText(cause));}finally{busy.set(false);}
  };
  usePageActions("用户",()=> <View style={{flexDirection:"row",flexWrap:"wrap",justifyContent:"flex-end",gap:6,alignItems:"center",flexShrink:1,minWidth:0}}>
    <Segments idPrefix="users-segment" items={["用户","用户组"]} value={segment()} onChange={segment.set} />
    <If when={segment()==="用户"}><InlineInput width={110} value={search()} placeholder="搜索登录名" onChange={v=>{search.set(v);page.set(0);}} /><GroupPicker groups={groups()} selected={groupFilter()} filter onChange={id=>{groupFilter.set(id);page.set(0);}} /><Segments idPrefix="users-status" items={["全部","启用","停用"]} value={status()} onChange={v=>{status.set(v);page.set(0);}} /></If>
    <Button label={segment()==="用户"?"新增用户":"新增用户组"} variant="quiet" onPress={()=>segment()==="用户"?editUser():editGroup()} /><Button label="刷新" variant="quiet" onPress={()=>{void load();props.reload();}} />
  </View>);
  return <PageBody>
    <If when={segment()==="用户"}>
      <If when={userDraft()!==null}><FormPanel title={userDraft()?.original?"编辑用户":"新增用户"} error={error()} busy={busy()} onCancel={()=>{if(!busy())userDraft.set(null);}} onSave={()=>void saveUser()}>
        <EditorRow label="登录名"><InlineInput width={220} placeholder="登录名（创建后不可改）" value={userDraft()?.login??""} disabled={userDraft()?.original!=null} onChange={v=>updateUser({login:v})} /></EditorRow>
        <EditorRow label="显示名"><InlineInput width={220} placeholder="显示名（可选）" value={userDraft()?.displayName??""} onChange={v=>updateUser({displayName:v})} /></EditorRow>
        <EditorRow label="用户组"><GroupPicker groups={groups()} selected={userDraft()?.groupId??null} onChange={id=>updateUser({groupId:id})}/></EditorRow>
        <EditorRow label="倍率"><Button label="继承组倍率" variant={!userDraft()?.override?"primary":"quiet"} onPress={()=>updateUser({override:false})}/><Button label="自定义倍率" variant={userDraft()?.override?"primary":"quiet"} onPress={()=>updateUser({override:true})}/><If when={userDraft()?.override} else={<Text class="text-xs text-muted-foreground">{`组倍率 ${rateLabel(groups().find(g=>g.id===userDraft()?.groupId)?.rate_bp)}`}{userDraft()?.original?.rate_bp!=null?"（保存后清除覆盖）":""}</Text>}><InlineInput width={120} value={userDraft()?.rate??""} onChange={v=>updateUser({rate:v})} /><Text class="text-xs text-muted-foreground">×</Text></If></EditorRow>
        <RoutePicker routes={userDraft()?.routes??null} aliases={aliases()} onChange={routes=>updateUser({routes})}/>
        <EditorRow label="并发上限"><InlineInput width={120} value={userDraft()?.concurrent??""} placeholder="默认 4" onChange={v=>updateUser({concurrent:v})}/></EditorRow>
        <If when={userDraft()?.original!=null}><EditorRow label="状态"><Check label="启用" checked={userDraft()?.enabled??true} onChange={enabled=>updateUser({enabled})}/></EditorRow></If>
      </FormPanel></If>
      <Each of={detail()?[detail()!]:[]} key={user=>user.id}>{user=><UserLedger gateway={props.gateway} user={user()} timezone={props.timezone} revision={ledgerRevision()} parentLoading={loading()} parentError={loadError()} onClose={()=>detailId.set(null)} onChanged={async()=>{await load();props.reload();}} onShowKeys={props.onShowKeys}/>}</Each>
      <StateView loading={loading()} error={loadError()} empty={filtered().length===0} emptyText={users().length===0?"暂无用户":"没有匹配的用户"}>
        <View testID="user-table" class="rounded-md border border-border bg-background" style={{minWidth:810}}>
          <TableHeader widths={userWidths} labels={["登录名","显示名","用户组","倍率","余额","状态","并发","创建时间","操作"]}/>
          <Each of={visible()}>{row=><View class={detailId()===row().id?"border-b border-border bg-accent":"border-b border-border"} style={{flexDirection:"row",alignItems:"center",paddingHorizontal:12,gap:12,height:40}}>
            <UserCell width={110} value={row().login} tone="text-foreground"/><UserCell width={0} value={row().display_name??""}/><UserCell width={122} value={groupLabel(row().group_name??groups().find(g=>g.id===row().group_id)?.name??"—")}/>
            <UserCell width={96}><View style={{flexDirection:"row",alignItems:"center",gap:4}}><Text class="text-xs text-muted-foreground">{rateLabel(row().rate_bp??row().group_rate_bp??groups().find(g=>g.id===row().group_id)?.rate_bp)}</Text><If when={row().rate_bp!=null}><View class="rounded-sm bg-secondary" style={{paddingHorizontal:4}}><Text class="text-[10px] text-foreground">覆盖</Text></View></If></View></UserCell>
            <UserCell width={96} value={balanceLabel(row().balance_microus)} tone={row().balance_microus!=null&&row().balance_microus!<=0?"text-destructive":"text-foreground"}/><UserCell width={44} value={row().enabled?"启用":"停用"} tone={row().enabled?"text-success":"text-destructive"}/><UserCell width={44} value={String(row().max_concurrent??"—")}/><UserCell width={108} value={userTime(row().created_at,props.timezone)}/>
            <UserCell width={64}><View style={{flexDirection:"row",gap:4}}><ActionIcon id={`edit-user-${row().id}`} label="编辑" glyph="✎" onPress={()=>editUser(row())}/><ActionIcon id={`ledger-user-${row().id}`} label={detailId()===row().id?"收起流水":"流水与对账"} glyph="▤" onPress={()=>{ensureBootstrap();detailId.set(detailId()===row().id?null:row().id);}}/></View></UserCell>
          </View>}</Each>
          <If when={last()>0}><View style={{flexDirection:"row",alignItems:"center",justifyContent:"space-between",padding:8}}><Text class="text-xs text-muted-foreground">{`${current()*25+1}–${Math.min(filtered().length,(current()+1)*25)} / ${filtered().length}`}</Text><View style={{flexDirection:"row",gap:8,alignItems:"center"}}><Button label="上一页" variant="quiet" disabled={current()===0} onPress={()=>page.set(current()-1)}/><Text class="text-xs text-muted-foreground">{`${current()+1} / ${last()+1}`}</Text><Button label="下一页" variant="quiet" disabled={current()===last()} onPress={()=>page.set(current()+1)}/></View></View></If>
        </View>
      </StateView>
    </If>
    <If when={segment()==="用户组"}>
      <If when={groupDraft()!==null}><FormPanel title={groupDraft()?.original?(groupDraft()?.original?.name==="internal"?"编辑用户组（内部免费）":"编辑用户组"):"新增用户组"} error={error()} busy={busy()} onCancel={()=>{if(!busy())groupDraft.set(null);}} onSave={()=>void saveGroup()}>
        <EditorRow label="组名"><InlineInput width={220} value={groupDraft()?.name??""} onChange={v=>updateGroup({name:v})}/></EditorRow><EditorRow label="倍率"><InlineInput width={140} value={groupDraft()?.rate??""} onChange={v=>updateGroup({rate:v})}/><Text class="text-xs text-muted-foreground">× 金额，0 = 免费，最多 4 位小数，上限 100</Text></EditorRow>
        <RoutePicker group routes={groupDraft()?.routes??null} aliases={aliases()} onChange={routes=>updateGroup({routes})}/>
        <If when={confirmInternal()}><Text class="text-xs text-destructive">修改内部免费组将影响 owner 及所有内部调用方的计费和可调用模型。再次保存以确认修改。</Text></If>
      </FormPanel></If>
      <StateView loading={loading()} error={loadError()} empty={groups().length===0} emptyText="暂无用户组"><View testID="group-table" class="rounded-md border border-border bg-background"><TableHeader widths={groupWidths} labels={["组名","倍率","可用路由","用户数","操作"]}/><Each of={groups()}>{row=><View class="border-b border-border" style={{flexDirection:"row",alignItems:"center",paddingHorizontal:12,paddingVertical:8,gap:12,minHeight:40}}><UserCell width={160} value={groupLabel(row().name)} tone="text-foreground" wrap/><UserCell width={72} value={rateLabel(row().rate_bp)}/><UserCell width={0} value={row().route_aliases?.join(", ")??"全部"} wrap/><UserCell width={56} value={String(row().user_count??"—")}/><UserCell width={40}><ActionIcon id={`edit-group-${row().id}`} label="编辑" glyph="✎" onPress={()=>editGroup(row())}/></UserCell></View>}</Each></View></StateView>
    </If>
  </PageBody>;
}

const LEDGER_PAGE_SIZE = 50;
const I64_MAX = 9223372036854775807n;
const I64_MIN = -I64_MAX - 1n;

function decimalMicrous(value: string): bigint | null {
  const match = /^(-?)(\d+)(?:\.(\d{1,6}))?$/.exec(value);
  if (!match) return null;
  const magnitude = BigInt(match[2]) * 1000000n + BigInt((match[3] ?? "").padEnd(6,"0"));
  // Rust parse_usd parses the unsigned magnitude as i64 before negating it.
  if (magnitude > I64_MAX) return null;
  return match[1] ? -magnitude : magnitude;
}

function exactBalance(value: bigint): string {
  const magnitude = value < 0n ? -value : value;
  const fraction = String(magnitude % 1000000n).padStart(6,"0").replace(/0+$/, "").padEnd(2,"0");
  return `${value < 0n ? "-" : ""}$${magnitude / 1000000n}.${fraction}`;
}

interface CreditPreview { current: bigint; delta: bigint; after: bigint }

function UserLedger(props: { gateway: Gateway; user: UserRow; timezone?: string; revision: number; parentLoading: boolean; parentError: string; onClose: () => void; onChanged: () => Promise<void>; onShowKeys?: (id: number) => void }): JSX.Element {
  const entries = signal<Record<string, unknown>[]>([]), report = signal<Record<string, unknown> | null>(null);
  const snapshot = signal<{ balance: number; keys: Map<number,string> } | null>(null);
  const loading = signal(true), busy = signal(false), error = signal("");
  const olderLoading = signal(false), exhausted = signal(true), reconciling = signal(false);
  const credit = signal<"topup" | "adjust" | null>(null), amount = signal(""), note = signal(""), confirm = signal<CreditPreview | null>(null);
  const currentId = props.user.id;
  let generation = 0;
  const load = async () => {
    const requestGeneration = ++generation;
    loading.set(true); snapshot.set(null); error.set(""); report.set(null); reconciling.set(false); olderLoading.set(false); confirm.set(null);
    try {
      const [user, keys, result] = await Promise.all([
        props.gateway.user(currentId),
        props.gateway.gatewayKeys(currentId),
        props.gateway.userEntries(currentId,LEDGER_PAGE_SIZE),
      ]);
      if (generation !== requestGeneration) return;
      const balance = user?.balance_microus;
      if (user?.id !== currentId || balance == null || !Number.isSafeInteger(balance)) {
        throw new Error("无法取得准确的当前余额，请刷新后重试");
      }
      entries.set(result.items); exhausted.set(result.items.length < LEDGER_PAGE_SIZE);
      // Retain labels only: the ledger never needs the keys' plaintext.
      snapshot.set({ balance, keys: new Map(keys.items.map(key=>[key.id,key.label])) });
    } catch(cause){if (generation === requestGeneration) { entries.set([]); exhausted.set(true); error.set(errorText(cause)); }}
    finally{if (generation === requestGeneration) loading.set(false);}
  };
  effect(()=>{void props.revision; void load();});
  const blocked = () => busy() || loading() || snapshot()===null || props.parentLoading || !!props.parentError;
  const loadOlder = async () => {
    if(blocked() || olderLoading() || exhausted()) return;
    const beforeId = entries().at(-1)?.id;
    if(typeof beforeId !== "number" || !Number.isSafeInteger(beforeId)) {error.set("流水编号无效");return;}
    const requestGeneration = generation;
    olderLoading.set(true); error.set("");
    try {
      const result = await props.gateway.userEntries(currentId,LEDGER_PAGE_SIZE,beforeId);
      if(generation !== requestGeneration) return;
      exhausted.set(result.items.length < LEDGER_PAGE_SIZE);
      entries.update(rows=>[...rows,...result.items]);
    } catch(cause){if(generation === requestGeneration)error.set(errorText(cause));}
    finally{if(generation === requestGeneration)olderLoading.set(false);}
  };
  const reconcile = async () => {
    if(blocked() || reconciling())return;
    const requestGeneration = generation;
    reconciling.set(true); error.set(""); report.set(null);
    try { const result = await props.gateway.reconcileUser(currentId); if(generation === requestGeneration)report.set(result); }
    catch(cause){if(generation === requestGeneration)error.set(errorText(cause));} finally{if(generation === requestGeneration)reconciling.set(false);}
  };
  const submit = async () => {
    const kind=credit(); if(!kind || blocked())return;
    const value=amount().trim(), delta=decimalMicrous(value);
    if(delta===null || (kind==="topup"?delta<=0n:delta===0n)){error.set("金额须为有效 USD 小数，最多 6 位小数");return;}
    if(kind==="adjust" && !note().trim()){error.set("调整余额必须填写备注");return;}
    const balance=snapshot()?.balance;
    // JSON numbers outside JS's safe integer range have already lost precision.
    // Refuse the preview rather than claiming an exact balance from rounded data.
    if(balance==null || !Number.isSafeInteger(balance)){error.set("当前余额超出安全整数范围，无法准确确认变动");return;}
    const current=BigInt(balance), after=current+delta;
    if(after < I64_MIN || after > I64_MAX){error.set("金额过大，余额会溢出");return;}
    const preview=confirm();
    if(!preview || preview.current!==current || preview.delta!==delta){confirm.set({current,delta,after});error.set("");return;}
    busy.set(true);error.set("");
    try{await props.gateway.creditUser(currentId,kind,value,note().trim());credit.set(null);confirm.set(null);notify("余额操作已保存");await props.onChanged();}
    catch(cause){error.set(errorText(cause));}finally{busy.set(false);}
  };
  const begin = (kind:"topup"|"adjust")=>{error.set("");credit.set(kind);amount.set("");note.set("");confirm.set(null);};
  const num=(row:Record<string,unknown>|null,key:string)=>typeof row?.[key]==="number"?Number(row[key]):null;
  const usd=(row:Record<string,unknown>|null,key:string)=>balanceLabel(num(row,key),true);
  const keys=()=>Array.isArray(report()?.keys)?report()!.keys as Record<string,unknown>[]:[];
  const keyLabel=(id:number)=>snapshot()?.keys.get(id)??`#${id}`;
  const verdict=(ok:boolean)=>ok?"✓ 一致":"✗ 不一致";
  const verdictTone=(ok:boolean)=>ok?"text-xs text-success":"text-xs text-destructive";
  const entryDetail=(row:Record<string,unknown>)=>[row.gateway_key_id==null?null:`Key ${keyLabel(Number(row.gateway_key_id))}`,row.cost_microus==null?null:`金额 ${usd(row,"cost_microus")}`,row.rate_bp==null?null:`倍率 ${rateLabel(num(row,"rate_bp"))}`,row.note,row.operator?`by ${row.operator}`:null].filter(Boolean).join(" · ");
  return <View class="rounded-md border border-border bg-card p-4" style={{gap:12}}>
    <View style={{flexDirection:"row",alignItems:"center",gap:8}}><Text class="text-sm font-medium text-foreground" style={{flex:1}}>{`${props.user.login}${props.user.display_name?`（${props.user.display_name}）`:""} 的流水`}</Text><If when={props.onShowKeys!==undefined}><Button label="查看该用户的密钥" variant="quiet" onPress={()=>props.onShowKeys?.(currentId)}/></If><ActionIcon id="ledger-close" label="关闭" glyph="×" onPress={props.onClose}/></View>
    <View style={{flexDirection:"row",alignItems:"center",gap:8}}><Text class={snapshot()!==null&&snapshot()!.balance<=0?"text-base font-semibold text-destructive":"text-base font-semibold text-foreground"} style={{flex:1}}>{`余额 ${balanceLabel(snapshot()?.balance)}`}</Text><Button label="充值" variant="quiet" disabled={blocked()} onPress={()=>begin("topup")}/><Button label="调整" variant="quiet" disabled={blocked()} onPress={()=>begin("adjust")}/><Button label={reconciling()?"对账中…":"对账"} variant="quiet" disabled={blocked()||reconciling()} onPress={()=>void reconcile()}/></View>
    <If when={credit()!==null}><View class="rounded-md border border-border p-4" style={{gap:12}}>
      <Text class="text-sm font-medium text-foreground">{credit()==="topup"?"充值":"调整余额"}</Text>
      <EditorRow label="金额 USD"><InlineInput width={220} placeholder="金额 USD" value={amount()} disabled={blocked()} onChange={v=>{amount.set(v);confirm.set(null);}}/></EditorRow>
      <EditorRow label="备注"><InlineInput width={320} placeholder="备注" value={note()} disabled={blocked()} onChange={v=>{note.set(v);confirm.set(null);}}/></EditorRow>
      <If when={confirm()!==null}><View class="gap-1"><Text class="text-xs text-foreground">{`当前余额 ${exactBalance(confirm()!.current)}`}</Text><Text class={confirm()!.delta<0n?"text-xs text-destructive":"text-xs text-success"}>{`变动 ${confirm()!.delta>0n?"+":""}${exactBalance(confirm()!.delta)}`}</Text><Text class="text-xs text-foreground">{`变动后 ${exactBalance(confirm()!.after)}`}</Text></View></If>
      <View style={{flexDirection:"row",gap:8}}><Button label={confirm()?"确认提交":"下一步"} variant={confirm() && confirm()!.delta<0n?"danger":"primary"} disabled={blocked()} onPress={()=>void submit()}/><Button label="取消" variant="quiet" disabled={busy()} onPress={()=>{credit.set(null);confirm.set(null);}}/></View>
    </View></If>
    <If when={error()!==""}><Text class="text-xs text-destructive">{error()}</Text></If>
    <If when={report()!==null}><View class="rounded-md border border-border p-4" style={{gap:4}}><Text class="text-sm font-medium text-foreground">对账</Text><Text class={verdictTone(report()?.consistent===true)}>{verdict(report()?.consistent===true)}</Text><Text class={verdictTone(num(report(),"balance_microus")===num(report(),"entries_sum_microus"))}>{`余额 ${usd(report(),"balance_microus")} · 流水合计 ${usd(report(),"entries_sum_microus")} · ${verdict(num(report(),"balance_microus")===num(report(),"entries_sum_microus"))}`}</Text><Text class={num(report(),"uncollected_microus")===0?"text-xs text-muted-foreground":"text-xs text-destructive"}>{`请求合计 ${usd(report(),"requests_sum_microus")} · 扣费合计 ${balanceLabel((num(report(),"requests_sum_microus")??0)-(num(report(),"uncollected_microus")??0),true)} · 差额 ${usd(report(),"uncollected_microus")}`}</Text><If when={keys().length===0}><Text class="text-xs text-muted-foreground">该用户没有 Key</Text></If><Each of={keys()}>{key=><Text class={verdictTone(num(key(),"spent_microus")===num(key(),"entries_sum_microus"))}>{`Key ${keyLabel(Number(key().key_id))} · 已用 ${usd(key(),"spent_microus")} · 扣费合计 ${usd(key(),"entries_sum_microus")} · ${verdict(num(key(),"spent_microus")===num(key(),"entries_sum_microus"))}`}</Text>}</Each></View></If>
    <If when={loading() || snapshot()!==null}><StateView loading={loading()} error="" empty={entries().length===0} emptyText="暂无流水"><View class="rounded-md border border-border"><TableHeader widths={[108,36,100,100,0]} labels={["时间","类型","金额","余额","详情"]}/><Each of={entries()}>{row=><View class="border-b border-border" style={{flexDirection:"row",alignItems:"center",gap:12,paddingHorizontal:12,minHeight:32,paddingVertical:4}}><UserCell width={108} value={userTime(String(row().created_at??row().ts??""),props.timezone)}/><UserCell width={36} value={(({charge:"扣费",topup:"充值",adjust:"调整",refund:"退款"}) as Record<string,string>)[String(row().kind)]??String(row().kind)} tone="text-foreground"/><UserCell width={100} value={usd(row(),"amount_microus")} tone={Number(row().amount_microus)<0?"text-destructive":"text-success"}/><UserCell width={100} value={usd(row(),"balance_after_microus")}/><View style={{flex:1,minWidth:0,gap:4,flexDirection:"row",flexWrap:"wrap",alignItems:"center"}}><If when={typeof row().request_id==="string"}><Text class="text-xs text-muted-foreground">{String(row().request_id)}</Text><ActionIcon id={`copy-entry-${row().id}`} label="复制 request_id" glyph="▢" onPress={()=>void Clipboard.writeText(String(row().request_id)).catch(cause=>error.set(errorText(cause)))}/></If><Text class="text-xs text-muted-foreground">{entryDetail(row())}</Text></View></View>}</Each></View></StateView></If>
    <If when={!loading() && !exhausted()}><Button label={olderLoading()?"加载中…":"加载更早"} variant="quiet" disabled={blocked()||olderLoading()} onPress={()=>void loadOlder()}/></If>
  </View>;
}
