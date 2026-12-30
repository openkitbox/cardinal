//! Read-only projection of the route snapshot, recent requests and shared activity feed.
//! The first smart non-fallback row's radio and rank are visual hints, not a prediction of dispatch.
import { type JSX, Text, View, computed, signal, effect } from "nsh";
import { type Bootstrap, type RequestRow, type RouteRow } from "../api";
import { activityRows, activityState, clientName, clientHue as hue } from "../activity";
import { Button, ConfirmButton } from "../ui";
import { asRows, cooldownLabel } from "../format";

export function serviceTierLabel(tier:string):string {
  return ({standard:"标准",fast:"快速",priority:"快速",ultrafast:"极速"} as Record<string,string>)[tier] ?? tier;
}
export function accountName(data: Bootstrap | undefined, id: number): string {
  const key = data?.keys.find(k => k.id === id);
  const provider = data?.providers.find(p => p.id === key?.provider_id);
  return key && provider ? `${key.label} · ${provider.name}` : `账号 #${id}`;
}
export function stoppedReason(data: Bootstrap | undefined, id: number, model: string): string {
  const key = data?.keys.find(k => k.id === id);
  const provider = data?.providers.find(p => p.id === key?.provider_id);
  if (!key || !provider) return "账号已删除";
  if (key.archived_at) return "账号已归档";
  if (!key.enabled) return "账号已停用";
  if (!provider.enabled) return "供应商已停用";
  if (key.allowed_models?.length && !key.allowed_models.includes(model)) return "该账号不支持此模型";
  return "";
}
export interface RouteEntryWeight { weight?: number | string; fallback?: boolean }
/** Single owner for weighted shares over non-fallback entries, shared by the editor and stage. */
export function nonFallbackShares(entries: readonly RouteEntryWeight[]): { percents:number[]; primaryCount:number; valid:boolean } {
  const weights = entries.map(entry => entry.fallback ? null : Number(entry.weight ?? 1));
  const primary = weights.filter((weight): weight is number => weight !== null);
  const valid = primary.every(weight => Number.isInteger(weight) && weight >= 1 && weight <= 1000);
  const total = primary.reduce((sum, weight) => sum + weight, 0);
  const percents = weights.map(weight => weight === null || !valid || !total ? 0 : weight * 100 / total);
  return {percents, primaryCount:primary.length, valid};
}
function timeLabel(ts: number): string {
  return new Date(ts).toLocaleTimeString("en-GB", {hour:"2-digit",minute:"2-digit"});
}
function Glyph(props: {name:string; size?:number; letters?:number}): JSX.Element {
  return <View style={{width:props.size ?? 20,height:props.size ?? 20,borderRadius:5,backgroundColor:hue(props.name),flexShrink:0,alignItems:"center",justifyContent:"center"}}><Text style={{fontSize:9,color:"#20252a"}}>{props.name.slice(0,props.letters ?? 1)}</Text></View>;
}
function Dot(props:{color:string; filled?:boolean}): JSX.Element {
  return <View style={{width:7,height:7,borderRadius:4,borderWidth:1,borderColor:props.color,backgroundColor:props.filled ? props.color : "transparent",flexShrink:0}} />;
}
function Tag(props:{label:string}): JSX.Element {
  return <View class="border border-border bg-secondary" style={{borderRadius:5,paddingHorizontal:6,paddingVertical:1,flexShrink:0}}><Text class="text-[11px] text-muted-foreground" style={{numberOfLines:1}}>{props.label}</Text></View>;
}
/** Reorder within one list using its measured row midpoints, not guessed heights. */
export function useEntryDrag(count:()=>number, locked:()=>boolean, move:(from:number,to:number)=>void) {
  const rows=new Map<number,{top:number;height:number}>();
  const insertion=signal<number|null>(null);
  let source=-1, origin=0, start=0;
  function slot(y:number):number|null {
    const first=rows.get(0),last=rows.get(count()-1);
    if(!first||!last||y<first.top-20||y>last.top+last.height+20)return null;
    for(let i=0;i<count();i++){const row=rows.get(i);if(!row)return null;if(y<row.top+row.height/2)return i;}
    return count();
  }
  function cancel(){source=-1;insertion.set(null);}
  return {
    layout:(index:number,top:number,height:number)=>rows.set(index,{top,height}),
    begin:(index:number,pageY:number)=>{if(locked()||!rows.has(index))return false;source=index;origin=pageY;start=rows.get(index)!.top+15;return true;},
    drag:(pageY:number)=>{if(source>=0&&!locked())insertion.set(Math.abs(pageY-origin)>4?slot(start+pageY-origin):null);},
    end:()=>{const target=insertion(),from=source;cancel();if(!locked()&&from>=0&&target!==null){const to=target>from?target-1:target;if(to!==from)move(from,to);}},
    cancel,insertion,
  };
}
export function DragGrip(props:{id:string;index:number;drag:ReturnType<typeof useEntryDrag>}):JSX.Element {
  return <View testID={props.id} style={{width:18,height:30,alignItems:"center",justifyContent:"center"}} onStartShouldSetResponder={()=>true} onResponderGrant={e=>props.drag.begin(props.index,e.pageY)} onResponderMove={e=>props.drag.drag(e.pageY)} onResponderRelease={()=>props.drag.end()} onResponderTerminate={props.drag.cancel}><Text class="text-xs text-muted-foreground">⠿</Text></View>;
}
export function InsertionLine(props:{index:number;count:number;slot:number|null}):JSX.Element {
  return <If when={props.slot===props.index||(props.index===props.count-1&&props.slot===props.count)}><View class="bg-primary" style={{position:"absolute",left:0,right:0,height:2,...(props.slot===props.index?{top:0}:{bottom:0})}} /></If>;
}
interface StageProps {
  data: Bootstrap | undefined;
  recent: readonly RequestRow[];
  gatewayAddress: string;
  manage: boolean;
  busy: boolean;
  timezone?: string;
  edit: (route:RouteRow) => void;
  remove: (route:RouteRow) => void;
  changeEntries: (route:RouteRow, entries:RouteRow["entries"]) => void;
}
export function RouteStage(props:StageProps): JSX.Element {
  const expanded = signal<ReadonlySet<string>>(new Set());
  const focus = signal("");
  const routes = () => props.data?.routes ?? [];
  const live = computed(() => activityRows().filter(row => row.state === "running" || row.state === "streaming"));
  const tick = signal(Date.now());
  const now = computed(() => { tick(); activityRows(); props.recent; props.data; return Date.now(); });
  // Expiry is a view concern. Arm only the next relevant deadline; no network
  // refresh or periodic polling is necessary to age the existing snapshot.
  effect(() => {
    const at=now();
    let deadline=Infinity;
    const consider=(time:number)=>{if(time>at&&time<deadline)deadline=time;};
    for(const row of props.recent){const ts=Date.parse(row.ts);consider(ts+60_000);consider(ts+300_000);}
    for(const row of activityRows())if(row.state==="ok"||row.state==="error")consider(row.updated+300_000);
    for(const rest of asRows(props.data?.rests))consider(Date.parse(String(rest.rest_until)));
    if(!Number.isFinite(deadline))return;
    const timer=setTimeout(()=>tick.set(Date.now()),Math.min(2_147_483_647,Math.max(1,deadline-at)));
    return ()=>clearTimeout(timer);
  });
  const windowRequests = computed(() => props.recent.filter(row => {const age=now()-Date.parse(row.ts); return age>=0 && age<60_000;}));
  const clients = computed(() => {
    const map = new Map<string,{ name:string; model:string; active:boolean; rate:number; seen:number }>();
    for (const row of activityRows()) {
      const active=row.state==="running"||row.state==="streaming";
      if(!active&&(row.state!=="ok"&&row.state!=="error"||now()-row.updated>=300_000))continue;
      const name=clientName(row.agent,row.caller);
      // Keep the client-sent model separate from the served model used below.
      const previous=map.get(name);
      if(!previous||active&&!previous.active)map.set(name,{name,model:row.clientModel || row.route || "—",active,rate:0,seen:row.updated});
    }
    for (let index=props.recent.length-1; index>=0; index--) {
      const row=props.recent[index]!;
      const age=now()-Date.parse(row.ts);
      if (age<0 || age>=300_000) continue;
      const name=clientName(row.agent,row.caller_key);
      let client=map.get(name);
      if (!client) {client={name,model:"—",active:false,rate:0,seen:0};map.set(name,client);}
      if (!client.active&&Date.parse(row.ts)>=client.seen){client.model=row.model ?? row.alias ?? "—";client.seen=Date.parse(row.ts);}
      if (age<60_000) client.rate++;
    }
    const result=[...map.values()];
    while(result.length>4){let oldest=-1;for(let i=0;i<result.length;i++)if(!result[i]!.active&&(oldest<0||result[i]!.seen<result[oldest]!.seen))oldest=i;if(oldest<0)break;result.splice(oldest,1);}
    return result;
  });
  const average = computed(() => {const samples=windowRequests().flatMap(r=>r.total_ms == null ? [] : [r.total_ms]);return samples.length ? `${(samples.reduce((a,b)=>a+b,0)/samples.length/1000).toFixed(1)}s` : "—";});
  const totals = computed(() => routes().reduce((sum,r)=>({entries:sum.entries+r.entries.length,paused:sum.paused+r.entries.filter(e=>e.paused).length}),{entries:0,paused:0}));
  const maxEntries = computed(() => Math.max(1,...routes().map(r=>r.entries.length)));
  function toggle(alias:string) {expanded.update(set=>{const next=new Set(set);if(next.has(alias)) next.delete(alias);else next.add(alias);return next;});}
  return <View testID="route-stage" class="rounded-(--radius-card) border border-border bg-card" style={{minWidth:0}}>
    <View style={{flexDirection:"row",alignItems:"center",flexWrap:"wrap",gap:18,paddingHorizontal:16,paddingVertical:10}}>
      <Text class="text-xs text-muted-foreground">{`客户端 ${clients().length}`}</Text><Text class="text-xs text-muted-foreground">{`模型组 ${routes().length}`}</Text><Text class="text-xs text-muted-foreground">{`路由项 ${totals().entries}`}</Text><Text class="text-xs text-warning">{`已暂停 ${totals().paused}`}</Text><Text class="text-xs text-muted-foreground">策略：每个模型独立配置主备与权重</Text>
      <View style={{flex:1}} />
      <Each of={[["智能","#0969da"],["加权","#8250df"],["交替","#0f766e"]]}>{item=><View style={{flexDirection:"row",alignItems:"center",gap:4}}><Dot color={item()[1]!} filled /><Text class="text-xs text-muted-foreground">{item()[0]}</Text></View>}</Each>
    </View>
    <View style={{flexDirection:"row",alignItems:"stretch"}}>
      <View testID="route-client-sidebar" style={{width:218,flexShrink:0,gap:10,paddingHorizontal:16,paddingVertical:18}}>
        <View style={{flexDirection:"row",gap:6,alignItems:"center"}}><Text class="text-[11px] font-semibold text-muted-foreground">客户端</Text><Tag label={String(clients().length)} /></View>
        <View style={{marginLeft:4,borderLeftWidth:1,paddingLeft:12,gap:5}} class="border-border">
          <If when={!clients().length}><Text class="text-xs text-muted-foreground">尚无请求</Text></If>
          <Each of={clients()} key={c=>c.name}>{(client,index)=><View onPress={()=>focus.set(client().name)} class={focus()===client().name || (!focus() && index()===0) ? "border border-border bg-secondary" : "border border-border"} style={{height:48,borderRadius:7,flexDirection:"row",alignItems:"center",paddingHorizontal:8,gap:8}}>
            <Glyph name={client().name} size={19} /><View style={{flex:1,minWidth:0,gap:2}}><Text class="text-xs text-foreground" style={{numberOfLines:1}}>{client().name}</Text><Text class="text-[11px] text-muted-foreground" style={{numberOfLines:1}}>{client().model}</Text></View><Text class="text-[10px] text-muted-foreground">{`${client().rate}/min`}</Text>
          </View>}</Each>
        </View>
        <Text class="text-[11px] text-muted-foreground">↓ 汇聚到网关</Text>
        <View class="border border-foreground" style={{paddingHorizontal:11,paddingVertical:10,borderRadius:8,height:59,flexDirection:"row",gap:9,alignItems:"center"}}><View class="bg-foreground" style={{width:26,height:26,borderRadius:7,alignItems:"center",justifyContent:"center"}}><Text class="text-xs text-background">C</Text></View><View style={{flex:1,minWidth:0}}><Text class="text-[13px] text-foreground">cardinal</Text><Text class="text-[11px] text-muted-foreground" style={{numberOfLines:1}}>{props.gatewayAddress.replace(/^https?:\/\//,"")}</Text></View><Text class="text-[10px] text-success">{props.data ? "在线" : "—"}</Text></View>
        <View class="border-t border-border" style={{marginTop:14,paddingTop:12,gap:4}}><Text class="text-[11px] text-success">{props.data ? "● 网关已连接" : "网关未连接"}</Text><Text class="text-[11px] text-muted-foreground">{`合计 ${windowRequests().length} 请求/分 · 平均 ${average()}`}</Text><Text class="text-[11px] text-muted-foreground">{`上游 ${new Set(props.data?.keys.map(k=>k.provider_id)).size} 个供应商`}</Text><If when={Boolean(activityState()) && !live().length}><Text class="text-[10px] text-muted-foreground">{activityState()}</Text></If></View>
        <View class="border-t border-border" style={{marginTop:18,paddingTop:14,gap:7}}><Text class="text-[11px] font-semibold text-muted-foreground">路由分布</Text><Each of={routes()} key={r=>r.alias}>{route=><View style={{flexDirection:"row",alignItems:"center",gap:7}}><Text class="text-[11px] text-muted-foreground" style={{width:76,numberOfLines:1}}>{route().alias}</Text><View class="bg-border" style={{width:70,height:4,borderRadius:2}}><View style={{height:4,width:70*route().entries.length/maxEntries(),backgroundColor:hue(route().alias),borderRadius:2}} /></View><Text class="text-[11px] text-foreground">{route().entries.length}</Text></View>}</Each></View>
      </View>
      <View style={{flex:1,minWidth:0,paddingVertical:16,paddingLeft:14,paddingRight:18}}><View style={{flex:1,paddingLeft:15,gap:14}} class="border-l border-border">
        <Each of={routes()} key={r=>r.alias}>{route=><RouteGroup route={route()} data={props.data} recent={props.recent} now={now()} expanded={expanded().has(route().alias)} toggle={()=>toggle(route().alias)} manage={props.manage} busy={props.busy} edit={()=>props.edit(route())} remove={()=>props.remove(route())} changeEntries={entries=>props.changeEntries(route(),entries)} timezone={props.timezone} />}</Each>
      </View></View>
    </View>
  </View>;
}
interface GroupProps {
  route:RouteRow; data:Bootstrap|undefined; recent:readonly RequestRow[]; now:number; expanded:boolean; toggle:()=>void; manage:boolean; busy:boolean; timezone?:string; edit:()=>void; remove:()=>void; changeEntries:(entries:RouteRow["entries"])=>void;
}
function RouteGroup(props:GroupProps): JSX.Element {
  const drag=useEntryDrag(()=>props.route.entries.length,()=>props.busy||!props.manage,(from,to)=>{
    const next=[...props.route.entries];const [entry]=next.splice(from,1);if(!entry)return;next.splice(to,0,entry);props.changeEntries(next);
  });
  const entries = computed(() => {
    const shareInfo = nonFallbackShares(props.route.entries);
    let primaryRank = 0;
    return props.route.entries.map((entry,index)=>{
      const fallback=Boolean(entry.fallback);
      const rank=fallback ? -1 : primaryRank++;
      const id=Number(entry.key_id), model=String(entry.model ?? "");
      const name=accountName(props.data,id), stopped=stoppedReason(props.data,id,model);
      const calls=activityRows().filter(row=>row.route===props.route.alias && row.keyId===id && row.model===model && (row.state==="running" || row.state==="streaming"));
      const call=calls.find(row=>row.state==="streaming") ?? calls[0];
      const cool=stopped ? 0 : Math.max(0,...asRows(props.data?.rests).filter(r=>r.key_id===id && (!r.model || r.model===model)).map(r=>Date.parse(String(r.rest_until))).filter(t=>t>props.now));
      const success=Math.max(0,...asRows(props.data?.model_success).filter(r=>r.key_id===id && r.served_model===model).map(r=>Date.parse(String(r.last_ok))).filter(Number.isFinite));
      const latency=props.recent.find(r=>r.provider_key_id===id && (r.served_model ?? r.model)===model && r.total_ms!=null)?.total_ms;
      const extras=[entry.service_tier&&entry.service_tier!=="standard"?serviceTierLabel(entry.service_tier):"",entry.max_concurrency ? `并发 ${entry.max_concurrency}` : "", ...asRows(entry.rules).map(r=>{const w=(r.window ?? {}) as Record<string,unknown>;return `${r.effect==="deny"?"关闭":"允许"} ${w.start}~${w.end}`;})].filter(Boolean).join(" · ");
      return {entry,id,model,name,stopped,call,cool,success,latency,extras,fallback,rank,share:Math.round(shareInfo.percents[index] ?? 0)};
    });
  });
  const summary = computed(()=>{
    if(props.route.strategy==="weighted") {
      const fallbackCount=entries().filter(e=>e.fallback).length;
      const shares=entries().filter(e=>!e.fallback).map(e=>`${e.share}%`).join(" · ");
      return `权重 ${shares || "—"}${fallbackCount ? ` · 兜底 ${fallbackCount}` : ""}`;
    }
    if(props.route.strategy==="smart") {const last=entries().reduce<(ReturnType<typeof entries>)[number] | undefined>((best,e)=>e.success>(best?.success ?? 0)?e:best,undefined);return `最近成功 ${last ? `${last.name} · ${timeLabel(last.success)}` : "—"}`;}
    return `${props.route.strategy==="rotate" ? "轮询" : "顺序"} · ${entries().length} 个账号`;
  });
  function update(index:number, action:"up"|"down"|"pause"|"remove") {
    if(props.busy) return;
    const next=[...props.route.entries];const entry=next[index];if(!entry)return;
    if(action==="pause")next[index]={...entry,paused:!entry.paused};
    else if(action==="remove") {if(next.length===1)return;next.splice(index,1);}
    else {const target=index+(action==="up"?-1:1);if(!next[target])return;[next[index],next[target]]=[next[target]!,entry];}
    props.changeEntries(next);
  }
  return <View testID={`route-${props.route.alias}`} class="border border-border" style={{borderRadius:8,overflow:"hidden"}}>
    <View class="bg-secondary" style={{flexDirection:"row",alignItems:"center",gap:6,paddingRight:props.manage?6:0}}>
      <View testID={`route-head-${props.route.alias}`} onPress={props.toggle} style={{flex:1,minWidth:0,flexDirection:"row",alignItems:"center",gap:8,paddingHorizontal:12,height:40}}><Text class="text-xs text-foreground">{props.expanded?"▾":"▸"}</Text><Glyph name={props.route.alias} letters={2} /><Text class="text-[13px] text-foreground" style={{numberOfLines:1}}>{props.route.alias}</Text><If when={props.route.sticky === false}><Tag label="不粘性" /></If><If when={props.route.context_window != null}><Tag label={`${((props.route.context_window ?? 0)/1000).toFixed(1)}k`} /></If><If when={Boolean(props.data?.route_efforts?.[props.route.alias]?.length)}><Tag label={props.data?.route_efforts?.[props.route.alias]?.join(" / ") ?? ""} /></If><View style={{flex:1,minWidth:0}}/><Text class="text-[11px] text-muted-foreground" style={{numberOfLines:1,flexShrink:1}}>{summary()}</Text></View>
      <If when={props.manage&&!props.busy}><View style={{flexDirection:"row",alignItems:"center",gap:6,flexShrink:0}}><Button label="编辑" variant="quiet" onPress={props.edit}/><ConfirmButton label="删除" onConfirm={props.remove}/></View></If>
    </View>
    <If when={props.expanded}><View style={{padding:6,gap:7}}><Each of={entries()} key="index">{(row,index)=><View testID={`route-entry-${props.route.alias}-${index()}`} onLayout={e=>drag.layout(index(),e.bounds.origin.y,e.bounds.size.height)} class={row().call ? "border border-foreground" : row().fallback ? "bg-secondary border border-border" : props.route.strategy==="smart" && row().rank===0 ? "bg-accent border border-border" : "border border-border"} style={{height:40,borderRadius:6,flexDirection:"row",alignItems:"center",gap:9,paddingHorizontal:9,opacity:(!row().call && (row().stopped || row().cool || row().entry.paused)) ? .55 : 1}}>
      <InsertionLine index={index()} count={entries().length} slot={drag.insertion()}/>
      <If when={props.route.strategy==="smart"}><Dot color={!row().fallback && row().rank===0?"#0969da":"#d2d8df"} filled={!row().fallback && row().rank===0} /></If>
      <View style={{width:104,flexShrink:0,flexDirection:"row",alignItems:"center",gap:5}}><If when={props.route.strategy==="smart"} else={<><Tag label={row().fallback?"兜底":props.route.strategy==="weighted"?`${row().share}%`:String(row().rank+1)}/><Text class="text-[11px] text-muted-foreground">{row().fallback?"备用":props.route.strategy==="weighted"?"权重":row().call?"当前":""}</Text></>}><Text class={row().stopped?"text-[11px] text-muted-foreground":row().cool?"text-[11px] text-warning":"text-[11px] text-success"} style={{numberOfLines:1}}>{`${row().stopped || (row().cool ? "冷却":"健康")} · ${row().latency==null?"—":`${row().latency}ms`}`}</Text></If></View>
      <Glyph name={row().name} size={16}/><Text class="text-xs text-foreground" style={{maxWidth:200,flexShrink:1,numberOfLines:1}}>{row().name}</Text><If when={row().fallback && props.route.strategy==="smart"}><Tag label="兜底" /></If><Tag label={String(row().entry.label || row().model)}/><If when={Boolean(row().extras)}><Text class="text-[11px] text-muted-foreground" style={{numberOfLines:1,flexShrink:1}}>{row().extras}</Text></If><If when={Boolean(row().cool || row().stopped || row().entry.paused)}><Text class="text-[11px] text-warning" style={{numberOfLines:1,flexShrink:1}}>{[row().cool ? `冷却至 ${cooldownLabel(row().cool, props.timezone) ?? "—"}` : "",row().stopped,row().entry.paused?"已暂停":""].filter(Boolean).join(" · ")}</Text></If><Dot color={row().call?"#20252a":row().cool?"#ca8a04":"#8a969e"} filled={Boolean(row().call || row().cool || row().stopped || row().entry.paused)}/><View style={{flex:1,minWidth:0}}/><Text class="text-[11px] text-muted-foreground" style={{numberOfLines:1,flexShrink:1}}>{row().call?(row().call?.state==="running"?"连接中":"接收中"):row().success&&!row().stopped&&!row().cool?timeLabel(row().success):""}</Text>
      <If when={props.manage&&!props.busy} else={<If when={props.route.strategy==="smart" && !row().fallback}><Tag label="自动选择" /></If>}><DragGrip id={`route-grip-${props.route.alias}-${index()}`} index={index()} drag={drag}/><View style={{flexDirection:"row",alignItems:"center",gap:9,flexShrink:0}}><Button label="↑" variant="quiet" disabled={index()===0} onPress={()=>update(index(),"up")}/><Button label="↓" variant="quiet" disabled={index()===entries().length-1} onPress={()=>update(index(),"down")}/><Button label={row().entry.paused?"恢复":"暂停"} variant="quiet" onPress={()=>update(index(),"pause")}/><If when={entries().length>1}><ConfirmButton label="×" confirmLabel="确认移除" onConfirm={()=>update(index(),"remove")}/></If></View></If>
    </View>}</Each></View></If>
  </View>;
}
