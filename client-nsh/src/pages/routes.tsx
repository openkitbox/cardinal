//! Routes page owns edits and writes; RouteStage only projects the snapshot.
import { type JSX, Text, View, signal, cleanup, Scroll } from "nsh";
import { Input } from "nsh/base";
import { type AccountModel, type Bootstrap, type Gateway, type RequestRow, type RouteEntry, type RouteRow } from "../api";
import { errorText } from "../format";
import { notify } from "../toast";
import { Field, OptionField } from "../forms";
import { Button, PageBody, StateView } from "../ui";
import { usePageActions } from "../page_actions";
import { RouteStage, accountName, serviceTierLabel, stoppedReason, useEntryDrag, DragGrip, InsertionLine, nonFallbackShares } from "./route_stage";

interface RuleDraft { start:string; end:string; days:string; effect:"allow"|"deny" }
interface EntryDraft { keyId:string; model:string; weight:string; label:string; concurrency:string; paused:boolean; tier:string; rules:RuleDraft[]; fallback:boolean; manual:boolean; }
interface EntryDraftInput {
  key_id:string;
  model:string;
  weight?:number|string;
  label?:string|null;
  max_concurrency?:number|null;
  paused?:boolean;
  service_tier?:string;
  fallback?:boolean;
  rules?:Array<Record<string,unknown>>;
  active_window?:Record<string,unknown>;
}
interface RouteDraft { original?:string; alias:string; strategy:string; sticky:boolean; context:string; note:string; efforts:string; initialEfforts:string; entries:EntryDraft[] }
interface Picker { id:number; keyId?:number; open:boolean; loading:boolean; error:string; models?:AccountModel[]; request?:number }
function ruleDays(value:string):number[]|undefined {
  if(!value.trim())return undefined;
  if(!/^[1-7](?:\s*[,，]\s*[1-7]|\s+[1-7])*$/.test(value.trim()))throw Error("星期必须为 1–7 的整数，用逗号分隔");
  return value.trim().split(/[,，\s]+/).map(Number);
}
function entryDraft(value:EntryDraftInput):EntryDraft {
  const rules = Array.isArray(value.rules) ? value.rules : [];
  const legacy = value.active_window;
  return {manual:!value.key_id || !value.model,keyId:String(value.key_id ?? ""),model:String(value.model ?? ""),weight:String(value.weight ?? 1),label:String(value.label ?? ""),concurrency:String(value.max_concurrency ?? ""),paused:Boolean(value.paused),tier:String(value.service_tier ?? "standard"),fallback:Boolean(value.fallback),rules:(rules.length ? rules : legacy ? [legacy] : []).map(rule=>{
    const window=(rule.window ?? rule) as Record<string,unknown>;
    return {start:String(window.start ?? "08:00"),end:String(window.end ?? "20:00"),days:Array.isArray(window.days)?window.days.join(","):"",effect:rule.effect==="deny"?"deny":"allow"};
  })};
}
function routeDraft(row?:RouteRow):RouteDraft {
  const efforts=(row?.efforts??[]).join(",");
  return {original:row?.alias,alias:row?.alias ?? "",strategy:row?.strategy ?? "ordered",sticky:row?.sticky ?? true,context:String(row?.context_window ?? ""),note:row?.note ?? "",efforts,initialEfforts:efforts,entries:(row?.entries ?? []).map(entry=>entryDraft({...entry,key_id:String(entry.key_id)}))};
}
function routeBody(row:RouteRow, entries:RouteRow["entries"], efforts?:string[]):Record<string,unknown> {
  return {entries,strategy:row.strategy,sticky:row.sticky ?? true,context_window:row.context_window ?? null,note:row.note ?? null,...(efforts===undefined?{}:{efforts})};
}
function Line(props:{label:string;children?:JSX.Element}):JSX.Element {
  return <View style={{flexDirection:"row",alignItems:"center",gap:8,flexWrap:"wrap"}}><Text class="text-xs text-muted-foreground" style={{width:72,flexShrink:0}}>{props.label}</Text>{props.children}</View>;
}
function EditInput(props:{value:string;onChange:(v:string)=>void;placeholder?:string;width?:number}):JSX.Element {
  return <Input class="rounded-(--radius) border border-border bg-input text-foreground" style={{height:30,paddingHorizontal:8,fontSize:13,...(props.width?{width:props.width}:{flex:1,minWidth:0})}} placeholder={props.placeholder} value={props.value} onChange={e=>props.onChange(e.value)} />;
}
const presets = [["128000","128k"],["200000","200k"],["262144","256k"],["320000","320k"],["480000","480k"],["600000","600k"],["1048576","1M"]] as const;
const strategies = [["ordered","顺序"],["smart","智能"],["rotate","交替"],["weighted","加权"]] as const;
export function RoutesPage(props:{gateway:Gateway;bootstrap:()=>Bootstrap|undefined;reload:()=>Promise<Bootstrap|undefined>;timezone?:string}):JSX.Element {
  const draft=signal<RouteDraft|null>(null), error=signal(""), busy=signal(false), manage=signal(false);
  const stale=signal<Bootstrap|undefined>(undefined);
  const staleSnapshot=()=>{const current=props.bootstrap();return current!==undefined&&current===stale();};
  const pickers=signal<Picker[]>([]);
  let nextPicker=0, nextModelRequest=0;
  const locked=()=>busy()||draft()!==null;
  const addPicker=()=>{if(!busy())pickers.update(rows=>[...rows,{id:++nextPicker,open:true,loading:false,error:""}]);};
  const changePicker=(id:number,patch:Partial<Picker>)=>pickers.update(rows=>rows.map(row=>row.id===id?{...row,...patch}:row));
  const loadModels=async(id:number,keyId:number)=>{
    if(busy())return;
    const existing=pickers().find(row=>row.id===id);
    if(!existing)return;
    if(existing.keyId===keyId && (existing.loading||existing.models)){changePicker(id,{open:false});return;}
    const request=++nextModelRequest;
    changePicker(id,{keyId,request,open:false,loading:true,error:"",models:undefined});
    try {
      const models=await props.gateway.accountModels(keyId);
      if(pickers().find(row=>row.id===id)?.request===request)changePicker(id,{loading:false,models});
    }catch(cause){if(pickers().find(row=>row.id===id)?.request===request)changePicker(id,{loading:false,error:errorText(cause)});}
  };
  const recent=signal<RequestRow[]>([]);
  let generation=0;
  const refreshRecent=()=>{
    const mine=++generation;
    void props.gateway.requests(30).then(result=>{if(mine===generation)recent.set(result.items);}).catch(cause=>{if(mine===generation)error.set(errorText(cause));});
  };
  refreshRecent();
  cleanup(()=>{generation++;});
  const sync=async():Promise<Bootstrap|undefined>=>{
    const known=props.bootstrap();
    const refreshed=await props.reload();
    if(!refreshed){stale.set(known);return undefined;}
    stale.set(undefined);
    error.set("");
    return refreshed;
  };
  const refresh=async()=>{if(await sync())refreshRecent();};
  const begin=(row?:RouteRow)=>{
    if(locked())return;
    if(staleSnapshot()){error.set("路由数据刷新失败，请先刷新后再编辑");return;}
    error.set("");pickers.set([]);draft.set(routeDraft(row));
  };
  usePageActions("路由",()=> <><Button label={manage()?"完成":"管理"} variant="quiet" disabled={locked()||staleSnapshot()} onPress={()=>{if(!locked()&&!staleSnapshot())manage.set(!manage());}}/><Button label="添加路由" variant="quiet" disabled={locked()||staleSnapshot()} onPress={()=>begin()}/><Button label="刷新" variant="quiet" disabled={locked()} onPress={()=>{if(!locked())void refresh();}}/></>);
  const patch=(key:keyof Pick<RouteDraft,"alias"|"strategy"|"context"|"note"|"efforts">,value:string)=>draft.update(d=>d&&!busy()?{...d,[key]:value}:d);
  const patchEntry=(index:number,key:keyof EntryDraft,value:string|boolean|RuleDraft[])=>draft.update(d=>d&&!busy()?{...d,entries:d.entries.map((e,i)=>i===index?{...e,[key]:value}:e)}:d);
  const patchRule=(index:number,ruleIndex:number,key:keyof RuleDraft,value:string)=>draft.update(d=>d&&!busy()?{...d,entries:d.entries.map((e,i)=>i===index?{...e,rules:e.rules.map((r,j)=>j===ruleIndex?{...r,[key]:value}:r)}:e)}:d);
  const removeEntry=(index:number)=>draft.update(d=>d&&!busy()?{...d,entries:d.entries.filter((_,i)=>i!==index)}:d);
  const move=(index:number,direction:number)=>draft.update(d=>{
    if(!d||busy())return d; const entries=[...d.entries],target=index+direction;
    if(!entries[target]||!entries[index])return d; [entries[index],entries[target]]=[entries[target]!,entries[index]!];return {...d,entries};
  });
  const drag=useEntryDrag(()=>draft()?.entries.length??0,busy,(from,to)=>draft.update(d=>{
    if(!d||busy())return d;const entries=[...d.entries];const [entry]=entries.splice(from,1);if(!entry)return d;entries.splice(to,0,entry);return {...d,entries};
  }));
  const add=(id:string,model:string)=>{if(!busy())draft.update(d=>{
    if(!d)return d;
    const index=d.entries.findIndex(e=>e.keyId===id&&e.model===model);
    return {...d,entries:index<0?[...d.entries,entryDraft({key_id:id,model})]:d.entries.filter((_,i)=>i!==index)};
  });};
  const write=async(action:()=>Promise<void>,saved=false)=>{
    if(busy()||(!saved&&draft()))return;
    if(staleSnapshot()){error.set("路由数据刷新失败，请先刷新后再操作");return;}
    busy.set(true);
    error.set("");
    try {
      await action();
      // Subsequent writes replace the whole route. Keep the editor locked to
      // the stale snapshot until refresh succeeds, so a later save cannot
      // overwrite newer server state.
      if (!await sync()) {
        error.set(saved ? "路由已保存，但刷新失败；请先刷新后再编辑" : "操作已生效，但刷新失败，请先刷新后再操作");
        return;
      }
      if(saved){draft.set(null);pickers.set([]);notify("路由已保存");}
    }catch(cause){error.set(errorText(cause));}finally{busy.set(false);}
  };
  const save=()=>{
    const value=draft();if(!value||busy())return;
    if(!value.alias.trim()){error.set("别名不能为空");return;}
    if(!value.entries.length){error.set("至少添加一个模型");return;}
    let entries:RouteRow["entries"];
    try {
      const seen=new Set<string>();
      entries=value.entries.map(entry=>{
        const weight=Number(entry.weight),key_id=Number(entry.keyId),model=entry.model.trim();
        if(!Number.isInteger(weight)||weight<1||weight>1000)throw Error("权重必须是 1–1000 的整数");
        if(!Number.isSafeInteger(key_id)||key_id<=0||!model)throw Error("请选择账号与模型");
        const identity=JSON.stringify([key_id,model]);if(seen.has(identity))throw Error("同一账号和模型不能重复");seen.add(identity);
        const out:RouteEntry={key_id,model,weight,label:entry.label.trim()||null,paused:entry.paused,fallback:entry.fallback};
        if(entry.concurrency.trim()) {const cap=Number(entry.concurrency);if(!Number.isSafeInteger(cap)||cap<1)throw Error("并发必须为正整数");out.max_concurrency=cap;}
        if(entry.tier!=="standard")out.service_tier=entry.tier;
        if(entry.rules.length)out.rules=entry.rules.map(rule=>({window:{start:rule.start,end:rule.end,days:ruleDays(rule.days)},effect:rule.effect}));
        return out;
      });
    }catch(cause){error.set(errorText(cause));return;}
    const context=value.context.trim()?Number(value.context):null;
    if(context!==null&&(!Number.isSafeInteger(context)||context<=0)){error.set("上下文必须为正整数");return;}
    const efforts=value.efforts===value.initialEfforts?undefined:value.efforts.split(/[,，\s]+/).filter(Boolean);
    const row:RouteRow={alias:value.alias.trim(),entries,strategy:value.strategy,sticky:value.sticky,context_window:context,note:value.note.trim()||null};
    void write(()=>props.gateway.putRoute(row.alias,routeBody(row,entries,efforts)),true);
  };
  const offeredModels=(picker:Picker)=>{
    const key=props.bootstrap()?.keys.find(k=>k.id===picker.keyId);
    if(!key||key.archived_at)return [];
    return (picker.models??[]).filter(m=>!key.allowed_models?.length||key.allowed_models.includes(m.id));
  };
  const tiersFor=(entry:EntryDraft)=>{
    const data=props.bootstrap();
    const key=data?.keys.find(k=>String(k.id)===entry.keyId);
    const provider=data?.providers.find(p=>p.id===key?.provider_id);
    const model=pickers().find(row=>row.keyId===key?.id&&row.models)?.models?.find(m=>m.id===entry.model) ?? key?.models?.find(m=>m&&typeof m==="object"&&"id" in m&&m.id===entry.model);
    const claims=model&&typeof model==="object"&&"service_tiers" in model&&Array.isArray(model.service_tiers) ? model.service_tiers.map(t=>String(t).toLowerCase()) : [];
    const publicOpenAI=provider?.name==="openai" && /^https:\/\/api\.openai\.com(?:\/|$)/.test(provider.base_url);
    const tiers=["standard"];
    if(claims.includes("fast")||claims.includes("priority")||(publicOpenAI&&!claims.length))tiers.push("fast");
    if(claims.includes("ultrafast")||(publicOpenAI&&["gpt-6-astra","gpt-6.1-sol","gpt-6.2-astra","gpt-6.2-sol"].includes(entry.model)))tiers.push("ultrafast");
    if(!tiers.includes(entry.tier))tiers.push(entry.tier);
    return tiers;
  };
  const tierLabel=(tier:string)=>serviceTierLabel(tier);
  const share=(index:number)=>{
    const entries=draft()?.entries??[], entry=entries[index];
    if(entry?.fallback)return "兜底：不参与权重分配";
    const result=nonFallbackShares(entries);
    if(!result.primaryCount)return "仅兜底条目";
    if(!result.valid)return "输入有效权重后显示比例";
    return `目标 ${(result.percents[index] ?? 0).toFixed(1)}%`;
  };
  return <PageBody>
    <If when={draft()!==null}>
      <View testID="route-editor" class="rounded-(--radius-card) border border-border bg-card" style={{padding:16,gap:10}}>
        <Text class="text-[13px] font-medium text-foreground">{draft()?.original?`编辑路由 ${draft()?.original}`:"添加路由"}</Text>
        <Line label="别名"><If when={Boolean(draft()?.original)} else={<EditInput value={draft()?.alias ?? ""} placeholder="路由别名" onChange={v=>patch("alias",v)}/>}><Text class="text-[13px] text-muted-foreground">{draft()?.alias}</Text></If></Line>
        <Line label="备注"><EditInput value={draft()?.note ?? ""} onChange={v=>patch("note",v)}/></Line>
        <Line label="最大上下文"><Each of={presets}>{preset=><Button label={preset()[1]} variant={draft()?.context===preset()[0]?"primary":"quiet"} onPress={()=>patch("context",draft()?.context===preset()[0]?"":preset()[0])}/>}</Each><EditInput width={100} value={draft()?.context??""} placeholder="自定义" onChange={v=>patch("context",v)}/><Text class="text-xs text-muted-foreground">单选；不选 = 不声明</Text></Line>
        <Line label="策略"><Each of={strategies}>{strategy=><Button label={strategy()[1]} variant={draft()?.strategy===strategy()[0]?"primary":"quiet"} onPress={()=>patch("strategy",strategy()[0])}/>}</Each><Text class="text-xs text-muted-foreground">每个条目 = 一个账号 × 一个模型</Text></Line>
        <Line label="粘性"><Button label="开启" variant={draft()?.sticky?"primary":"quiet"} onPress={()=>draft.update(d=>d&&!busy()?{...d,sticky:true}:d)}/><Button label="关闭" variant={draft()?.sticky?"quiet":"primary"} onPress={()=>draft.update(d=>d&&!busy()?{...d,sticky:false}:d)}/><Text class="text-xs text-muted-foreground">同一会话优先复用上次成功的账号；关闭后完全不记录偏好，只按策略分配</Text></Line>
        <Line label="档位"><EditInput value={draft()?.efforts ?? ""} placeholder="low,medium,high" onChange={v=>patch("efforts",v)}/></Line>
        <If when={draft()?.strategy==="ordered"}><Text class="text-xs text-muted-foreground">列表顺序 = 派发顺序（用 ↑↓ 调整）</Text></If>
        <If when={draft()?.strategy==="weighted"}><Text class="text-xs text-muted-foreground">权重为 1–1000 的整数，比例仅按非兜底条目计算；兜底条目不参与，冷却、并发限制及失败回退会改变实际分配。</Text></If>
        <Text class="text-xs text-muted-foreground">兜底条目仅在主池全部不可用时启用，不参与策略排序、权重与轮询</Text>
        <Text class="text-xs text-muted-foreground">路由模型（点下方选择行的模型 chip 添加）</Text>
        <If when={!draft()?.entries.length}><Text class="text-xs text-muted-foreground">还没有模型</Text></If>
        <Each of={draft()?.entries ?? []} key="index">{(entry,index)=><View testID={`route-edit-item-${index()}`} onLayout={e=>drag.layout(index(),e.bounds.origin.y,e.bounds.size.height)} class="border-t border-border" style={{gap:6,paddingTop:6}}>
          <InsertionLine index={index()} count={draft()?.entries.length??0} slot={drag.insertion()}/>
          <View style={{flexDirection:"row",alignItems:"center",gap:6,flexWrap:"wrap"}}><DragGrip id={`route-edit-grip-${index()}`} index={index()} drag={drag}/><Button label="↑" variant="quiet" disabled={index()===0} onPress={()=>move(index(),-1)}/><Button label="↓" variant="quiet" disabled={index()+1===(draft()?.entries.length??0)} onPress={()=>move(index(),1)}/><Text class="text-xs text-foreground">{`${accountName(props.bootstrap(),Number(entry().keyId))} · ${entry().model}`}</Text><Text class="text-xs text-warning">{stoppedReason(props.bootstrap(),Number(entry().keyId),entry().model)}</Text><Button label={entry().paused?"恢复":"暂停"} variant="quiet" onPress={()=>patchEntry(index(),"paused",!entry().paused)}/><Button label="兜底" variant={entry().fallback?"primary":"quiet"} onPress={()=>patchEntry(index(),"fallback",!entry().fallback)}/><If when={entry().fallback}><Text class="text-[11px] text-warning">主池不可用时启用</Text></If><View style={{flex:1}}/><Button label="×" variant="quiet" onPress={()=>removeEntry(index())}/></View>
          <If when={entry().manual}><View style={{flexDirection:"row",gap:8}}><Field label="账号 id" value={entry().keyId} onChange={v=>patchEntry(index(),"keyId",v)} width={100}/><Field label="模型" value={entry().model} onChange={v=>patchEntry(index(),"model",v)} width={250}/></View></If>
          <Line label="标签"><EditInput width={200} value={entry().label} onChange={v=>patchEntry(index(),"label",v)}/><View style={{flex:1}}/><Text class="text-xs text-muted-foreground">并发（该账号在此路由上的上限）</Text><EditInput width={72} value={entry().concurrency} onChange={v=>patchEntry(index(),"concurrency",v)}/></Line>
          <Line label="权重"><EditInput width={72} value={entry().weight} onChange={v=>patchEntry(index(),"weight",v)}/><Text class="text-xs text-muted-foreground">{draft()?.strategy==="weighted"?share(index()):"当前策略不使用权重（保存时保留）"}</Text></Line>
          <Line label="档位"><If when={tiersFor(entry()).length===1} else={<Each of={tiersFor(entry())}>{tier=><Button variant={entry().tier===tier()?"primary":"quiet"} label={tierLabel(tier())} onPress={()=>patchEntry(index(),"tier",tier())}/>}</Each>}><Text class="text-xs text-muted-foreground">标准</Text></If></Line>
          <Line label="规则"><Text class="text-[11px] text-muted-foreground">从上往下首个命中生效；有规则时未命中 = 关闭；空 = 始终可用</Text></Line>
          <Each of={entry().rules} key="index">{(rule,j)=><View style={{flexDirection:"row",gap:8,alignItems:"center",flexWrap:"wrap"}}><Field label="起" value={rule().start} onChange={v=>patchRule(index(),j(),"start",v)} width={80}/><Field label="止" value={rule().end} onChange={v=>patchRule(index(),j(),"end",v)} width={80}/><View style={{width:120,gap:4}}><Text class="text-[11px] text-muted-foreground">星期（1-7）</Text><Input testID={`route-days-${index()}-${j()}`} class="rounded-(--radius) border border-border bg-input text-foreground" style={{height:30,paddingHorizontal:8,fontSize:13}} value={rule().days} onChange={e=>patchRule(index(),j(),"days",e.value)}/></View><OptionField label="效果" value={rule().effect} options={["allow","deny"]} onChange={v=>patchRule(index(),j(),"effect",v)} width={120}/><Button label="移除规则" variant="quiet" onPress={()=>patchEntry(index(),"rules",entry().rules.filter((_,k)=>k!==j()))}/></View>}</Each>
          <Line label=""><Button label="＋ 添加规则" variant="quiet" onPress={()=>patchEntry(index(),"rules",[...entry().rules,{start:"08:00",end:"20:00",days:"",effect:"allow"}])}/></Line>
        </View>}</Each>
        <Each of={pickers()} key={row=>row.id}>{picker=><View testID={`route-picker-${picker().id}`} style={{gap:5}}>
          <View style={{flexDirection:"row",gap:6}}><Button label={`${picker().open?"▾":"▸"} ${picker().keyId===undefined?"选择账号…":accountName(props.bootstrap(),picker().keyId!)}`} variant="quiet" disabled={busy()} onPress={()=>changePicker(picker().id,{open:!picker().open})}/><View style={{flex:1}}/><Button label="×" variant="quiet" disabled={busy()} onPress={()=>pickers.update(rows=>rows.filter(row=>row.id!==picker().id))}/></View>
          <If when={picker().open}><Scroll style={{maxHeight:240,marginLeft:16}}><View class="border border-border" style={{gap:4,padding:6}}><Each of={(props.bootstrap()?.keys??[]).filter(k=>!k.archived_at)} key={key=>key.id}>{key=><Button label={`${accountName(props.bootstrap(),key().id)}${key().enabled?"":" · 账号已停用"}`} variant="quiet" disabled={busy()} onPress={()=>void loadModels(picker().id,key().id)}/>}</Each></View></Scroll></If>
          <If when={picker().loading}><Text class="text-xs text-muted-foreground">加载模型…</Text></If>
          <If when={Boolean(picker().error)}><Text class="text-xs text-destructive">{picker().error}</Text><Button label="重试" variant="quiet" disabled={busy()} onPress={()=>void loadModels(picker().id,picker().keyId!)}/></If>
          <If when={picker().models!==undefined}><View style={{flexDirection:"row",gap:6,flexWrap:"wrap",paddingLeft:24}}><If when={!offeredModels(picker()).length}><Text class="text-xs text-muted-foreground">没有可用模型</Text></If><Each of={offeredModels(picker())} key={model=>model.id}>{model=><Button label={model().id} variant={draft()?.entries.some(e=>e.keyId===String(picker().keyId)&&e.model===model().id)?"primary":"quiet"} disabled={busy()} onPress={()=>add(String(picker().keyId),model().id)}/>}</Each></View></If>
        </View>}</Each>
        <Button label="＋ 添加模型" variant="quiet" disabled={busy()} onPress={addPicker}/>
        <If when={error()!==""}><Text class="text-xs text-destructive">{error()}</Text></If>
        <View style={{flexDirection:"row",gap:8,justifyContent:"flex-end"}}><Button label="取消" variant="quiet" disabled={busy()} onPress={()=>{draft.set(null);if(!staleSnapshot())error.set("");}}/><Button label={busy()?"保存中…":"保存"} disabled={busy()||staleSnapshot()} onPress={save}/></View>
      </View>
    </If>
    <If when={error()!==""&&!draft()}><Text class="text-xs text-destructive">{error()}</Text></If>
    <StateView loading={!props.bootstrap()} error="" empty={!props.bootstrap()?.routes.length} emptyText="还没有路由"><RouteStage data={props.bootstrap()} recent={recent()} gatewayAddress={props.gateway.baseUrl} manage={manage()} busy={locked()||staleSnapshot()} edit={begin} remove={row=>void write(()=>props.gateway.deleteRoute(row.alias))} changeEntries={(row,entries)=>void write(()=>props.gateway.putRoute(row.alias,routeBody(row,entries)))} timezone={props.timezone}/></StateView>
  </PageBody>;
}
