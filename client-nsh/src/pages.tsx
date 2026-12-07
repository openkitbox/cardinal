//! Overview and settings pages; page-local state and actions stay here.
import { type JSX, type Resource, Text, View, Scroll, resource, signal, computed, effect, cleanup } from "nsh";
import { Input, type DatePickerValue } from "nsh/base";
import { FilterToolbar, PeriodControls, Filter } from "./filter_controls";
import { type Bootstrap, type UsageWindow, Gateway } from "./api";
import { type AppConfig, normalizeBaseUrl } from "./config";
import { money } from "./format";
import { Button, Badge, PageBody, StateView, PAGE_MARGIN } from "./ui";
import { MailCard, ProvidersCard, SettingGroup, SettingRow, SettingSwitch } from "./portal_form";
import { appearance, chooseAppearance, type Appearance } from "./preferences";
import { notify } from "./toast";
import { activityPersistedRevision } from "./activity";
import { ActivityCard } from "./activity_feed";
import { cardRows, loadPaymentStatus, type PaymentView } from "./payment_status";
import { count, TrendChart, type TrendSnapshot, resolveRange, parseOffset } from "./usage_chart";
import { usePageActions } from "./page_actions";

interface CommonProps {
  gateway: Gateway;
  bootstrap: () => Bootstrap | undefined;
  reload: () => void;
}
interface OverviewQuery {
  days: number;
  custom: readonly [string,string] | null;
  split: string;
  scope: string;
  timezone: string;
  revision: number;
}
interface OverviewResult {
  query: OverviewQuery;
  usage: UsageWindow;
  snapshot: TrendSnapshot;
}
function sameWindow(a: OverviewQuery, b: OverviewQuery): boolean {
  return a.days===b.days && a.custom?.[0]===b.custom?.[0] && a.custom?.[1]===b.custom?.[1]
    && a.scope===b.scope && a.timezone===b.timezone && a.revision===b.revision;
}
function Kpi(props: {label:string; value:string; sub?:string; rate?:number}): JSX.Element {
  return <View class="bg-card border border-border rounded-md" style={{minWidth:0,padding:12,gap:10,minHeight:112}}>
    <Text class="text-[11px] text-muted-foreground">{props.label}</Text>
    <Text class="text-foreground" style={{fontSize:22,fontWeight:600}}>{props.value}</Text>
    <If when={props.rate!==undefined} else={<Text class="text-[11px] text-muted-foreground">{props.sub}</Text>}>
      <View class="bg-muted" style={{height:4,borderRadius:2}}><View class="bg-primary" style={{height:4,borderRadius:2,width:`${Math.max(0,Math.min(100,(props.rate??0)*100))}%`}}/></View>
    </If>
  </View>;
}
export function OverviewPage(props: CommonProps & { config: AppConfig; visible: boolean }): JSX.Element {
  const days=signal(1);
  const custom=signal<[string,string]|null>(null);
  const split=signal("route");
  const scope=signal("all");
  const users=resource(()=>props.visible?props.gateway:false,async gateway=>gateway.users());
  const clients=computed(()=>[{value:"all",title:"全部"},...(props.bootstrap()?.gateway_keys??[]).filter(k=>k.login==="owner").map(k=>({value:`key:${k.id}`,title:k.label})),...(users()?.items??[]).filter(u=>u.login!=="owner").map(u=>({value:`user:${u.id}`,title:`用户 ${u.login}`,group:"按用户"}))]);
  const revision=signal(0);
  let coveredRevision=activityPersistedRevision();
  let timer:ReturnType<typeof setTimeout>|undefined;
  let wasHidden=false;
  let data: Resource<OverviewResult>;
  data=resource(()=>{
    if(!props.visible){wasHidden=true;return false;}
    return {days:days(),custom:custom(),split:split(),scope:scope(),timezone:props.config.timezone,revision:revision()};
  },async (query,info)=>{
    // Resource retains the last success, owns cancellation, and only publishes
    // the latest load. Compare against that success, never an in-flight result.
    const previous=data?.();
    const reuse=previous && !wasHidden && sameWindow(previous.query,query);
    const range=reuse?previous.snapshot.range:resolveRange(query.days,query.custom,query.timezone,Date.now());
    const options={signal:info.signal,since:new Date(range.since).toISOString(),until:new Date(range.until).toISOString(),...(query.scope.startsWith("key:")?{keyId:Number(query.scope.slice(4))}:query.scope.startsWith("user:")?{userId:Number(query.scope.slice(5))}:{})};
    if(reuse){
      if(previous.query.split===query.split)return previous;
      const trend=await props.gateway.usageTrend(query.days,query.split,{...options,offsetSeconds:range.offset/1000});
      return {query,usage:previous.usage,snapshot:{rows:trend.items,range,split:query.split}};
    }
    // Only a successful full reload covers ledger flushes observed at its start.
    // A failed or cancelled load leaves them pending for the next attempt.
    if(timer!==undefined)clearTimeout(timer);
    timer=undefined;
    const covered=activityPersistedRevision();
    const [usage,trend]=await Promise.all([props.gateway.usageWindow(query.days,options),props.gateway.usageTrend(query.days,query.split,{...options,offsetSeconds:range.offset/1000})]);
    // Reentry still needs a full refresh if this load fails or is superseded.
    if(!info.signal.aborted){
      wasHidden=false;
      coveredRevision=covered;
    }
    return {query,usage,snapshot:{rows:trend.items,range,split:query.split}};
  });
  const usage=()=>data()?.usage;
  // Coalesce ledger flushes into at most one overview refresh per 15 seconds;
  // explicit filter changes and manual refresh still load immediately.
  const schedule=()=>{if(timer!==undefined)return;timer=setTimeout(()=>{timer=undefined;if(props.visible&&!data.loading()&&activityPersistedRevision()!==coveredRevision)revision.update(n=>n+1);},15000);};
  effect(()=>{
    const next=activityPersistedRevision();
    if(!props.visible){if(timer!==undefined)clearTimeout(timer);timer=undefined;return;}
    if(!data.loading()&&next!==coveredRevision)schedule();
  });
  cleanup(()=>{if(timer!==undefined)clearTimeout(timer);});
  const rate=()=>usage()?.input_tokens ? (usage()?.cached_input_tokens??0)/(usage()?.input_tokens??1) : undefined;
  const ok=()=>(usage()?.requests??0)-(usage()?.failed??0);
  const pick=(value:DatePickerValue)=>{if(!value)custom.set(null);else if(Array.isArray(value)&&value[0]&&value[1])custom.set([value[0],value[1]]);};
  usePageActions("概览",()=> <FilterToolbar>
    <PeriodControls period={days()===1?0:days()} custom={custom()} idPrefix="usage" onPeriod={value=>{custom.set(null);days.set(value===0?1:value);}} onDateChange={pick}/>
    <Filter testID="usage-client" label="客户端" options={clients()} value={scope()} onChange={value=>scope.set(value||"all")}/>
    <Button label="刷新" variant="quiet" onPress={()=>{props.reload();users.refetch();revision.update(n=>n+1);}}/>
  </FilterToolbar>);
  const selectionPending=()=>{
    const previous=data()?.query;
    return previous!==undefined && (previous.days!==days() || previous.custom?.[0]!==custom()?.[0]
      || previous.custom?.[1]!==custom()?.[1] || previous.scope!==scope()
      || previous.split!==split() || previous.timezone!==props.config.timezone);
  };
  return <PageBody>
    {/* Use the existing top margin rather than inserting a row into the page. */}
    <If when={data()!==undefined && (data.error()!==undefined || (data.loading() && selectionPending()))}>
      <View style={{position:"absolute",top:4,right:PAGE_MARGIN,left:PAGE_MARGIN,alignItems:"flex-end",pointerEvents:"none"}}>
        <Text class={data.loading()?"text-[11px] text-muted-foreground":"text-[11px] text-destructive"} style={{numberOfLines:1}}>{data.loading()?"用量刷新中，显示上次结果…":"用量刷新失败，显示上次结果"}</Text>
      </View>
    </If>
    <StateView loading={data.loading() && data()===undefined} error={data()===undefined && data.error()!==undefined?"用量加载失败，请刷新重试":""} empty={usage()?.requests===0} emptyText="暂无用量">
      <View style={{gap:16}}>
        <View style={{display:"grid",gridTemplateColumns:`minmax(max-content, 1fr) repeat(${props.config.salesMode?5:4}, minmax(0, 1fr))`,gap:16}}>
          <Kpi label="Token" value={count((usage()?.input_tokens??0)+(usage()?.output_tokens??0))} sub={`输入 ${count(usage()?.input_tokens??0)} · 输出 ${count(usage()?.output_tokens??0)} · 缓存 ${count(usage()?.cached_input_tokens??0)}`}/>
          <Kpi label="请求" value={String(usage()?.requests??0)} sub={usage()?.failed ? `${usage()?.failed} 次失败 · 成功 ${(100*ok()/Math.max(1,usage()?.requests??0)).toFixed(1)}%` : "无失败"}/>
          <If when={props.config.salesMode}><Kpi label="营收" value={money(usage()?.charged_microus)} sub="扣费合计"/></If>
          <Kpi label="缓存命中率" value={rate()===undefined?"—":`${((rate()??0)*100).toFixed(1)}%`} rate={rate()??0}/>
          <Kpi label="金额" value={usage()?.cost_usd==null?"—":`$${usage()?.cost_usd?.toFixed(2)}`} sub={usage()?.unpriced?`${usage()?.unpriced} 条未计价`:"生效金额"}/>
          <Kpi label="输出速度" value={usage()?.decode_ms?`${Math.round((usage()?.timed_output??0)*1000/(usage()?.decode_ms??1))} token/s`:"—"} sub={ok()>0&&usage()?.timed_ms?`平均每请求 ${((usage()?.timed_ms??0)/ok()/1000).toFixed(1)} 秒`:"无计时数据"}/>
        </View>
        <If when={data()!==undefined}><TrendChart snapshot={data()!.snapshot} split={split()} sales={props.config.salesMode} onSplit={split.set}/></If>
      </View>
    </StateView>
    <If when={props.visible}><ActivityCard scope={scope()} timezone={props.config.timezone}/></If>
  </PageBody>;
}

const settingsPages = [["常规","运行状态、显示和业务偏好"],["邮件发送","配置 Gateway 的邮件发送方式"],["第三方登录","管理 Gateway 中保存的 OAuth provider"],["在线支付","只读展示本地 Gateway 配置的公开字段"]] as const;
type SettingsTab=typeof settingsPages[number][0];
export function SettingsPage(props: {
  config: AppConfig; gateway: Gateway; reload: () => void;
  onSaveGui: (timezone:string,salesMode:boolean)=>Promise<void>;
  onConnect: (listen:string,key:string)=>void;
  connection: ()=>"connecting"|"connected"|"unavailable";
}): JSX.Element {
  const tab=signal<SettingsTab>("常规");
  const search=signal("");
  const timezone=signal(props.config.timezone);
  const salesMode=signal(props.config.salesMode);
  const advanced=signal(false);
  const listen=signal(props.config.baseUrl);
  const key=signal(props.config.adminKey);
  const message=signal("");
  const saveError=signal("");
  const saving=signal(false);
  const payment=resource(async ():Promise<PaymentView>=>props.config.path?loadPaymentStatus(props.config.path):{state:"unavailable",channel:"",notifyUrl:"",platformKeys:[]});
  const save=async(tz:string,sales:boolean)=>{if(saving())return;const trimmed=tz.trim();if(trimmed&&parseOffset(trimmed)===undefined){saveError.set("无法解析时区：请用 ±HH:MM 形式，如 +08:00（范围 ±14:00）");return;}saveError.set("");saving.set(true);try{await props.onSaveGui(trimmed,sales);salesMode.set(sales);notify("本地显示设置已保存");}catch{saveError.set("本地显示设置保存失败");notify("本地显示设置保存失败","error");}finally{saving.set(false);}};
  const portalNotice=(text:string)=>notify(text.includes("失败")?"设置操作失败，请查看表单":text,text.includes("失败")?"error":"success");
  return <View style={{flex:1,flexDirection:"row",minHeight:0}}>
    <View testID="settings-nav" class="bg-card border-r border-border" style={{width:220,maxWidth:"30%",padding:10,gap:6}}>
      <Input class="bg-background border border-border rounded-md text-foreground" style={{height:26,paddingHorizontal:10,fontSize:12}} placeholder="Search..." value={search()} onChange={e=>search.set(e.value)}/>
      <Each of={settingsPages.filter(p=>p[0].includes(search()))}>{(p)=><View onPress={()=>tab.set(p()[0])} class={tab()===p()[0]?"bg-secondary":"bg-card"} style={{paddingHorizontal:6,height:23,borderRadius:6,justifyContent:"center"}}><Text class="text-xs text-foreground">{p()[0]}</Text></View>}</Each>
    </View>
    <View style={{flex:1,minWidth:0}}>
      <View class="border-b border-border" style={{padding:12,gap:12}}><Text class="text-[13px] font-medium text-foreground">{tab()}</Text><Text class="text-xs text-muted-foreground">{settingsPages.find(p=>p[0]===tab())?.[1]}</Text></View>
      <Scroll style={{flex:1,minHeight:0}}><View style={{padding:12,gap:28}}>
        <If when={tab()==="常规"}>
          <SettingGroup title="运行状态" detail="当前 GUI 与独立 Gateway 的连接信息">
            <SettingRow label="运行模式" value="HTTP 客户端（gateway 独立进程：cardinal-gateway）"/>
            <SettingRow label="网关" value={props.gateway.baseUrl}/>
            <SettingRow label="状态"><View style={{flexDirection:"row",alignItems:"center",gap:8}}><Badge label={props.connection()==="connecting"?"连接中…":props.connection()==="connected"?"已连接":"未连接"} tone={props.connection()==="connecting"?"muted":props.connection()==="connected"?"ok":"error"}/></View></SettingRow>
          </SettingGroup>
          <SettingGroup title="显示"><SettingRow label="显示时区" detail="空值表示跟随系统"><View style={{flexDirection:"row",gap:8,alignItems:"center"}}>
            <Input testID="settings-timezone" class="bg-background border border-border rounded-md text-foreground" style={{width:240,height:30,paddingHorizontal:10,fontSize:12}} value={timezone()} placeholder="±HH:MM，如 +08:00 (空 = 跟随系统)" onChange={e=>timezone.set(e.value)}/>
            <Button label="保存" variant="quiet" disabled={saving()} onPress={()=>void save(timezone(),salesMode())}/>
          </View></SettingRow></SettingGroup>
          <If when={!!saveError()}><Text class="text-xs text-destructive">{saveError()}</Text></If>
          <SettingGroup title="业务"><SettingRow label="销售模式" detail="关闭后概览页不显示营收"><SettingSwitch checked={salesMode()} onChange={v=>{void save(props.config.timezone,v);}} label="销售模式"/></SettingRow></SettingGroup>
          <View style={{alignSelf:"flex-start"}}><Button label={advanced()?"收起本机选项":"本机选项"} variant="quiet" onPress={()=>advanced.set(!advanced())}/></View>
          <If when={advanced()}>
            <SettingGroup title="网关连接"><SettingRow label="地址"><Input testID="settings-gateway-address" class="bg-background border border-border rounded-md text-foreground" style={{width:320,height:30,paddingHorizontal:8}} value={listen()} onChange={e=>listen.set(e.value)}/></SettingRow>
            <SettingRow label="令牌（仅本次会话，不写回文件）"><Input class="bg-background border border-border rounded-md text-foreground" style={{width:320,height:30,paddingHorizontal:8}} masked value={key()} onChange={e=>key.set(e.value)}/></SettingRow>
            <View style={{flexDirection:"row",justifyContent:"flex-end",gap:8}}><Button label="测试连接" variant="quiet" onPress={()=>{void new Gateway(normalizeBaseUrl(listen()),key()).bootstrap().then(()=>message.set("连接正常")).catch(()=>message.set("连接失败"));}}/><Button label="应用连接" variant="quiet" onPress={()=>{props.onConnect(listen(),key());message.set("已切换网关，令牌仅本次会话生效");}}/><Button label="刷新数据" variant="quiet" onPress={props.reload}/></View>
            <Text class="text-xs text-muted-foreground">{message()}</Text>
            </SettingGroup>
            <SettingGroup title="外观"><SettingRow label="主题颜色"><View style={{flexDirection:"row",gap:6}}><Each of={[["light","浅色"],["dark","深色"],["system","跟随系统"]] as const}>{(row)=><Button label={row()[1]} variant={appearance()===row()[0]?"primary":"quiet"} onPress={()=>void chooseAppearance(row()[0] as Appearance).catch(()=>notify("主题偏好保存失败","error"))}/>}</Each></View></SettingRow></SettingGroup>
          </If>
        </If>
        <If when={tab()==="邮件发送"}><MailCard gateway={props.gateway} onMessage={portalNotice}/></If>
        <If when={tab()==="第三方登录"}><ProvidersCard gateway={props.gateway} onMessage={portalNotice}/></If>
        <If when={tab()==="在线支付"}><SettingGroup title="支付配置" detail="RSA 私钥由 Gateway 环境变量注入，GUI 不保存也不显示"><StateView loading={payment.loading()} error=""><View style={{gap:12}}><Each of={cardRows(payment()??{state:"unavailable",channel:"",notifyUrl:"",platformKeys:[]})}>{(row)=><SettingRow label={row()[0]} value={row()[1]}/>}</Each></View></StateView></SettingGroup></If>
      </View></Scroll>
    </View>
  </View>;
}
