//! Overview trend projection. Only aggregates are allocated; source rows stay read-only.
import { type JSX, Canvas, View, Text, Scroll, computed, signal } from "nsh";
import { type UsageWindow } from "./api";
import { money } from "./format";
import { Card, Segment } from "./ui";

export type Metric = "Token" | "金额" | "营收" | "请求";
export const splits = [["route", "路由"], ["model", "模型"], ["provider", "供应商"], ["client", "客户端"], ["user", "用户"]] as const;
const colors = ["#4f46e5", "#0ea5e9", "#10b981", "#f59e0b", "#ec4899", "#8b5cf6", "#64748b"];
export function count(n: number): string {
  return Math.abs(n) >= 1e9 ? `${(n / 1e9).toFixed(2)}B` : Math.abs(n) >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : Math.abs(n) >= 1000 ? `${(n / 1000).toFixed(1)}k` : String(n);
}
interface Aggregate extends UsageWindow { tokens: number; value: number; name: string; color: string; }
const numeric = (row: Record<string, unknown>, key: string) => typeof row[key] === "number" ? Number(row[key]) : 0;
function empty(name: string): Aggregate {
  return { name, color: "#b9b9c2", tokens: 0, value: 0, requests: 0, failed: 0, input_tokens: 0, output_tokens: 0, cached_input_tokens: 0, cost_usd: null, charged_microus: 0, timed_output: 0, timed_ms: 0, decode_ms: 0 };
}
function accumulate(a: Aggregate, row: Record<string, unknown>, v: number) {
  for (const key of ["requests", "failed", "input_tokens", "output_tokens", "cached_input_tokens", "charged_microus", "timed_output", "timed_ms", "decode_ms"] as const) a[key] = (a[key] ?? 0) + numeric(row,key);
  if (typeof row.cost_usd === "number") a.cost_usd = (a.cost_usd ?? 0) + row.cost_usd;
  a.tokens = a.input_tokens + a.output_tokens;
  a.value += v;
}
// The gateway trend API accepts offsets within ±14h. Validate before saving.
export function parseOffset(timezone: string): number | undefined {
  const match = /^([+-])(\d\d)(?::?(\d\d))?$/.exec(timezone.trim());
  if (!match) return undefined;
  const hours = Number(match[2]), minutes = Number(match[3] ?? 0);
  if (minutes > 59 || hours * 60 + minutes > 14 * 60) return undefined;
  return (match[1] === "-" ? -1 : 1) * (hours * 60 + minutes) * 60_000;
}
export interface ResolvedRange { since: number; until: number; offset: number }
export function resolveRange(days: number, custom: readonly [string,string] | null, timezone: string, now: number): ResolvedRange {
  const day = 86_400_000;
  const offset = parseOffset(timezone) ?? -new Date(now).getTimezoneOffset() * 60_000;
  const until = custom ? Date.parse(custom[1] + "T00:00:00Z") + day - offset : now;
  const since = custom ? Date.parse(custom[0] + "T00:00:00Z") - offset : days === 1 ? Math.floor((now + offset) / day) * day - offset : now - days * day;
  return {since: Math.min(until, Math.max(since, until - 370 * day)), until, offset};
}
export function bucketGrid(range: ResolvedRange): string[] {
  const hourly = range.until - range.since <= 25 * 3_600_000;
  const step = hourly ? 3_600_000 : 86_400_000;
  const start = Math.floor((range.since + range.offset) / step) * step;
  const end = Math.floor(Math.max(start, range.until + range.offset - 1) / step) * step;
  return Array.from({length:1 + (end-start)/step}, (_,i)=>{
    const iso = new Date(start+i*step).toISOString();
    return hourly ? iso.slice(0,13).replace("T"," ")+":00" : iso.slice(0,10);
  });
}
function prepare(rows: readonly Record<string,unknown>[], metric: Metric, split: string, grid: string[]) {
  const groups = new Map<string, Aggregate>();
  const buckets = new Map(grid.map(label => [label, new Map<string,number>()]));
  let total = 0;
  for (const row of rows) {
    const name = typeof row.category === "string" ? row.category : ({route:"（直连）",client:"（本机）",user:"（未归属）"}[split] ?? "（未知）");
    const label = String(row.bucket);
    const v = metric === "Token" ? numeric(row,"input_tokens")+numeric(row,"output_tokens") : metric === "金额" ? numeric(row,"cost_usd") : metric === "营收" ? numeric(row,"charged_microus") : numeric(row,"requests");
    const group = groups.get(name) ?? empty(name);
    accumulate(group,row,v);
    groups.set(name,group);
    const bucket = buckets.get(label) ?? new Map<string,number>();
    bucket.set(name,(bucket.get(name) ?? 0)+v);
    buckets.set(label,bucket);
    total += v;
  }
  const ranked = [...groups.values()].sort((a,b)=>b.value-a.value || a.name.localeCompare(b.name));
  const top = ranked.slice(0,7);
  top.forEach((a,i)=>a.color=colors[i]);
  const rest = ranked.slice(7);
  if(rest.length){
    const other=empty("其他");
    for(const a of rest) accumulate(other,{...a},a.value);
    top.push(other);
  }
  const columns = [...buckets].map(([label, map])=>{
    const parts = top.map((a,i)=>i===7 ? rest.reduce((sum,r)=>sum+(map.get(r.name)??0),0) : map.get(a.name)??0);
    return {label,parts,total:parts.reduce((a,b)=>a+b,0)};
  });
  const max = Math.max(0,...columns.map(c=>c.total));
  const power = max > 0 ? 10**Math.floor(Math.log10(max/4)) : 1;
  const step = [1,2,2.5,5,10].map(n=>n*power).find(n=>n*4>=max)??power*10;
  return {top,columns,total,max:step*4};
}
function metricValue(metric: Metric,v: number): string {
  return metric === "Token" ? count(v) : metric === "请求" ? String(Math.round(v)) : metric === "营收" ? money(v) : `$${v.toFixed(2)}`;
}
function stats(a: Aggregate, metric: Metric, total: number, sales: boolean): string {
  const values:string[]=[];
  if(metric!=="请求") values.push(`${a.requests}(${(total?100*a.value/total:0).toFixed(0)}%)`);
  if(metric!=="Token") values.push(`${count(a.tokens)} token`);
  if(metric!=="金额" && a.cost_usd!==null) values.push(`$${a.cost_usd.toFixed(2)}`);
  if(sales && metric!=="营收" && a.charged_microus>0) values.push(`营收 ${money(a.charged_microus)}`);
  if(a.decode_ms) values.push(`${(1000*a.timed_output/a.decode_ms).toFixed(1)}t/s`);
  values.push(`缓存 ${a.input_tokens>0 ? `${(100*a.cached_input_tokens/a.input_tokens).toFixed(0)}%` : "—"}`);
  return values.join(" · ");
}
export interface TrendSnapshot { rows:readonly Record<string,unknown>[]; range:ResolvedRange; split:string }
export function TrendChart(props:{snapshot:TrendSnapshot; split:string; sales:boolean; onSplit:(v:string)=>void}): JSX.Element {
  const metric=signal<Metric>("Token");
  const current=()=>!props.sales && metric()==="营收"?"Token":metric();
  const data=computed(()=>{
    const snapshot=props.snapshot;
    return prepare(snapshot.rows,current(),snapshot.split,bucketGrid(snapshot.range));
  });
  const ticks=()=>[4,3,2,1,0].map(i=>data().max*i/4);
  const hovered=signal<string|null>(null);
  const emphasized=signal<string|null>(null);
  const activeColumn=()=>data().columns.find(c=>c.label===hovered());
  const plotWidth=signal(640);
  const labelStride=computed(()=>Math.max(1,Math.ceil(data().columns.length/Math.max(1,Math.floor(plotWidth()/62)))));
  return <Card>
    <View style={{flexDirection:"row",justifyContent:"space-between",alignItems:"center",gap:8,flexWrap:"wrap"}}>
      <Segment idPrefix="trend-metric" options={(props.sales?["Token","金额","营收","请求"]:["Token","金额","请求"]).map(m=>[m,m])} value={current()} onChange={v=>metric.set(v as Metric)} />
      <Segment idPrefix="trend-split" options={splits} value={props.split} onChange={props.onSplit} />
    </View>
    <View style={{flexDirection:"row",gap:16,height:236}}>
      <View style={{flex:1,minWidth:0,flexDirection:"row",gap:6}}>
        <View style={{width:64,flexShrink:0,height:224,justifyContent:"space-between",paddingBottom:0}}>
          <Each of={ticks()}>{(tick)=><Text class="text-[11px] text-muted-foreground" style={{textAlign:"right",numberOfLines:1}}>{metricValue(current(),tick())}</Text>}</Each>
        </View>
        <View style={{flex:1,minWidth:0,height:236,position:"relative"}} onLayout={e=>plotWidth.set(Math.round(e.bounds.size.width))}>
          <View style={{position:"absolute",top:8,bottom:22,left:0,right:0,justifyContent:"space-between"}}><Each of={[0,1,2,3,4]}>{()=><View class="border-b border-border" style={{height:1}}/>}</Each></View>
          <Canvas style={{position:"absolute",top:8,left:0,right:0,height:206,pointerEvents:"none"}} draw={(cx,size)=>{
            const {columns,top,max}=data();
            const slot=size.width/Math.max(1,columns.length);
            const width=Math.min(30,slot*0.68);
            const hover=hovered(), emphasis=emphasized();
            columns.forEach((column,index)=>{
              let bottom=size.height;
              column.parts.forEach((part,i)=>{
                if(part<=0)return;
                const height=part/max*size.height;
                bottom-=height;
                cx.fillStyle=top[i]?.color??"#b9b9c2";
                cx.globalAlpha=(hover&&hover!==column.label?0.55:1)*(emphasis&&emphasis!==top[i]?.name?0.2:1);
                cx.fillRect(index*slot+(slot-width)/2,bottom,width,height);
              });
            });
          }}/>
          <View testID="trend-columns" style={{height:214,flexDirection:"row",alignItems:"flex-end"}}>
            <Each of={data().columns} key={column=>column.label}>{(column,index)=><View testID={`trend-bucket-${index()}`} onMouseEnter={()=>hovered.set(column().label)} onMouseLeave={()=>hovered.set(null)} onPress={()=>hovered.set(column().label)} style={{flex:1,minWidth:0,height:206}}/>}</Each>
          </View>
          <View style={{height:20,position:"relative",overflow:"hidden"}}><Each of={data().columns} key={column=>column.label}>{(column,index)=><If when={index()===data().columns.length-1 || (index()%labelStride()===0 && index()+labelStride()<=data().columns.length-1)}><Text class="text-[10px] text-muted-foreground" style={{position:"absolute",top:2,left:index()===data().columns.length-1?undefined:`${100*index()/data().columns.length}%`,right:index()===data().columns.length-1?0:undefined,width:48,textAlign:index()===data().columns.length-1?"right":"left",numberOfLines:1}}>{column().label.length>10?column().label.slice(11):column().label.slice(5)}</Text></If>}</Each></View>
          <If when={activeColumn()!==undefined}><View testID="trend-tooltip" class="bg-background border border-border rounded-md" style={{pointerEvents:"none",position:"absolute",top:10,left:10,padding:8,gap:4}}><Text class="text-xs font-semibold text-foreground">{hovered()} · {metricValue(current(),activeColumn()?.total??0)}</Text><Each of={data().top}>{(group,index)=><If when={(activeColumn()?.parts[index()]??0)>0}><View style={{flexDirection:"row",alignItems:"center",gap:6}}><View style={{width:8,height:8,backgroundColor:group().color}}/><Text class="text-xs text-foreground">{group().name} · {metricValue(current(),activeColumn()?.parts[index()]??0)}</Text></View></If>}</Each></View></If>
        </View>
      </View>
      <Scroll testID="trend-rank" style={{width:350,maxWidth:"45%",height:236}}><View><Each of={data().top}>{(group)=><View onMouseEnter={()=>emphasized.set(group().name)} onMouseLeave={()=>emphasized.set(null)} class="hover:bg-secondary" style={{padding:6,gap:4}}>
        <View style={{flexDirection:"row",alignItems:"center",gap:7}}><View style={{width:8,height:8,borderRadius:2,backgroundColor:group().color}}/><Text class="text-xs text-foreground" style={{flex:1,numberOfLines:1}}>{group().name}</Text><Text class="text-xs font-semibold text-foreground">{metricValue(current(),group().value)}</Text></View>
        <View class="bg-muted" style={{height:4,borderRadius:2,marginLeft:15}}><View style={{width:`${Math.max(1.5,100*group().value/Math.max(1,data().top[0]?.value??1))}%`,height:4,borderRadius:2,backgroundColor:group().color}}/></View>
        <View style={{marginLeft:15,flexDirection:"row",flexWrap:"wrap"}}><Text class="text-[11px] text-muted-foreground">{stats(group(),current(),data().total,props.sales)}</Text><If when={group().failed>0}><Text class="text-[11px] text-destructive">{` · ${group().failed}(${(100*group().failed/Math.max(1,group().requests)).toFixed(1)}%)`}</Text></If></View>
      </View>}</Each></View></Scroll>
    </View>
  </Card>;
}
