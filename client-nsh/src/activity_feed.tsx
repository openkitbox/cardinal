//! Overview's compact activity card. All attempt state comes from the shared feed.
import { type JSX, View, Text, computed, signal, effect } from "nsh";
import { activityRows, activityState, clientName, clientHue, isLive, type FeedRow } from "./activity";
import { displayTimestamp } from "./format";
import { count } from "./usage_chart";

const FEED_LIMIT = 17;
function stamp(at: number, timezone: string, today: number): string {
  const text = displayTimestamp(new Date(at).toISOString(), timezone);
  const date = displayTimestamp(new Date(today).toISOString(), timezone).slice(0, 10);
  const yesterday = new Date(Date.parse(date + "T00:00:00Z") - 86400000).toISOString().slice(0, 10);
  return text.startsWith(date) ? text.slice(11) : text.startsWith(yesterday) ? `昨天 ${text.slice(11, 16)}` : text.slice(5, 16);
}
function elapsed(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  return seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}
function meta(row: Readonly<FeedRow>): string {
  if (row.state === "running") return "连接中";
  if (row.state === "streaming") return `传输中 · ${count(row.bytes ?? 0)}B`;
  const m = row.metrics ?? {};
  const ms = m.total_ms ?? Math.max(0, row.updated - (row.started ?? row.updated));
  const parts = [ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms}ms`];
  const window = m.total_ms == null || m.ttft_ms == null || m.ttft_ms <= 0 ? 0 : m.total_ms - m.ttft_ms;
  const output = m.output_tokens;
  if (output != null && output > 0 && window >= 100 && output <= window * 10) parts.push(`${(output * 1000 / window).toFixed(0)} t/s`);
  if (m.input_tokens != null) {
    const input = m.input_tokens;
    const cached = m.cached_input_tokens;
    parts.push([input + (output ?? 0), input, output ?? 0, cached ?? 0].map(count).join("/"));
    parts.push(`缓 ${input > 0 && cached != null ? (Math.max(0, Math.min(1, cached / input)) * 100).toFixed(1) + "%" : "—"}`);
  }
  parts.push(row.state === "ok" ? "ok" : m.http_status == null ? "err" : `err(${m.http_status})`);
  return parts.join(" · ");
}
export function ActivityCard(props: {scope: string; timezone: string}): JSX.Element {
  const rows = computed<readonly Readonly<FeedRow>[]>(previous => {
    const scope = props.scope;
    const id = Number(scope.split(":")[1]);
    const byKey = scope.startsWith("key:");
    const live: Readonly<FeedRow>[] = [];
    const recent: Readonly<FeedRow>[] = [];
    for (const row of activityRows()) {
      if (scope !== "all" && (byKey ? row.callerKeyId : row.callerUserId) !== id) continue;
      if (isLive(row)) live.push(row);
      else if (recent.length < FEED_LIMIT) recent.push(row);
    }
    const remaining = Math.max(0, FEED_LIMIT - live.length);
    for (let i = 0; i < remaining && i < recent.length; i++) live.push(recent[i]!);
    // Changes outside the current scope or display limit must not wake Each.
    return previous && previous.length === live.length && live.every((row, i) => row === previous[i]) ? previous : live;
  });
  const hasLive = computed(() => rows().some(isLive));
  const now = signal(Date.now());
  effect(() => {
    if (!hasLive()) return;
    now.set(Date.now());
    const timer = setInterval(() => now.set(Date.now()), 1000);
    return () => clearInterval(timer);
  });
  return <View testID="activity-card" class="bg-card border border-border rounded-md" style={{padding:12}}>
    <If when={rows().length === 0}><View style={{height:26,justifyContent:"center",paddingHorizontal:4}}><Text class="text-[11px] text-muted-foreground">{activityState() || "暂无请求"}</Text></View></If>
    <Each of={rows()} key={row=>row.key}>{row => <View testID={`activity-row-${row().key.replace(":", "-")}`} style={{height:26,flexShrink:0,flexDirection:"row",alignItems:"center",gap:8,paddingHorizontal:4}}>
      <Text class="text-[11px] text-muted-foreground" style={{width:84,flexShrink:0,fontFamily:"Menlo",numberOfLines:1}}>{isLive(row()) ? elapsed(now() - (row().started ?? now())) : stamp(row().updated,props.timezone,Date.now())}</Text>
      <View style={{width:7,height:7,borderRadius:4,flexShrink:0,backgroundColor:clientHue(clientName(row().agent,row().caller))}}/>
      <Text class="text-[11px] text-foreground" style={{maxWidth:96,flexShrink:0,numberOfLines:1}}>{clientName(row().agent,row().caller)}</Text>
      <View class="bg-secondary rounded" style={{maxWidth:180,flexShrink:0,paddingHorizontal:5}}><Text class="text-[11px] text-muted-foreground" style={{fontFamily:"Menlo",numberOfLines:1}}>{row().route || row().clientModel || row().label}</Text></View>
      <Text class="text-[11px] text-muted-foreground" style={{minWidth:24,maxWidth:96,flexShrink:0,paddingHorizontal:4,numberOfLines:1}}>{({low:"L",medium:"M",high:"H",xhigh:"X",max:"MAX"} as Record<string,string>)[row().effort ?? ""] ?? (row().effort || "—")}</Text>
      <Text class="text-[11px] text-foreground" style={{flex:1,minWidth:0,numberOfLines:1}}>{[row().account,row().model?.replace(/^[^/]+\//, "")].filter(Boolean).join("/") || "—"}</Text>
      <Text class={`text-[11px] ${row().state === "error" ? "text-destructive" : "text-muted-foreground"}`} style={{flexShrink:1,maxWidth:"55%",numberOfLines:1,textAlign:"right"}}>{meta(row())}</Text>
    </View>}</Each>
  </View>;
}
