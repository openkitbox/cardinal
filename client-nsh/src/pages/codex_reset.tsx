//! One connection's transient reset operations. The server owns inventory;
//! only a confirmed selection or an unresolved request identity lives here.
import { signal, Text, View, type JSX } from "nsh";
import { GatewayError, type Gateway, type OpenaiResetCredit, type OpenaiResetOutcome } from "../api";
import { displayTimestamp } from "../format";
import { Button } from "../ui";
import type { AccountView } from "./account_cards";

interface Target { id: number; providerId: number }
interface Selection { id: string; scope: string; expires: string | null }
type Action = Target & (
  | { phase: "details" }
  | { phase: "confirm"; credit: Selection }
  | { phase: "consume"; requestId: string }
  | { phase: "uncertain"; requestId: string; refreshing: boolean }
  | { phase: "detailsFailed" }
  | { phase: "result"; message: string; refreshing: boolean; probeStamp?: string }
);

function earliest(credits: OpenaiResetCredit[]): Selection | undefined {
  let selected: OpenaiResetCredit | undefined;
  let expiry = Infinity;
  for (const credit of credits) {
    if (credit.status !== "available" || !credit.id) continue;
    const parsed = credit.expires_at ? Date.parse(credit.expires_at) : Infinity;
    const time = Number.isFinite(parsed) ? parsed : Infinity;
    if (!selected || time < expiry) { selected = credit; expiry = time; }
  }
  return selected && { id: selected.id, scope: selected.reset_type ?? "全部限额窗口", expires: selected.expires_at };
}

function resultText(result: OpenaiResetOutcome): string | undefined {
  switch (result?.outcome) {
    case "reset": return result.windows_reset.length ? `重置卡已使用：${result.windows_reset.join("、")}` : "重置卡已使用";
    case "already_redeemed": return "重置卡已处理";
    case "nothing_to_reset": return "当前没有需要重置的额度";
    case "no_credit": return "当前没有可用重置卡";
    default: return undefined;
  }
}

function target(row: AccountView): Target {
  return { id: row.key.id, providerId: row.key.provider_id };
}

export class CodexResetActions {
  private readonly actions = signal<Record<number, Action | undefined>>({});
  constructor(private readonly gateway: Gateway, private readonly reload: () => Promise<unknown>) {}

  private put(id: number, action: Action | undefined): void {
    this.actions.update(current => ({ ...current, [id]: action }));
  }
  state(row: AccountView): Action | undefined {
    if (row.key.auth_kind !== "openai_oauth") return undefined;
    const state = this.actions()[row.key.id];
    return state?.providerId === row.key.provider_id ? state : undefined;
  }
  private stale(row: AccountView, state: Extract<Action, { phase: "result" }>): boolean {
    // A concurrent reload may supersede ours; the latest shared row owns freshness.
    return !state.probeStamp || !row.snapshot?.quota.codex_resets ||
      !(Date.parse(row.snapshot.fetched_at) >= Date.parse(state.probeStamp));
  }
  button(row: AccountView): { label: string; disabled: boolean } | undefined {
    if (row.key.auth_kind !== "openai_oauth") return undefined;
    const state = this.state(row);
    switch (state?.phase) {
      case "details": case "consume": return { label: "处理中…", disabled: true };
      case "confirm": return { label: "待确认", disabled: true };
      case "uncertain": return { label: "重试", disabled: state.refreshing };
      case "detailsFailed": return { label: "重试", disabled: false };
      case "result":
        if (state.refreshing) return { label: "刷新中…", disabled: true };
        if (this.stale(row, state)) return { label: "刷新", disabled: false };
    }
    return (row.snapshot?.quota.codex_resets?.available_count ?? 0) > 0 ? { label: "使用", disabled: false } : undefined;
  }
  async start(row: AccountView): Promise<void> {
    const button = this.button(row);
    if (!button || button.disabled) return;
    const state = this.state(row);
    if (state?.phase === "uncertain") {
      await this.consume(target(row), state.requestId);
    } else if (state?.phase === "result" && this.stale(row, state)) {
      await this.refresh(state);
    } else {
      await this.details(target(row));
    }
  }
  cancel(row: AccountView): void {
    if (this.state(row)?.phase === "confirm") this.put(row.key.id, undefined);
  }
  async confirm(row: AccountView): Promise<void> {
    const state = this.state(row);
    if (state?.phase !== "confirm") return;
    // Generate once, before the first write. Retrying an uncertain write must
    // omit the credit id to avoid revalidating an already-consumed credit.
    const requestId = crypto.randomUUID();
    await this.consume(target(row), requestId, state.credit.id);
  }
  private async details(account: Target): Promise<void> {
    this.put(account.id, { ...account, phase: "details" });
    try {
      const details = await this.gateway.openaiResetDetails(account.providerId, account.id);
      const credit = earliest(details.credits);
      if (credit) this.put(account.id, { ...account, phase: "confirm", credit });
      else await this.refresh({ ...account, phase: "result", message: "当前没有可用重置卡", refreshing: true });
    } catch {
      this.put(account.id, { ...account, phase: "detailsFailed" });
    }
  }
  private async consume(account: Target, requestId: string, creditId?: string): Promise<void> {
    this.put(account.id, { ...account, phase: "consume", requestId });
    let message: string | undefined;
    try {
      message = resultText(await this.gateway.consumeOpenaiReset(account.providerId, account.id, {
        redeem_request_id: requestId, ...(creditId === undefined ? {} : { credit_id: creditId }),
      }));
    } catch (error) {
      if (error instanceof GatewayError && error.status === 400) {
        await this.details(account);
        return;
      }
    }
    if (message !== undefined) {
      await this.refresh({ ...account, phase: "result", message, refreshing: true });
    } else {
      await this.refresh({ ...account, phase: "uncertain", requestId, refreshing: true });
    }
  }
  private async refresh(state: Extract<Action, { phase: "result" | "uncertain" }>): Promise<void> {
    this.put(state.id, { ...state, refreshing: true });
    let stamp: string | undefined;
    try {
      const probe = await this.gateway.refreshQuota(state.id);
      if (typeof probe?.fetched_at === "string" && Number.isFinite(Date.parse(probe.fetched_at))) stamp = probe.fetched_at;
    } catch { /* Still reload the shared snapshot. */ }
    try { await this.reload(); } catch { /* Keep the terminal result. */ }
    if (state.phase === "uncertain") {
      this.put(state.id, { ...state, refreshing: false });
      return;
    }
    this.put(state.id, { ...state, refreshing: false, probeStamp: stamp });
  }
}

export function CodexResetButton(props: { row: AccountView; actions: CodexResetActions; start: () => void }): JSX.Element {
  const button = () => props.actions.button(props.row);
  return <If when={button() !== undefined}>
    <Button testID={`reset-action-${props.row.key.id}`} label={button()?.label ?? ""} disabled={button()?.disabled} variant="quiet" onPress={props.start} />
  </If>;
}

export function CodexResetStatus(props: { row: AccountView; actions: CodexResetActions; timezone?: string; confirm: () => void; cancel: () => void }): JSX.Element {
  const state = () => props.actions.state(props.row);
  const selection = () => { const s = state(); return s?.phase === "confirm" ? s.credit : undefined; };
  const message = () => {
    const s = state();
    if (s?.phase === "detailsFailed") return "重置卡详情暂时无法读取，请重试";
    if (s?.phase === "uncertain") return "重置卡结果不确定，请稍后重试";
    if (s?.phase === "result") return s.message;
    return "";
  };
  const refreshFailed = () => { const s = state(); return s?.phase === "result" && !s.refreshing && props.actions.button(props.row)?.label === "刷新"; };
  return <View style={{ gap: 4 }}>
    <If when={selection() !== undefined}>
      <View class="border border-border rounded bg-background p-2" style={{ gap: 6 }}>
        <Text class="text-xs font-semibold text-foreground">使用 Codex 重置卡？</Text>
        <Text class="text-xs text-foreground">{`账号：${props.row.key.label} (#${props.row.key.id})`}</Text>
        <Text class="text-xs text-muted-foreground">{`作用范围：${selection()?.scope}`}</Text>
        <Text class="text-xs text-muted-foreground">{`过期时间：${selection()?.expires ? displayTimestamp(selection()?.expires, props.timezone).slice(0, 16) : "未知"}`}</Text>
        <Text class="text-xs text-destructive">将使用最早到期的一张卡，此操作不可撤销。</Text>
        <View style={{ flexDirection: "row", gap: 6, flexWrap: "wrap" }}>
          <Button testID={`reset-confirm-${props.row.key.id}`} label="使用重置卡" variant="danger" onPress={props.confirm} />
          <Button testID={`reset-cancel-${props.row.key.id}`} label="取消" variant="quiet" onPress={props.cancel} />
        </View>
      </View>
    </If>
    <If when={message() !== ""}><Text class="text-[11px] text-foreground">{message()}</Text></If>
    <If when={refreshFailed()}><Text class="text-[11px] text-destructive">额度刷新失败，请重试刷新</Text></If>
  </View>;
}
