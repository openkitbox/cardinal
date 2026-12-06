//! Page-owned toolbar controls, rendered by the application shell. A page
//! registers callbacks once in its component scope; cleanup removes its slot.
import { type JSX, cleanup, signal } from "nsh";

type Tab = "概览" | "账号" | "路由" | "请求" | "用户" | "密钥" | "设置";
interface Actions {
  right: () => JSX.Element;
  adjacent?: () => JSX.Element;
}
const slots = signal<Partial<Record<Tab, Actions>>>({});

export function usePageActions(tab: Tab, right: Actions["right"], adjacent?: Actions["adjacent"]): void {
  const actions = { right, adjacent };
  slots.update((current) => ({ ...current, [tab]: actions }));
  cleanup(() => slots.update((current) => current[tab] === actions ? { ...current, [tab]: undefined } : current));
}

export function pageActions(tab: Tab): Actions | undefined {
  return slots()[tab];
}
