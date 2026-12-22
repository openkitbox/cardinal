import { reorderVisible, type CardDrop } from "./account_order";

export interface AccountPool {
  name: string;
  ids: number[];
}

export function cleanPools(input: unknown): AccountPool[] {
  const pools: AccountPool[] = [];
  const taken = new Set<number>();
  if (!Array.isArray(input)) return pools;
  for (const item of input) {
    if (typeof item?.name !== "string" || !item.name.trim() || !Array.isArray(item.ids)) continue;
    const ids = [...new Set<number>(item.ids)].filter(id => Number.isSafeInteger(id) && id > 0 && !taken.has(id));
    if (ids.length < 2) continue;
    ids.forEach(id => taken.add(id));
    pools.push({ name: item.name.trim(), ids });
  }
  return pools;
}

export function changePool(pools: AccountPool[], original: AccountPool | undefined, draft: AccountPool | null): AccountPool[] | undefined {
  if (original && !pools.includes(original)) return;
  const others = pools.filter(pool => pool !== original);
  if (!draft) return others;
  const next = cleanPools([draft])[0];
  if (!next || others.some(pool => pool.ids.some(id => next.ids.includes(id)))) return;
  return [...others, next];
}

type Member = { key: { id: number; archived_at?: string | null } };
export interface DisplayCard<T extends Member> {
  id: number;
  row: T;
  pool?: AccountPool;
  members: T[];
}

export function mixedCards<T extends Member>(rows: readonly T[], pools: AccountPool[], matches: (row: T) => boolean): DisplayCard<T>[] {
  const owners = new Map<number, AccountPool>();
  for (const pool of pools) for (const id of pool.ids) owners.set(id, pool);
  const grouped = new Map<AccountPool, DisplayCard<T>>();
  const cards: DisplayCard<T>[] = [];
  for (const row of rows) {
    const id = row.key.id;
    const pool = row.key.archived_at ? undefined : owners.get(id);
    const existing = pool && grouped.get(pool);
    if (existing) existing.members.push(row);
    else {
      const card = { id, row, pool, members: [row] };
      cards.push(card);
      if (pool) grouped.set(pool, card);
    }
  }
  return cards.filter(card => card.members.some(matches));
}

export function reorderCards<T extends Member>(all: number[], cards: DisplayCard<T>[], dragged: number, drop: CardDrop): number[] {
  const anchors = cards.map(card => card.id);
  const order = reorderVisible(all, anchors, dragged, drop.id, drop.side);
  if (order.every((id, index) => id === all[index])) return all;
  const blocks = new Map(cards.map(card => [card.id, card.members.map(row => row.key.id)]));
  const placed = order.flatMap(id => blocks.get(id) ?? []);
  const slots = new Set(placed);
  let index = 0;
  return all.map(id => slots.has(id) ? placed[index++]! : id);
}
