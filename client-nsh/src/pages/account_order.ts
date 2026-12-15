//! Pure account-card ordering and pointer hit-testing.
//!
//! `PUT /api/keys/order` accepts every account id once, while the 全部 view
//! hides archived cards. A drag therefore reorders only the visible
//! subsequence and writes it back into the slots those cards already occupy.

export type DropSide = "before" | "after";
export interface CardRect {
  id: number;
  x: number;
  y: number;
  width: number;
  height: number;
}
export interface CardDrop {
  id: number;
  side: DropSide;
}

/** Which side of `rect` contains the pointer, or null outside it. */
export function hitSide(
  rect: Pick<CardRect, "x" | "y" | "width" | "height">,
  x: number,
  y: number,
): DropSide | null {
  if (x < rect.x || x > rect.x + rect.width || y < rect.y || y > rect.y + rect.height) {
    return null;
  }
  return x >= rect.x + rect.width / 2 ? "after" : "before";
}

function isSubsequence(all: readonly number[], visible: readonly number[]): boolean {
  let at = 0;
  for (const id of visible) {
    while (at < all.length && all[at] !== id) at++;
    if (at === all.length) return false;
    at++;
  }
  return true;
}

/**
 * The global order after dropping `dragged` on `side` of `target`.
 * Fails closed (returns `all` unchanged) when the move cannot be placed.
 */
export function reorderVisible(
  all: readonly number[],
  visible: readonly number[],
  dragged: number,
  target: number,
  side: DropSide,
): number[] {
  if (
    dragged === target ||
    !visible.includes(dragged) ||
    !visible.includes(target) ||
    !isSubsequence(all, visible)
  ) {
    return [...all];
  }
  const ordered = visible.filter((id) => id !== dragged);
  const anchor = ordered.indexOf(target);
  if (anchor < 0) return [...all];
  ordered.splice(side === "before" ? anchor : anchor + 1, 0, dragged);
  const slots: number[] = [];
  for (let slot = 0; slot < all.length; slot++) {
    if (visible.includes(all[slot]!)) slots.push(slot);
  }
  if (slots.length !== visible.length) return [...all];
  const next = [...all];
  for (let i = 0; i < slots.length; i++) next[slots[i]!] = ordered[i]!;
  return next;
}
