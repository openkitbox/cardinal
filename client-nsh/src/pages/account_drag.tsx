//! Pointer wiring for reordering account cards. Layout stays in the card
//! grid; this module only records card frames, tracks the dragged id and its
//! current insertion target, and commits the drop.
import { type JSX, View, signal } from "nsh";
import { hitSide, type CardDrop, type CardRect } from "./account_order";

export interface AccountDragHandle {
  layout(id: number, x: number, y: number, width: number, height: number): void;
  begin(id: number, pageX: number, pageY: number): boolean;
  move(pageX: number, pageY: number): void;
  end(): void;
  cancel(): void;
  dragging: () => number | null;
  target: () => CardDrop | null;
}

/** Drag state for one card grid. Pointer positions are converted to grid
 *  coordinates through the dragged card's start frame and pointer delta, so
 *  nested scrolls do not need a global offset. */
export function useAccountDrag(
  ids: () => readonly number[],
  locked: () => boolean,
  commit: (dragged: number, target: CardDrop) => void,
): AccountDragHandle {
  const rects = new Map<number, CardRect>();
  const dragging = signal<number | null>(null);
  const target = signal<CardDrop | null>(null);
  let source: number | null = null;
  let originX = 0;
  let originY = 0;
  let startX = 0;
  let startY = 0;
  function clear() {
    source = null;
    dragging.set(null);
    target.set(null);
  }
  return {
    layout: (id, x, y, width, height) => {
      rects.set(id, { id, x, y, width, height });
    },
    begin: (id, pageX, pageY) => {
      if (locked()) return false;
      const rect = rects.get(id);
      if (!rect) return false;
      source = id;
      originX = pageX;
      originY = pageY;
      startX = rect.x;
      startY = rect.y;
      dragging.set(id);
      target.set(null);
      return true;
    },
    move: (pageX, pageY) => {
      if (source === null || locked()) return;
      const x = startX + pageX - originX;
      const y = startY + pageY - originY;
      let next: CardDrop | null = null;
      for (const id of ids()) {
        const rect = rects.get(id);
        if (!rect) continue;
        const side = hitSide(rect, x, y);
        if (side !== null) {
          next = { id, side };
          break;
        }
      }
      const current = target();
      if (current?.id === next?.id && current?.side === next?.side) return;
      target.set(next);
    },
    end: () => {
      const from = source;
      const drop = target();
      clear();
      if (from === null || drop === null || locked()) return;
      commit(from, drop);
    },
    cancel: clear,
    dragging,
    target,
  };
}

/** The grab handle in the card's left padding, shown while the card is hovered. */
export function AccountDragGrip(props: {
  id: number;
  drag: AccountDragHandle;
  visible: boolean;
  active: boolean;
}): JSX.Element {
  return (
    <View
      testID={`account-grip-${props.id}`}
      accessibilityLabel="拖动排序"
      style={{
        position: "absolute",
        top: 14,
        left: 3.5,
        width: 12,
        height: 18,
        zIndex: 1,
        alignItems: "center",
        justifyContent: "center",
        cursor: props.active ? "grabbing" : "grab",
        opacity: props.visible ? 0.5 : 0,
      }}
      onStartShouldSetResponder={() => true}
      onResponderGrant={e => {
        props.drag.begin(props.id, e.pageX, e.pageY);
      }}
      onResponderMove={e => props.drag.move(e.pageX, e.pageY)}
      onResponderRelease={() => props.drag.end()}
      onResponderTerminate={props.drag.cancel}
    >
      <View style={{ flexDirection: "column", alignItems: "center", gap: 3 }}>
        <View style={{ width: 2, height: 2, borderRadius: 1 }} class="bg-muted-foreground" />
        <View style={{ width: 2, height: 2, borderRadius: 1 }} class="bg-muted-foreground" />
        <View style={{ width: 2, height: 2, borderRadius: 1 }} class="bg-muted-foreground" />
      </View>
    </View>
  );
}
