import { signal, Text, View } from "nsh";
import { Toast } from "nsh/base";

type Notice = { text: string; kind: "success" | "error" | "info" };
const notice = signal<Notice | null>(null);
let timer: ReturnType<typeof setTimeout> | undefined;
export function dismissNotice() {
  if (timer !== undefined) clearTimeout(timer);
  timer = undefined;
  notice.set(null);
}
export function notify(text: string, kind: Notice["kind"] = "success") {
  dismissNotice();
  notice.set({ text, kind });
  timer = setTimeout(dismissNotice, kind === "error" ? 5000 : 3000);
}
export function NoticeHost() {
  return <If when={notice() !== null}>
    <View style={{ position: "absolute", right: 16, bottom: 40, width: 300, zIndex: 100 }}>
      <Toast accessibilityLabel={notice()?.text ?? ""} onDismissRequest={dismissNotice} class="rounded-(--radius-card) border border-border bg-popover p-3">
        <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
          <View style={{ width: 8, height: 8, borderRadius: 4 }} class={notice()?.kind === "error" ? "bg-destructive" : notice()?.kind === "info" ? "bg-primary" : "bg-success"} />
          <Text style={{ flex: 1 }} class="text-xs text-foreground">{notice()?.text}</Text>
          <View onPress={dismissNotice}><Text class="text-xs text-muted-foreground">关闭提示</Text></View>
        </View>
      </Toast>
    </View>
  </If>;
}
