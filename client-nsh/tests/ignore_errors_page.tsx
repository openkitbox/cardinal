import { mount, signal, Text, View } from "nsh";
import { Gateway, type Bootstrap } from "../src/api";
import { pageActions } from "../src/page_actions";
import { CodexResetActions } from "../src/pages/codex_reset";
import { ProvidersPage } from "../src/pages/providers";

interface PatchCall {
  providerId: number;
  keyId: number;
  body: Record<string, unknown>;
}

const patches = signal<PatchCall[]>([]);
const clearRests = signal<number[]>([]);
const data = signal<Bootstrap>({
  providers: [
    {
      id: 10,
      name: "openai",
      protocol: "openai_chat",
      base_url: "https://api.openai.com/v1",
      auth_scheme: "bearer",
      dns: "overseas",
      enabled: true,
    },
    {
      id: 20,
      name: "kiro",
      protocol: "kiro",
      base_url: "https://kiro.example.invalid",
      auth_scheme: "bearer",
      dns: "overseas",
      enabled: true,
    },
  ],
  keys: [
    {
      id: 1,
      provider_id: 10,
      label: "OpenAI-1",
      enabled: true,
      position: 1,
      auth_kind: "static",
      ignore_errors: false,
    },
    {
      id: 2,
      provider_id: 20,
      label: "Kiro-1",
      enabled: true,
      position: 2,
      auth_kind: "kiro_oidc",
      ignore_errors: true,
    },
  ],
  routes: [],
  gateway_keys: [],
  rests: [
    {
      key_id: 1,
      provider_id: 10,
      model: null,
      rest_until: new Date(Date.now() + 3_600_000).toISOString(),
      reason: "429",
    },
  ],
});

class MockGateway extends Gateway {
  override async patchUpstreamKey(
    providerId: number,
    keyId: number,
    body: Record<string, unknown>,
  ): Promise<void> {
    // Yield a macrotask turn like real fetch() so the menu's close event runs
    // before bootstrap refreshes.
    await new Promise<void>(resolve => setTimeout(resolve, 0));
    patches.update(prev => [...prev, { providerId, keyId, body }]);
    data.update(prev => ({
      ...prev,
      keys: prev.keys.map(key =>
        key.id === keyId && typeof body.ignore_errors === "boolean"
          ? { ...key, ignore_errors: body.ignore_errors }
          : key,
      ),
      rests:
        body.ignore_errors === true
          ? (prev.rests ?? []).filter(rest => rest.key_id !== keyId)
          : prev.rests,
    }));
  }

  override async clearRest(keyId: number): Promise<void> {
    clearRests.update(prev => [...prev, keyId]);
  }
}

const gateway = new MockGateway("https://example.invalid", "");
const actions = new CodexResetActions(gateway, async () => {});

mount(() => (
  <View style={{ flex: 1 }}>
    <View>{pageActions("账号")?.right()}</View>
    <Text testID="patch-log">{JSON.stringify(patches())}</Text>
    <Text testID="clear-rest-log">{JSON.stringify(clearRests())}</Text>
    <ProvidersPage
      gateway={gateway}
      bootstrap={() => data()}
      reload={() => {}}
      resetActions={actions}
      pools={[]}
      savePools={async () => {}}
    />
  </View>
));
