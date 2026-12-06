import { Storage, setColorScheme, signal } from "nsh";

export type Appearance = "light" | "dark" | "system";
const KEY = "cardinal.appearance";
export const appearance = signal<Appearance>("system");
export async function restoreAppearance(): Promise<void> {
  const value = await Storage.getItem(KEY).catch(() => null);
  if (value === "light" || value === "dark" || value === "system") {
    appearance.set(value);
    setColorScheme(value);
  }
}
export async function chooseAppearance(value: Appearance): Promise<void> {
  appearance.set(value);
  setColorScheme(value);
  await Storage.setItem(KEY, value);
}
