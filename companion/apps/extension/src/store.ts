import type { Store } from "@quazar/ui";

export const chromeStore: Store = {
  async get(key) {
    const r = await chrome.storage.local.get(key);
    return r[key];
  },
  async set(key, value) {
    await chrome.storage.local.set({ [key]: value });
  },
};

export async function connectedSites(): Promise<string[]> {
  return (await chromeStore.get<string[]>("connected")) ?? [];
}

export async function setConnectedSites(list: string[]) {
  await chromeStore.set("connected", list);
}

/** Tell the pages of `origin` (or all pages) about an event. */
export async function broadcast(event: string, data: unknown, origin?: string) {
  const tabs = await chrome.tabs.query({});
  for (const t of tabs) {
    if (!t.id || !t.url) continue;
    try {
      if (origin && new URL(t.url).origin !== origin) continue;
    } catch {
      continue;
    }
    chrome.tabs.sendMessage(t.id, { type: "event", event, data }).catch(() => undefined);
  }
}
