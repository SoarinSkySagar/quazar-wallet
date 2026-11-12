// Runs in the page (MAIN world): the EIP-1193 provider dApps talk to, announced with
// EIP-6963 and installed as window.ethereum when no other wallet has claimed it.
// Requests travel page -> content script (postMessage) -> background (runtime message).

type Listener = (...args: any[]) => void;

const ICON =
  "data:image/svg+xml;base64," +
  btoa(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#7c5cff"/><stop offset="1" stop-color="#26c6da"/></linearGradient></defs><rect width="32" height="32" rx="8" fill="url(#g)"/><text x="16" y="22" font-family="sans-serif" font-size="18" font-weight="800" text-anchor="middle" fill="#0f1115">Q</text></svg>`,
  );

class QuazarProvider {
  readonly isQuazar = true;
  readonly isMetaMask = false;
  chainId: string | null = null;
  selectedAddress: string | null = null;
  private next = 0;
  private waiting = new Map<number, { resolve: (v: any) => void; reject: (e: any) => void }>();
  private listeners = new Map<string, Set<Listener>>();

  constructor() {
    window.addEventListener("message", (e) => {
      if (e.source !== window || e.data?.target !== "quazar-inpage") return;
      const m = e.data;
      if (m.event) {
        if (m.event === "accountsChanged") this.selectedAddress = m.data?.[0] ?? null;
        if (m.event === "chainChanged") this.chainId = m.data;
        this.emit(m.event, m.data);
        return;
      }
      const w = this.waiting.get(m.id);
      if (!w) return;
      this.waiting.delete(m.id);
      if (m.error) {
        const err: any = new Error(m.error.message);
        err.code = m.error.code;
        w.reject(err);
      } else w.resolve(m.result);
    });
    this.request({ method: "eth_chainId" }).then((c) => {
      this.chainId = c;
      this.emit("connect", { chainId: c });
    }).catch(() => undefined);
  }

  request({ method, params }: { method: string; params?: unknown[] | object }): Promise<any> {
    const id = ++this.next;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject });
      window.postMessage({ target: "quazar-content", id, payload: { method, params: params ?? [] } }, window.location.origin);
    }).then((r) => {
      if (method === "eth_requestAccounts" || method === "eth_accounts") this.selectedAddress = (r as string[])[0] ?? null;
      return r;
    });
  }

  // legacy helpers some dApps still call
  enable() {
    return this.request({ method: "eth_requestAccounts" });
  }
  isConnected() {
    return true;
  }

  on(event: string, fn: Listener) {
    if (!this.listeners.has(event)) this.listeners.set(event, new Set());
    this.listeners.get(event)!.add(fn);
    return this;
  }
  removeListener(event: string, fn: Listener) {
    this.listeners.get(event)?.delete(fn);
    return this;
  }
  off(event: string, fn: Listener) {
    return this.removeListener(event, fn);
  }
  private emit(event: string, data: unknown) {
    for (const fn of this.listeners.get(event) ?? []) {
      try {
        fn(data);
      } catch {}
    }
  }
}

const provider = new QuazarProvider();
const info = Object.freeze({ uuid: crypto.randomUUID(), name: "Quazar", icon: ICON, rdns: "io.quazar.wallet" });
const announce = () =>
  window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: Object.freeze({ info, provider }) }));
window.addEventListener("eip6963:requestProvider", announce);
announce();

(window as any).quazar = provider;
if (!(window as any).ethereum) {
  try {
    Object.defineProperty(window, "ethereum", { value: provider, configurable: true, writable: true });
  } catch {}
}
