import { vi } from "vitest";

export interface MockResponseInit {
  status?: number;
  contentType?: string | null;
  headers?: Record<string, string>;
}

/** Build a minimal fetch Response compatible with jsdom + lib/api helpers. */
export function mockResponse(payload: unknown, init: MockResponseInit = {}): Response {
  const status = init.status ?? 200;
  const headers = new Headers(init.headers || {});
  const contentType = init.contentType === undefined ? "application/json" : init.contentType;
  if (contentType && !headers.has("content-type")) {
    headers.set("content-type", contentType);
  }
  return {
    ok: status >= 200 && status < 300,
    status,
    headers,
    json: async () => payload,
    text: async () => (typeof payload === "string" ? payload : JSON.stringify(payload)),
    blob: async () => new Blob([typeof payload === "string" ? payload : JSON.stringify(payload)]),
  } as unknown as Response;
}

export function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

/** Stub browser APIs used by lib/api downloads so anchor clicks stay in jsdom. */
export function stubDownloadApis() {
  const createObjectURL = vi.fn(() => "blob:mock-download");
  const revokeObjectURL = vi.fn();
  Object.defineProperty(URL, "createObjectURL", { configurable: true, value: createObjectURL });
  Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: revokeObjectURL });
  const click = vi
    .spyOn(HTMLAnchorElement.prototype, "click")
    .mockImplementation(() => undefined);
  return { createObjectURL, revokeObjectURL, click };
}
