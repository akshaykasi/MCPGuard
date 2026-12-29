import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

afterEach(() => {
  cleanup();
});

// jsdom does not implement ResizeObserver, which Radix primitives touch when
// dialogs and selects are mounted in unit tests. Access the globals through a
// loose record because lib.dom declares them as always present.
const globalWindow = window as unknown as Record<string, unknown>;

if (typeof globalWindow.ResizeObserver === "undefined") {
  class ResizeObserverStub {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  globalWindow.ResizeObserver = ResizeObserverStub;
}

if (typeof globalWindow.matchMedia === "undefined") {
  globalWindow.matchMedia = (query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  });
}
