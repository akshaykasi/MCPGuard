import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tsconfigPaths from "vite-tsconfig-paths";

export default defineConfig({
  plugins: [tsconfigPaths(), react()],
  test: {
    environment: "jsdom",
    setupFiles: ["./vitest.setup.ts"],
    include: ["__tests__/**/*.test.{ts,tsx}"],
    exclude: ["node_modules/**", ".next/**", "e2e/**"],
    // The default worker_threads pool crashed Node 24 on the constrained Windows
    // build host; forks keep runs stable locally and in CI.
    pool: "forks",
    fileParallelism: false,
    restoreMocks: true,
    css: false,
  },
});
