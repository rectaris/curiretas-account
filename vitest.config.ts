import { resolve } from "node:path";
import {
  cloudflareTest,
  readD1Migrations,
} from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest(async () => ({
      wrangler: { configPath: "./wrangler.dev.jsonc" },
      miniflare: {
        bindings: {
          ENVIRONMENT: "development",
          ACCOUNT_ORIGIN: "http://localhost",
          TOOL_ORIGIN: "http://localhost",
          GOOGLE_REDIRECT_URI: "http://localhost/auth/google/callback",
          GOOGLE_CLIENT_ID: "test-google-client",
          GOOGLE_CLIENT_SECRET: "test-google-secret",
          GOOGLE_LOGIN_ENABLED: "false",
          DISCORD_REDIRECT_URI: "http://localhost/auth/discord/callback",
          DISCORD_CLIENT_ID: "test-discord-client",
          DISCORD_CLIENT_SECRET: "test-discord-secret",
          DISCORD_LOGIN_ENABLED: "false",
          TEST_MIGRATIONS: await readD1Migrations(
            resolve(import.meta.dirname, "migrations"),
          ),
        },
      },
    })),
  ],
  test: {
    include: ["tests/**/*.test.ts"],
    setupFiles: ["./tests/apply-migrations.ts"],
  },
});
