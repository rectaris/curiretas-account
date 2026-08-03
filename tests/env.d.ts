import type { D1Migration as TestD1Migration } from "cloudflare:test";

type WorkerEnv = Env;

declare global {
  namespace Cloudflare {
    interface Env extends WorkerEnv {
      TEST_MIGRATIONS: TestD1Migration[];
    }
  }
}

export {};
