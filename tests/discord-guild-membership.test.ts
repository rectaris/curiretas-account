import { env, exports } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { getDiscordGuildMembershipRuntimeConfig } from "../src/worker/config";
import {
  getDiscordGuildMember,
  resolveDiscordGuildMembershipForEnv,
} from "../src/worker/discord-guild-membership";
import { createSession } from "../src/worker/database";
import {
  createSessionToken,
  getSessionCookieName,
  hashSessionToken,
  type ToolSessionCookie,
} from "../src/worker/session";

const GUILD_ID = "123456789012345678";
const DISCORD_USER_ID = "223456789012345678";
const OTHER_DISCORD_USER_ID = "323456789012345678";
const ROLE_ID = "423456789012345678";
const BOT_TOKEN = "test.discord.bot-token_1234567890";

type SeededAccount = {
  accountId: string;
  credential: ToolSessionCookie;
  token: string;
};

const seedAccount = async (options: {
  accountId?: string;
  discordSubject?: string;
  audience?: "accounts" | "gakumastool";
} = {}): Promise<SeededAccount> => {
  const accountId = options.accountId ?? crypto.randomUUID();
  const token = createSessionToken();
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO users
       (id, display_name, status, created_at, updated_at, last_login_provider)
     VALUES (?1, 'RPC test account', 'active', ?2, ?2, NULL)`,
  )
    .bind(accountId, now)
    .run();
  if (options.discordSubject) {
    await env.DB.prepare(
      `INSERT INTO external_identities
         (provider, provider_subject, user_id, created_at)
       VALUES ('discord', ?1, ?2, ?3)`,
    )
      .bind(options.discordSubject, accountId, now)
      .run();
  }
  await createSession(
    env.DB,
    await hashSessionToken(token),
    accountId,
    options.audience ?? "gakumastool",
    createSessionToken(),
    now,
    now + 60_000,
  );
  return {
    accountId,
    credential: {
      name: getSessionCookieName(env.ENVIRONMENT, "gakumastool"),
      value: token,
    },
    token,
  };
};

const createProviderFetch = (
  responseFactory: (request: Request) => Response | Promise<Response>,
): { providerFetch: typeof fetch; requests: Request[] } => {
  const requests: Request[] = [];
  const providerFetch = (async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const request = new Request(input, init);
    requests.push(request);
    return responseFactory(request);
  }) as typeof fetch;
  return { providerFetch, requests };
};

const memberResponse = (
  userId: string = DISCORD_USER_ID,
  roles: unknown[] = [ROLE_ID],
): Response =>
  Response.json({
    user: { id: userId, username: "must-not-be-returned" },
    roles,
    nick: "must-not-be-returned",
  });

afterEach(async () => {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions"),
    env.DB.prepare("DELETE FROM external_identities"),
    env.DB.prepare("DELETE FROM users"),
  ]);
});

describe("Discord guild membership RPC", () => {
  it("exports a named WorkerEntrypoint and rejects an invalid session", async () => {
    const result = await exports.DiscordGuildMembershipService.resolveDiscordGuildMembership(
      {
        name: getSessionCookieName(env.ENVIRONMENT, "gakumastool"),
        value: "invalid",
      },
    );
    expect(result).toEqual({ accountId: null, outcome: "invalid-session" });
  });

  it("rejects malformed, wrong-audience, and caller-expanded credentials before Discord", async () => {
    const wrongAudience = await seedAccount({ audience: "accounts" });
    const { providerFetch, requests } = createProviderFetch(() =>
      memberResponse(),
    );
    const expandedCredential: ToolSessionCookie & { accountId: string } = {
      ...wrongAudience.credential,
      accountId: crypto.randomUUID(),
    };

    await expect(
      resolveDiscordGuildMembershipForEnv(env, expandedCredential, providerFetch),
    ).resolves.toEqual({ accountId: null, outcome: "invalid-session" });
    await expect(
      resolveDiscordGuildMembershipForEnv(
        env,
        { ...wrongAudience.credential, name: "curiretas_accounts_session" },
        providerFetch,
      ),
    ).resolves.toEqual({ accountId: null, outcome: "invalid-session" });
    await expect(
      resolveDiscordGuildMembershipForEnv(
        env,
        wrongAudience.credential,
        providerFetch,
      ),
    ).resolves.toEqual({ accountId: null, outcome: "invalid-session" });
    await expect(
      resolveDiscordGuildMembershipForEnv(
        env,
        { name: "n".repeat(10_000), value: "v".repeat(10_000) },
        providerFetch,
      ),
    ).resolves.toEqual({ accountId: null, outcome: "invalid-session" });
    expect(requests).toHaveLength(0);
  });

  it("does not return an oversized account id from malformed account data", async () => {
    const seeded = await seedAccount({ accountId: "a".repeat(65) });
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      await expect(
        resolveDiscordGuildMembershipForEnv(
          env,
          seeded.credential,
          createProviderFetch(() => memberResponse()).providerFetch,
        ),
      ).resolves.toEqual({ accountId: null, outcome: "unavailable" });
    } finally {
      log.mockRestore();
    }
  });

  it("derives the account and linked Discord subject without exposing either credential", async () => {
    const seeded = await seedAccount({ discordSubject: DISCORD_USER_ID });
    await seedAccount({ discordSubject: OTHER_DISCORD_USER_ID });
    const { providerFetch, requests } = createProviderFetch(() =>
      memberResponse(),
    );

    const result = await resolveDiscordGuildMembershipForEnv(
      env,
      seeded.credential,
      providerFetch,
    );

    expect(result).toEqual({
      accountId: seeded.accountId,
      outcome: "guild-member",
      roleIds: [ROLE_ID],
    });
    expect(requests).toHaveLength(1);
    expect(requests[0]?.url).toBe(
      `https://discord.com/api/v10/guilds/${GUILD_ID}/members/${DISCORD_USER_ID}`,
    );
    expect(requests[0]?.headers.get("Authorization")).toBe(`Bot ${BOT_TOKEN}`);
    expect(requests[0]?.signal).toBeInstanceOf(AbortSignal);
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(DISCORD_USER_ID);
    expect(serialized).not.toContain(seeded.token);
    expect(serialized).not.toContain(BOT_TOKEN);
    expect(serialized).not.toContain("must-not-be-returned");
  });

  it("accepts a valid role list above the former arbitrary limit", async () => {
    const roleIds = Array.from({ length: 101 }, (_, index) =>
      (500_000_000_000_000_000n + BigInt(index)).toString(),
    );

    await expect(
      getDiscordGuildMember(
        GUILD_ID,
        DISCORD_USER_ID,
        BOT_TOKEN,
        createProviderFetch(() =>
          memberResponse(DISCORD_USER_ID, roleIds),
        ).providerFetch,
      ),
    ).resolves.toEqual({ outcome: "guild-member", roleIds });
  });

  it("distinguishes an absent Discord link without contacting Discord", async () => {
    const seeded = await seedAccount();
    const { providerFetch, requests } = createProviderFetch(() =>
      memberResponse(),
    );
    await expect(
      resolveDiscordGuildMembershipForEnv(
        env,
        seeded.credential,
        providerFetch,
      ),
    ).resolves.toEqual({
      accountId: seeded.accountId,
      outcome: "discord-not-linked",
    });
    expect(requests).toHaveLength(0);
  });

  it("distinguishes a current 404 from provider unavailability", async () => {
    const seeded = await seedAccount({ discordSubject: DISCORD_USER_ID });
    const { providerFetch, requests } = createProviderFetch(
      () => Response.json({ code: 10_007, message: "Unknown Member" }, { status: 404 }),
    );
    await expect(
      resolveDiscordGuildMembershipForEnv(
        env,
        seeded.credential,
        providerFetch,
      ),
    ).resolves.toEqual({
      accountId: seeded.accountId,
      outcome: "not-guild-member",
    });
    expect(requests).toHaveLength(1);
  });

  it("does not treat an unknown configured guild as member absence", async () => {
    const result = await getDiscordGuildMember(
      GUILD_ID,
      DISCORD_USER_ID,
      BOT_TOKEN,
      createProviderFetch(() =>
        Response.json({ code: 10_004, message: "Unknown Guild" }, { status: 404 }),
      ).providerFetch,
    );
    expect(result.outcome).toBe("unavailable");
  });

  it.each([401, 403, 429, 500, 503])(
    "fails closed for Discord status %i",
    async (status) => {
      const seeded = await seedAccount({ discordSubject: DISCORD_USER_ID });
      const { providerFetch, requests } = createProviderFetch(
        () => new Response(null, { status }),
      );
      await expect(
        resolveDiscordGuildMembershipForEnv(
          env,
          seeded.credential,
          providerFetch,
        ),
      ).resolves.toEqual({
        accountId: seeded.accountId,
        outcome: "unavailable",
      });
      expect(requests).toHaveLength(1);
    },
  );

  it.each([
    ["wrong content type", () => new Response("{}", { status: 200 })],
    [
      "malformed JSON",
      () =>
        new Response("{", {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    ],
    ["mismatched user", () => memberResponse(OTHER_DISCORD_USER_ID)],
    ["invalid role", () => memberResponse(DISCORD_USER_ID, ["not-a-role"])],
    [
      "duplicate roles",
      () => memberResponse(DISCORD_USER_ID, [ROLE_ID, ROLE_ID]),
    ],
    [
      "oversized declared body",
      () =>
        new Response("{}", {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": "32769",
          },
        }),
    ],
    [
      "oversized streamed body",
      () =>
        new Response(`{"padding":"${"x".repeat(33 * 1024)}"}`, {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    ],
  ] as const)("fails closed for %s", async (_name, responseFactory) => {
    const result = await getDiscordGuildMember(
      GUILD_ID,
      DISCORD_USER_ID,
      BOT_TOKEN,
      createProviderFetch(responseFactory).providerFetch,
    );
    expect(result.outcome).toBe("unavailable");
  });

  it("fails closed after one rejected Discord request", async () => {
    const { providerFetch, requests } = createProviderFetch(() =>
      Promise.reject(new DOMException("timed out", "TimeoutError")),
    );
    await expect(
      getDiscordGuildMember(
        GUILD_ID,
        DISCORD_USER_ID,
        BOT_TOKEN,
        providerFetch,
      ),
    ).resolves.toMatchObject({ outcome: "unavailable" });
    expect(requests).toHaveLength(1);
  });

  it("keeps unavailable logs free of credentials and external identifiers", async () => {
    const seeded = await seedAccount({ discordSubject: DISCORD_USER_ID });
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      await resolveDiscordGuildMembershipForEnv(
        env,
        seeded.credential,
        createProviderFetch(() => new Response(null, { status: 500 }))
          .providerFetch,
      );
      expect(log).toHaveBeenCalledWith(
        JSON.stringify({
          message: "discord guild membership lookup unavailable",
          reason: "provider-response",
        }),
      );
      const logged = JSON.stringify(log.mock.calls);
      expect(logged).not.toContain(DISCORD_USER_ID);
      expect(logged).not.toContain(seeded.accountId);
      expect(logged).not.toContain(seeded.token);
      expect(logged).not.toContain(BOT_TOKEN);
    } finally {
      log.mockRestore();
    }
  });

  it("requires complete valid configuration only when activation is enabled", () => {
    expect(
      getDiscordGuildMembershipRuntimeConfig({
        ...env,
        DISCORD_GUILD_MEMBERSHIP_ENABLED: "false",
        DISCORD_GUILD_ID: "",
        DISCORD_GUILD_BOT_TOKEN: "",
      }),
    ).toEqual({ enabled: false });
    expect(() =>
      getDiscordGuildMembershipRuntimeConfig({
        ...env,
        DISCORD_GUILD_MEMBERSHIP_ENABLED: "true",
        DISCORD_GUILD_ID: "invalid",
      }),
    ).toThrow("DISCORD_GUILD_ID must be a Discord snowflake.");
    expect(() =>
      getDiscordGuildMembershipRuntimeConfig({
        ...env,
        DISCORD_GUILD_MEMBERSHIP_ENABLED: "true",
        DISCORD_GUILD_BOT_TOKEN: "short",
      }),
    ).toThrow("DISCORD_GUILD_BOT_TOKEN must be a valid Bot token binding.");
  });
});
