import { WorkerEntrypoint } from "cloudflare:workers";
import { getDiscordGuildMembershipRuntimeConfig } from "./config";
import {
  findActiveSessionUser,
  findLinkedDiscordSubject,
} from "./database";
import {
  hashSessionToken,
  readToolSessionCookieValue,
  type ToolSessionCookie,
} from "./session";

const DISCORD_API_ORIGIN = "https://discord.com";
const DISCORD_API_VERSION = "v10";
const DISCORD_RESPONSE_LIMIT_BYTES = 32 * 1024;
const DISCORD_ROLE_LIMIT = 100;
const DISCORD_TIMEOUT_MS = 3_000;
const DISCORD_SNOWFLAKE_PATTERN = /^[1-9]\d{0,19}$/u;
const ACCOUNT_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/u;

export type DiscordGuildMembershipResult =
  | { accountId: null; outcome: "invalid-session" }
  | { accountId: string | null; outcome: "unavailable" }
  | { accountId: string; outcome: "discord-not-linked" }
  | { accountId: string; outcome: "not-guild-member" }
  | {
      accountId: string;
      outcome: "guild-member";
      roleIds: string[];
    };

type DiscordMemberLookupResult =
  | { outcome: "not-guild-member" }
  | { outcome: "guild-member"; roleIds: string[] }
  | { outcome: "unavailable"; reason: DiscordUnavailableReason };

type DiscordUnavailableReason =
  | "account-data"
  | "configuration"
  | "linked-identity"
  | "provider-request"
  | "provider-response";

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

const logUnavailable = (reason: DiscordUnavailableReason): void => {
  console.error(
    JSON.stringify({
      message: "discord guild membership lookup unavailable",
      reason,
    }),
  );
};

const readBoundedJson = async (response: Response): Promise<unknown> => {
  const contentType = response.headers.get("Content-Type");
  if (contentType?.split(";", 1)[0]?.trim().toLowerCase() !== "application/json") {
    throw new Error("Discord response was not JSON.");
  }

  const contentLength = response.headers.get("Content-Length");
  if (
    contentLength !== null &&
    (!/^\d+$/u.test(contentLength) ||
      Number(contentLength) > DISCORD_RESPONSE_LIMIT_BYTES)
  ) {
    throw new Error("Discord response exceeded the size limit.");
  }
  if (!response.body) throw new Error("Discord response had no body.");

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalLength = 0;
  try {
    while (true) {
      const chunk: unknown = await reader.read();
      if (!isRecord(chunk) || typeof chunk.done !== "boolean") {
        throw new Error("Discord response stream was invalid.");
      }
      if (chunk.done) break;
      if (!(chunk.value instanceof Uint8Array)) {
        throw new Error("Discord response stream was invalid.");
      }
      totalLength += chunk.value.byteLength;
      if (totalLength > DISCORD_RESPONSE_LIMIT_BYTES) {
        await reader.cancel();
        throw new Error("Discord response exceeded the size limit.");
      }
      chunks.push(chunk.value);
    }
  } finally {
    reader.releaseLock();
  }

  const body = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(body),
  ) as unknown;
};

const parseMemberRoles = (value: unknown, userId: string): string[] => {
  if (!isRecord(value) || !isRecord(value.user) || value.user.id !== userId) {
    throw new Error("Discord returned a member for an unexpected user.");
  }
  if (!Array.isArray(value.roles) || value.roles.length > DISCORD_ROLE_LIMIT) {
    throw new Error("Discord returned an invalid role list.");
  }

  const roleIds: string[] = [];
  const seenRoleIds = new Set<string>();
  for (const roleId of value.roles) {
    if (
      typeof roleId !== "string" ||
      !DISCORD_SNOWFLAKE_PATTERN.test(roleId) ||
      seenRoleIds.has(roleId)
    ) {
      throw new Error("Discord returned an invalid role id.");
    }
    seenRoleIds.add(roleId);
    roleIds.push(roleId);
  }
  return roleIds;
};

export const getDiscordGuildMember = async (
  guildId: string,
  userId: string,
  botToken: string,
  providerFetch: typeof fetch = fetch,
): Promise<DiscordMemberLookupResult> => {
  let response: Response;
  try {
    response = await providerFetch(
      `${DISCORD_API_ORIGIN}/api/${DISCORD_API_VERSION}/guilds/${guildId}/members/${userId}`,
      {
        headers: {
          Accept: "application/json",
          Authorization: `Bot ${botToken}`,
          "User-Agent": "Curiretas Account (https://accounts.curiretas.com)",
        },
        signal: AbortSignal.timeout(DISCORD_TIMEOUT_MS),
      },
    );
  } catch {
    return { outcome: "unavailable", reason: "provider-request" };
  }

  if (response.status === 404) {
    try {
      const errorBody = await readBoundedJson(response);
      if (isRecord(errorBody) && errorBody.code === 10_007) {
        return { outcome: "not-guild-member" };
      }
    } catch {
      // A malformed 404 cannot establish that the configured guild lacks a member.
    }
    return { outcome: "unavailable", reason: "provider-response" };
  }
  if (response.status !== 200) {
    return { outcome: "unavailable", reason: "provider-response" };
  }

  try {
    return {
      outcome: "guild-member",
      roleIds: parseMemberRoles(await readBoundedJson(response), userId),
    };
  } catch {
    return { outcome: "unavailable", reason: "provider-response" };
  }
};

export const resolveDiscordGuildMembershipForEnv = async (
  env: Env,
  credential: ToolSessionCookie,
  providerFetch: typeof fetch = fetch,
  now: number = Date.now(),
): Promise<DiscordGuildMembershipResult> => {
  const token = readToolSessionCookieValue(credential, env.ENVIRONMENT);
  if (!token) return { accountId: null, outcome: "invalid-session" };

  let user: Awaited<ReturnType<typeof findActiveSessionUser>>;
  try {
    user = await findActiveSessionUser(
      env.DB,
      await hashSessionToken(token),
      "gakumastool",
      now,
    );
  } catch {
    logUnavailable("account-data");
    return { accountId: null, outcome: "unavailable" };
  }
  if (!user) return { accountId: null, outcome: "invalid-session" };
  if (!ACCOUNT_ID_PATTERN.test(user.id)) {
    logUnavailable("account-data");
    return { accountId: null, outcome: "unavailable" };
  }

  let config;
  try {
    config = getDiscordGuildMembershipRuntimeConfig(env);
  } catch {
    logUnavailable("configuration");
    return { accountId: user.id, outcome: "unavailable" };
  }
  if (!config.enabled) {
    logUnavailable("configuration");
    return { accountId: user.id, outcome: "unavailable" };
  }

  let discordSubject: string | null;
  try {
    discordSubject = await findLinkedDiscordSubject(env.DB, user.id);
  } catch {
    logUnavailable("account-data");
    return { accountId: user.id, outcome: "unavailable" };
  }
  if (!discordSubject) {
    return { accountId: user.id, outcome: "discord-not-linked" };
  }
  if (!DISCORD_SNOWFLAKE_PATTERN.test(discordSubject)) {
    logUnavailable("linked-identity");
    return { accountId: user.id, outcome: "unavailable" };
  }

  const membership = await getDiscordGuildMember(
    config.guildId,
    discordSubject,
    config.botToken,
    providerFetch,
  );
  if (membership.outcome === "unavailable") {
    logUnavailable(membership.reason);
    return { accountId: user.id, outcome: "unavailable" };
  }
  if (membership.outcome === "not-guild-member") {
    return { accountId: user.id, outcome: "not-guild-member" };
  }
  return {
    accountId: user.id,
    outcome: "guild-member",
    roleIds: membership.roleIds,
  };
};

export class DiscordGuildMembershipService extends WorkerEntrypoint<Env> {
  async resolveDiscordGuildMembership(
    credential: ToolSessionCookie,
  ): Promise<DiscordGuildMembershipResult> {
    return resolveDiscordGuildMembershipForEnv(this.env, credential);
  }
}
