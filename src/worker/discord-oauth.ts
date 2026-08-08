import * as oauth from "oauth4webapi";
import type { IdentityProvider } from "./identity-provider";

const DISCORD_AUTHORIZATION_ENDPOINT = "https://discord.com/oauth2/authorize";
const DISCORD_TOKEN_ENDPOINT = "https://discord.com/api/oauth2/token";
const DISCORD_CURRENT_USER_ENDPOINT =
  "https://discord.com/api/v10/users/@me";
const PROVIDER_TIMEOUT_MS = 5_000;

type DiscordTokenResponse = {
  access_token: string;
  token_type: string;
  scope: string;
};

type DiscordUserResponse = {
  id: string;
  username: string;
  global_name: string | null | undefined;
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

const parseTokenResponse = (value: unknown): DiscordTokenResponse => {
  if (
    !isRecord(value) ||
    typeof value.access_token !== "string" ||
    value.access_token.length === 0 ||
    value.token_type !== "Bearer" ||
    typeof value.scope !== "string" ||
    !value.scope.split(" ").includes("identify")
  ) {
    throw new Error("Discord returned an invalid token response.");
  }
  return {
    access_token: value.access_token,
    token_type: value.token_type,
    scope: value.scope,
  };
};

const parseUserResponse = (value: unknown): DiscordUserResponse => {
  if (
    !isRecord(value) ||
    typeof value.id !== "string" ||
    !/^\d{1,20}$/u.test(value.id) ||
    typeof value.username !== "string" ||
    value.username.trim().length === 0 ||
    (value.global_name !== undefined &&
      value.global_name !== null &&
      typeof value.global_name !== "string")
  ) {
    throw new Error("Discord returned an invalid user response.");
  }
  return {
    id: value.id,
    username: value.username,
    global_name: value.global_name,
  };
};

export const createDiscordIdentityProvider = (
  providerFetch: typeof fetch = fetch,
): IdentityProvider => ({
  createAuthorizationRequest(input) {
    const state = oauth.generateRandomState();
    const authorizationUrl = new URL(DISCORD_AUTHORIZATION_ENDPOINT);
    authorizationUrl.searchParams.set("response_type", "code");
    authorizationUrl.searchParams.set("client_id", input.clientId);
    authorizationUrl.searchParams.set("redirect_uri", input.redirectUri);
    authorizationUrl.searchParams.set("scope", "identify");
    authorizationUrl.searchParams.set("state", state);
    return Promise.resolve({
      authorizationUrl,
      state,
      codeVerifier: null,
      nonce: null,
    });
  },

  async exchangeAuthorizationCode(input) {
    if (input.callbackUrl.searchParams.get("state") !== input.expectedState) {
      throw new Error("Discord returned an invalid state.");
    }
    const codes = input.callbackUrl.searchParams.getAll("code");
    if (codes.length !== 1 || !codes[0] || codes[0].length > 512) {
      throw new Error("Discord did not return one authorization code.");
    }

    const tokenResponse = await providerFetch(DISCORD_TOKEN_ENDPOINT, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        client_id: input.clientId,
        client_secret: input.clientSecret,
        grant_type: "authorization_code",
        code: codes[0],
        redirect_uri: input.redirectUri,
      }),
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
    if (!tokenResponse.ok) {
      throw new Error("Discord rejected the authorization code.");
    }
    const token = parseTokenResponse(await tokenResponse.json());

    const userResponse = await providerFetch(DISCORD_CURRENT_USER_ENDPOINT, {
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token.access_token}`,
        "User-Agent": "Curiretas Account (https://accounts.curiretas.com)",
      },
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
    if (!userResponse.ok) {
      throw new Error("Discord rejected the user lookup.");
    }
    const user = parseUserResponse(await userResponse.json());
    const preferredName = user.global_name?.trim() || user.username.trim();
    return {
      subject: user.id,
      displayName: preferredName.slice(0, 80),
    };
  },
});

export const discordIdentityProvider = createDiscordIdentityProvider();
