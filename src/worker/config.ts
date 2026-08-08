import type { OAuthProviderName } from "./identity-provider";

export type SessionAudience = "accounts" | "gakumastool";

export type OAuthProviderRuntimeConfig = {
  redirectUri: string;
  clientId: string;
  clientSecret: string;
  enabled: boolean;
};

export type AccountRuntimeConfig = {
  accountOrigin: string;
  toolOrigin: string;
  providers: Record<OAuthProviderName, OAuthProviderRuntimeConfig>;
};

const isLoopbackHostname = (hostname: string): boolean =>
  hostname === "localhost" ||
  hostname === "127.0.0.1" ||
  hostname === "[::1]" ||
  hostname === "::1";

const readOrigin = (value: string, name: string): string => {
  const url = new URL(value);
  if (
    url.origin !== value ||
    (url.protocol !== "https:" && !isLoopbackHostname(url.hostname))
  ) {
    throw new Error(`${name} must be an origin URL.`);
  }
  return url.origin;
};

const readCallbackUri = (
  value: string,
  accountOrigin: string,
  provider: OAuthProviderName,
): string => {
  const callbackUri = new URL(value);
  if (
    callbackUri.origin !== accountOrigin ||
    callbackUri.pathname !== `/auth/${provider}/callback` ||
    callbackUri.search !== "" ||
    callbackUri.hash !== ""
  ) {
    throw new Error(
      `${provider.toUpperCase()}_REDIRECT_URI must be the exact account callback URI.`,
    );
  }
  return callbackUri.toString();
};

const readOptionalString = (value: unknown): string =>
  typeof value === "string" ? value.trim() : "";

export const getAccountRuntimeConfig = (env: Env): AccountRuntimeConfig => {
  const accountOrigin = readOrigin(env.ACCOUNT_ORIGIN, "ACCOUNT_ORIGIN");
  const toolOrigin = readOrigin(env.TOOL_ORIGIN, "TOOL_ORIGIN");
  const googleClientId = readOptionalString(env.GOOGLE_CLIENT_ID);
  const googleClientSecret = readOptionalString(env.GOOGLE_CLIENT_SECRET);
  const discordClientId = readOptionalString(env.DISCORD_CLIENT_ID);
  const discordClientSecret = readOptionalString(env.DISCORD_CLIENT_SECRET);

  return {
    accountOrigin,
    toolOrigin,
    providers: {
      google: {
        redirectUri: readCallbackUri(
          env.GOOGLE_REDIRECT_URI,
          accountOrigin,
          "google",
        ),
        clientId: googleClientId,
        clientSecret: googleClientSecret,
        enabled:
          env.GOOGLE_LOGIN_ENABLED === "true" &&
          googleClientId.length > 0 &&
          googleClientSecret.length > 0,
      },
      discord: {
        redirectUri: readCallbackUri(
          env.DISCORD_REDIRECT_URI,
          accountOrigin,
          "discord",
        ),
        clientId: discordClientId,
        clientSecret: discordClientSecret,
        enabled:
          env.DISCORD_LOGIN_ENABLED === "true" &&
          discordClientId.length > 0 &&
          discordClientSecret.length > 0,
      },
    },
  };
};

export const resolveSessionAudience = (
  requestUrl: URL,
  config: AccountRuntimeConfig,
): SessionAudience | null => {
  if (
    requestUrl.origin === config.toolOrigin &&
    config.toolOrigin !== config.accountOrigin
  ) {
    return "gakumastool";
  }
  if (requestUrl.origin === config.accountOrigin) return "accounts";
  return null;
};

export const normalizeReturnPath = (value: string | null): string | null => {
  const returnPath = value ?? "/gakumastool/";
  if (returnPath.length > 512 || !returnPath.startsWith("/gakumastool/")) {
    return null;
  }
  const parsed = new URL(returnPath, "https://curiretas.invalid");
  if (
    parsed.origin !== "https://curiretas.invalid" ||
    parsed.hash !== "" ||
    `${parsed.pathname}${parsed.search}` !== returnPath
  ) {
    return null;
  }
  return returnPath;
};
