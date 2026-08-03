export type SessionAudience = "accounts" | "gakumastool";

export type AccountRuntimeConfig = {
  accountOrigin: string;
  toolOrigin: string;
  googleRedirectUri: string;
  googleClientId: string;
  googleClientSecret: string;
  googleLoginEnabled: boolean;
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

export const getAccountRuntimeConfig = (env: Env): AccountRuntimeConfig => {
  const accountOrigin = readOrigin(env.ACCOUNT_ORIGIN, "ACCOUNT_ORIGIN");
  const toolOrigin = readOrigin(env.TOOL_ORIGIN, "TOOL_ORIGIN");
  const googleRedirectUri = new URL(env.GOOGLE_REDIRECT_URI);
  if (
    googleRedirectUri.origin !== accountOrigin ||
    googleRedirectUri.pathname !== "/auth/google/callback" ||
    googleRedirectUri.search !== "" ||
    googleRedirectUri.hash !== ""
  ) {
    throw new Error("GOOGLE_REDIRECT_URI must be the exact account callback URI.");
  }

  const googleClientId =
    typeof env.GOOGLE_CLIENT_ID === "string"
      ? env.GOOGLE_CLIENT_ID.trim()
      : "";
  const googleClientSecret =
    typeof env.GOOGLE_CLIENT_SECRET === "string"
      ? env.GOOGLE_CLIENT_SECRET.trim()
      : "";
  return {
    accountOrigin,
    toolOrigin,
    googleRedirectUri: googleRedirectUri.toString(),
    googleClientId,
    googleClientSecret,
    googleLoginEnabled:
      env.GOOGLE_LOGIN_ENABLED === "true" &&
      googleClientId.length > 0 &&
      googleClientSecret.length > 0,
  };
};

export const resolveSessionAudience = (
  requestUrl: URL,
  config: AccountRuntimeConfig,
): SessionAudience | null => {
  if (requestUrl.origin === config.toolOrigin && config.toolOrigin !== config.accountOrigin) {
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
