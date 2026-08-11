import {
  createDevelopmentSession,
  createSession,
  findActiveSessionUser,
  findOrCreateExternalIdentityUser,
  linkExternalIdentity,
  listLinkedProviders,
  revokeSessionGroup,
  unlinkExternalIdentity,
  type AccountUser,
} from "./database";
import {
  getAccountRuntimeConfig,
  normalizeReturnPath,
  resolveSessionAudience,
  type AccountRuntimeConfig,
  type OAuthProviderRuntimeConfig,
  type SessionAudience,
} from "./config";
import { discordIdentityProvider } from "./discord-oauth";
export { DiscordGuildMembershipService } from "./discord-guild-membership";
import { googleIdentityProvider } from "./google-oidc";
import type {
  IdentityProvider,
  OAuthProviderName,
} from "./identity-provider";
import {
  consumeLoginHandoff,
  consumeOAuthLoginAttempt,
  createAccountSessionAndHandoff,
  createOAuthLoginAttempt,
  deleteExpiredLoginArtifacts,
  type OAuthPurpose,
} from "./oauth-database";
import {
  isSameOriginMutation,
  jsonNoStore,
  redirectNoStore,
  textNoStore,
  withSecurityHeaders,
} from "./responses";
import {
  createExpiredSessionCookie,
  createLastLoginProviderCookie,
  createSessionCookie,
  createSessionToken,
  getDevelopmentSessionExpiry,
  getSessionExpiry,
  hashSessionToken,
  isDevelopmentLoginAllowed,
  readLastLoginProvider,
  readSessionToken,
} from "./session";

const OAUTH_ATTEMPT_LIFETIME_MS = 10 * 60 * 1000;
const LOGIN_HANDOFF_LIFETIME_MS = 60 * 1000;

export type IdentityProviderRegistry = Record<
  OAuthProviderName,
  IdentityProvider
>;

const defaultIdentityProviders: IdentityProviderRegistry = {
  google: googleIdentityProvider,
  discord: discordIdentityProvider,
};

const getSingleParameter = (
  parameters: URLSearchParams,
  name: string,
): string | null => {
  const values = parameters.getAll(name);
  return values.length === 1 && values[0] && values[0].length <= 512
    ? values[0]
    : null;
};

const appendSessionCookie = (
  response: Response,
  environment: string,
  audience: SessionAudience,
  token: string,
): Response => {
  response.headers.append(
    "Set-Cookie",
    createSessionCookie(environment, audience, token),
  );
  return response;
};

const findAccountSessionUser = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
): Promise<AccountUser | null> => {
  if (new URL(request.url).origin !== config.accountOrigin) return null;
  const token = readSessionToken(request, env.ENVIRONMENT, "accounts");
  if (!token) return null;
  return findActiveSessionUser(
    env.DB,
    await hashSessionToken(token),
    "accounts",
    Date.now(),
  );
};

const handleDevelopmentLogin = async (
  request: Request,
  env: Env,
): Promise<Response> => {
  const url = new URL(request.url);
  if (!isDevelopmentLoginAllowed(env.ENVIRONMENT, url)) {
    return textNoStore("Not Found\n", 404);
  }
  if (request.method !== "POST") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  if (!isSameOriginMutation(request)) {
    return textNoStore("Forbidden\n", 403);
  }

  const now = Date.now();
  const token = createSessionToken();
  const sessionGroupId = createSessionToken();
  await createDevelopmentSession(
    env.DB,
    await hashSessionToken(token),
    sessionGroupId,
    now,
    getDevelopmentSessionExpiry(now),
  );

  return appendSessionCookie(
    redirectNoStore(new URL("/", url)),
    env.ENVIRONMENT,
    "accounts",
    token,
  );
};

const providerPublicConfig = (
  provider: OAuthProviderName,
  config: AccountRuntimeConfig,
): { enabled: boolean; loginUrl: string | null } => {
  const providerConfig = config.providers[provider];
  const loginPath =
    provider === "google" ? "/auth/login" : `/auth/${provider}/login`;
  const loginUrl = new URL(loginPath, config.toolOrigin);
  loginUrl.searchParams.set("return_to", "/gakumastool/");
  return {
    enabled: providerConfig.enabled,
    loginUrl: providerConfig.enabled ? loginUrl.toString() : null,
  };
};

const handleAuthenticationConfig = (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
): Response => {
  if (request.method !== "GET") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  const rememberedProvider = readLastLoginProvider(request, env.ENVIRONMENT);
  return jsonNoStore({
    google: providerPublicConfig("google", config),
    discord: providerPublicConfig("discord", config),
    lastLoginProvider:
      rememberedProvider && config.providers[rememberedProvider].enabled
        ? rememberedProvider
        : null,
  });
};

const getProviderConfig = (
  config: AccountRuntimeConfig,
  provider: OAuthProviderName,
): OAuthProviderRuntimeConfig => config.providers[provider];

const providerErrorRedirect = (
  config: AccountRuntimeConfig,
  purpose: OAuthPurpose,
): Response => {
  const target = new URL("/", config.accountOrigin);
  target.searchParams.set(
    "account_notice",
    purpose === "link" ? "link-failed" : "login-failed",
  );
  return redirectNoStore(target);
};

const handleProviderAuthorization = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
  providerName: OAuthProviderName,
  purpose: OAuthPurpose,
  provider: IdentityProvider,
): Promise<Response> => {
  const expectedMethod = purpose === "login" ? "GET" : "POST";
  if (request.method !== expectedMethod) {
    return textNoStore("Method Not Allowed\n", 405);
  }
  const providerConfig = getProviderConfig(config, providerName);
  if (!providerConfig.enabled) {
    return textNoStore("Login provider is not configured.\n", 503);
  }

  const url = new URL(request.url);
  let userId: string | null = null;
  let returnPath: string | null = null;
  if (purpose === "login") {
    if (
      url.origin !== config.accountOrigin &&
      url.origin !== config.toolOrigin
    ) {
      return textNoStore("Not Found\n", 404);
    }
    returnPath = normalizeReturnPath(url.searchParams.get("return_to"));
    if (!returnPath) return textNoStore("Invalid return target.\n", 400);
  } else {
    if (url.origin !== config.accountOrigin) {
      return textNoStore("Not Found\n", 404);
    }
    if (!isSameOriginMutation(request)) {
      return textNoStore("Forbidden\n", 403);
    }
    const user = await findAccountSessionUser(request, env, config);
    if (!user) return textNoStore("Unauthorized\n", 401);
    userId = user.id;
  }

  const authorization = await provider.createAuthorizationRequest({
    clientId: providerConfig.clientId,
    redirectUri: providerConfig.redirectUri,
  });
  const now = Date.now();
  await deleteExpiredLoginArtifacts(env.DB, now);
  await createOAuthLoginAttempt(env.DB, {
    stateHash: await hashSessionToken(authorization.state),
    provider: providerName,
    purpose,
    userId,
    codeVerifier: authorization.codeVerifier,
    nonce: authorization.nonce,
    returnPath,
    now,
    expiresAt: now + OAUTH_ATTEMPT_LIFETIME_MS,
  });
  return redirectNoStore(
    authorization.authorizationUrl,
    purpose === "login" ? 302 : 303,
  );
};

const completeProviderLogin = async (
  env: Env,
  config: AccountRuntimeConfig,
  providerName: OAuthProviderName,
  identity: { subject: string; displayName: string },
  returnPath: string,
): Promise<Response> => {
  const now = Date.now();
  const user = await findOrCreateExternalIdentityUser(
    env.DB,
    providerName,
    identity.subject,
    identity.displayName,
    now,
  );
  const accountSessionToken = createSessionToken();
  const handoffCode = createSessionToken();
  const sessionGroupId = createSessionToken();
  const [accountSessionTokenHash, handoffCodeHash] = await Promise.all([
    hashSessionToken(accountSessionToken),
    hashSessionToken(handoffCode),
  ]);
  await createAccountSessionAndHandoff(env.DB, {
    sessionTokenHash: accountSessionTokenHash,
    handoffCodeHash,
    userId: user.id,
    sessionGroupId,
    returnPath,
    now,
    sessionExpiresAt: getSessionExpiry(now, env.ENVIRONMENT),
    handoffExpiresAt: now + LOGIN_HANDOFF_LIFETIME_MS,
  });

  const completionUrl = new URL("/auth/complete", config.toolOrigin);
  completionUrl.searchParams.set("code", handoffCode);
  const response = appendSessionCookie(
    redirectNoStore(completionUrl),
    env.ENVIRONMENT,
    "accounts",
    accountSessionToken,
  );
  response.headers.append(
    "Set-Cookie",
    createLastLoginProviderCookie(env.ENVIRONMENT, providerName),
  );
  return response;
};

const completeProviderLink = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
  providerName: OAuthProviderName,
  identity: { subject: string },
  expectedUserId: string,
): Promise<Response> => {
  const user = await findAccountSessionUser(request, env, config);
  if (!user || user.id !== expectedUserId) {
    return providerErrorRedirect(config, "link");
  }
  const result = await linkExternalIdentity(
    env.DB,
    user.id,
    providerName,
    identity.subject,
    Date.now(),
  );
  if (result !== "linked" && result !== "already-linked") {
    return providerErrorRedirect(config, "link");
  }
  const target = new URL("/", config.accountOrigin);
  target.searchParams.set("account_notice", "linked");
  return redirectNoStore(target);
};

const handleProviderCallback = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
  providerName: OAuthProviderName,
  provider: IdentityProvider,
): Promise<Response> => {
  if (request.method !== "GET") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  const providerConfig = getProviderConfig(config, providerName);
  if (!providerConfig.enabled) return textNoStore("Not Found\n", 404);

  const url = new URL(request.url);
  const expectedCallback = new URL(providerConfig.redirectUri);
  if (
    url.origin !== expectedCallback.origin ||
    url.pathname !== expectedCallback.pathname
  ) {
    return textNoStore("Not Found\n", 404);
  }
  const state = getSingleParameter(url.searchParams, "state");
  if (!state) return providerErrorRedirect(config, "login");

  const attempt = await consumeOAuthLoginAttempt(
    env.DB,
    await hashSessionToken(state),
    Date.now(),
  );
  if (!attempt || attempt.provider !== providerName) {
    return providerErrorRedirect(config, attempt?.purpose ?? "login");
  }

  try {
    const identity = await provider.exchangeAuthorizationCode({
      callbackUrl: url,
      clientId: providerConfig.clientId,
      clientSecret: providerConfig.clientSecret,
      redirectUri: providerConfig.redirectUri,
      expectedState: state,
      codeVerifier: attempt.codeVerifier,
      expectedNonce: attempt.nonce,
    });
    if (attempt.purpose === "login" && attempt.returnPath) {
      return completeProviderLogin(
        env,
        config,
        providerName,
        identity,
        attempt.returnPath,
      );
    }
    if (attempt.purpose === "link" && attempt.userId) {
      return completeProviderLink(
        request,
        env,
        config,
        providerName,
        identity,
        attempt.userId,
      );
    }
    throw new Error("OAuth attempt did not match its completion purpose.");
  } catch (error) {
    console.error(
      JSON.stringify({
        message: "provider callback rejected",
        provider: providerName,
        error: error instanceof Error ? error.name : "unknown",
      }),
    );
    return providerErrorRedirect(config, attempt.purpose);
  }
};

const handleProviderUnlink = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
  providerName: OAuthProviderName,
): Promise<Response> => {
  if (request.method !== "POST") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  if (new URL(request.url).origin !== config.accountOrigin) {
    return textNoStore("Not Found\n", 404);
  }
  if (!isSameOriginMutation(request)) {
    return textNoStore("Forbidden\n", 403);
  }
  const user = await findAccountSessionUser(request, env, config);
  if (!user) return textNoStore("Unauthorized\n", 401);

  const result = await unlinkExternalIdentity(env.DB, user.id, providerName);
  if (result === "only-identity") {
    return jsonNoStore({ error: "At least one login provider is required." }, 409);
  }
  if (result === "not-linked") {
    return jsonNoStore({ error: "Login provider is not linked." }, 404);
  }
  return jsonNoStore({ unlinked: true });
};

const handleLoginCompletion = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
): Promise<Response> => {
  if (request.method !== "GET") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  const url = new URL(request.url);
  if (url.origin !== config.toolOrigin) {
    return textNoStore("Not Found\n", 404);
  }
  const code = getSingleParameter(url.searchParams, "code");
  if (!code) return textNoStore("Invalid or expired login link.\n", 400);

  const now = Date.now();
  const handoff = await consumeLoginHandoff(
    env.DB,
    await hashSessionToken(code),
    now,
  );
  if (!handoff) return textNoStore("Invalid or expired login link.\n", 400);

  const token = createSessionToken();
  await createSession(
    env.DB,
    await hashSessionToken(token),
    handoff.userId,
    "gakumastool",
    handoff.sessionGroupId ?? createSessionToken(),
    now,
    getSessionExpiry(now, env.ENVIRONMENT),
  );
  return appendSessionCookie(
    redirectNoStore(new URL(handoff.returnPath, config.toolOrigin)),
    env.ENVIRONMENT,
    "gakumastool",
    token,
  );
};

const handleSession = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
): Promise<Response> => {
  if (request.method !== "GET") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  const audience = resolveSessionAudience(new URL(request.url), config);
  if (!audience) return textNoStore("Not Found\n", 404);

  const token = readSessionToken(request, env.ENVIRONMENT, audience);
  if (!token) return jsonNoStore({ authenticated: false });

  const user = await findActiveSessionUser(
    env.DB,
    await hashSessionToken(token),
    audience,
    Date.now(),
  );
  if (!user) {
    const response = jsonNoStore({ authenticated: false });
    response.headers.append(
      "Set-Cookie",
      createExpiredSessionCookie(env.ENVIRONMENT, audience),
    );
    return response;
  }

  return jsonNoStore({
    authenticated: true,
    user,
    linkedProviders: await listLinkedProviders(env.DB, user.id),
  });
};

const handleLogout = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
): Promise<Response> => {
  if (request.method !== "POST") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  if (!isSameOriginMutation(request)) {
    return textNoStore("Forbidden\n", 403);
  }
  const audience = resolveSessionAudience(new URL(request.url), config);
  if (!audience) return textNoStore("Not Found\n", 404);

  const token = readSessionToken(request, env.ENVIRONMENT, audience);
  if (token) {
    await revokeSessionGroup(
      env.DB,
      await hashSessionToken(token),
      audience,
      Date.now(),
    );
  }

  const response = jsonNoStore({ loggedOut: true });
  response.headers.append(
    "Set-Cookie",
    createExpiredSessionCookie(env.ENVIRONMENT, audience),
  );
  return response;
};

const parseProviderRoute = (
  pathname: string,
): { provider: OAuthProviderName; operation: string } | null => {
  const match = /^\/auth\/(google|discord)\/(login|link|unlink|callback)$/u.exec(
    pathname,
  );
  if (!match?.[1] || !match[2]) return null;
  return {
    provider: match[1] as OAuthProviderName,
    operation: match[2],
  };
};

const routeRequest = async (
  request: Request,
  env: Env,
  providers: IdentityProviderRegistry,
): Promise<Response> => {
  const url = new URL(request.url);
  const config = getAccountRuntimeConfig(env);
  if (url.pathname === "/auth/dev/login") {
    return handleDevelopmentLogin(request, env);
  }
  if (url.pathname === "/auth/config") {
    return handleAuthenticationConfig(request, env, config);
  }
  if (url.pathname === "/auth/login") {
    return handleProviderAuthorization(
      request,
      env,
      config,
      "google",
      "login",
      providers.google,
    );
  }

  const providerRoute = parseProviderRoute(url.pathname);
  if (providerRoute) {
    const provider = providers[providerRoute.provider];
    if (providerRoute.operation === "login") {
      return handleProviderAuthorization(
        request,
        env,
        config,
        providerRoute.provider,
        "login",
        provider,
      );
    }
    if (providerRoute.operation === "link") {
      return handleProviderAuthorization(
        request,
        env,
        config,
        providerRoute.provider,
        "link",
        provider,
      );
    }
    if (providerRoute.operation === "unlink") {
      return handleProviderUnlink(
        request,
        env,
        config,
        providerRoute.provider,
      );
    }
    return handleProviderCallback(
      request,
      env,
      config,
      providerRoute.provider,
      provider,
    );
  }

  if (url.pathname === "/auth/complete") {
    return handleLoginCompletion(request, env, config);
  }
  if (url.pathname === "/auth/session") {
    return handleSession(request, env, config);
  }
  if (url.pathname === "/auth/logout") {
    return handleLogout(request, env, config);
  }
  if (url.pathname.startsWith("/auth/")) {
    return textNoStore("Not Found\n", 404);
  }

  return withSecurityHeaders(await env.ASSETS.fetch(request));
};

export const createAccountWorker = (
  providerOverrides: Partial<IdentityProviderRegistry> = {},
) => {
  const providers: IdentityProviderRegistry = {
    ...defaultIdentityProviders,
    ...providerOverrides,
  };
  return {
    async fetch(request: Request, env: Env): Promise<Response> {
      try {
        return await routeRequest(request, env, providers);
      } catch (error) {
        console.error(
          JSON.stringify({
            message: "account request failed",
            error: error instanceof Error ? error.name : "unknown",
            path: new URL(request.url).pathname,
          }),
        );
        return jsonNoStore({ error: "Internal Server Error" }, 500);
      }
    },
  } satisfies ExportedHandler<Env>;
};

export default createAccountWorker();
