import {
  createDevelopmentSession,
  createSession,
  findActiveSessionUser,
  findOrCreateExternalIdentityUser,
  revokeSession,
} from "./database";
import {
  getAccountRuntimeConfig,
  normalizeReturnPath,
  resolveSessionAudience,
  type AccountRuntimeConfig,
  type SessionAudience,
} from "./config";
import {
  googleIdentityProvider,
  type GoogleIdentityProvider,
} from "./google-oidc";
import {
  consumeLoginHandoff,
  consumeOAuthLoginAttempt,
  createAccountSessionAndHandoff,
  createOAuthLoginAttempt,
  deleteExpiredLoginArtifacts,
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
  createSessionCookie,
  createSessionToken,
  getDevelopmentSessionExpiry,
  getSessionExpiry,
  hashSessionToken,
  isDevelopmentLoginAllowed,
  readSessionToken,
} from "./session";

const OAUTH_ATTEMPT_LIFETIME_MS = 10 * 60 * 1000;
const LOGIN_HANDOFF_LIFETIME_MS = 60 * 1000;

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
  await createDevelopmentSession(
    env.DB,
    await hashSessionToken(token),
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

const handleAuthenticationConfig = (
  request: Request,
  config: AccountRuntimeConfig,
): Response => {
  if (request.method !== "GET") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  const loginUrl = new URL("/auth/login", config.toolOrigin);
  loginUrl.searchParams.set("return_to", "/gakumastool/");
  return jsonNoStore({
    google: {
      enabled: config.googleLoginEnabled,
      loginUrl: config.googleLoginEnabled ? loginUrl.toString() : null,
    },
  });
};

const handleGoogleLogin = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
  provider: GoogleIdentityProvider,
): Promise<Response> => {
  if (request.method !== "GET") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  if (!config.googleLoginEnabled) {
    return textNoStore("Google login is not configured.\n", 503);
  }
  const url = new URL(request.url);
  if (url.origin !== config.accountOrigin && url.origin !== config.toolOrigin) {
    return textNoStore("Not Found\n", 404);
  }
  const returnPath = normalizeReturnPath(url.searchParams.get("return_to"));
  if (!returnPath) return textNoStore("Invalid return target.\n", 400);

  const authorization = await provider.createAuthorizationRequest({
    clientId: config.googleClientId,
    redirectUri: config.googleRedirectUri,
  });
  const now = Date.now();
  await deleteExpiredLoginArtifacts(env.DB, now);
  await createOAuthLoginAttempt(env.DB, {
    stateHash: await hashSessionToken(authorization.state),
    codeVerifier: authorization.codeVerifier,
    nonce: authorization.nonce,
    returnPath,
    now,
    expiresAt: now + OAUTH_ATTEMPT_LIFETIME_MS,
  });
  return redirectNoStore(authorization.authorizationUrl, 302);
};

const googleErrorRedirect = (config: AccountRuntimeConfig): Response => {
  const target = new URL("/", config.accountOrigin);
  target.searchParams.set("auth_error", "google");
  return redirectNoStore(target);
};

const handleGoogleCallback = async (
  request: Request,
  env: Env,
  config: AccountRuntimeConfig,
  provider: GoogleIdentityProvider,
): Promise<Response> => {
  if (request.method !== "GET") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  if (!config.googleLoginEnabled) return textNoStore("Not Found\n", 404);

  const url = new URL(request.url);
  const expectedCallback = new URL(config.googleRedirectUri);
  if (
    url.origin !== expectedCallback.origin ||
    url.pathname !== expectedCallback.pathname
  ) {
    return textNoStore("Not Found\n", 404);
  }
  const state = getSingleParameter(url.searchParams, "state");
  if (!state) return googleErrorRedirect(config);

  const attempt = await consumeOAuthLoginAttempt(
    env.DB,
    await hashSessionToken(state),
    Date.now(),
  );
  if (!attempt) return googleErrorRedirect(config);

  try {
    const identity = await provider.exchangeAuthorizationCode({
      callbackUrl: url,
      clientId: config.googleClientId,
      clientSecret: config.googleClientSecret,
      redirectUri: config.googleRedirectUri,
      expectedState: state,
      codeVerifier: attempt.codeVerifier,
      expectedNonce: attempt.nonce,
    });
    const now = Date.now();
    const user = await findOrCreateExternalIdentityUser(
      env.DB,
      "google",
      identity.subject,
      identity.displayName,
      now,
    );
    const accountSessionToken = createSessionToken();
    const handoffCode = createSessionToken();
    const [accountSessionTokenHash, handoffCodeHash] = await Promise.all([
      hashSessionToken(accountSessionToken),
      hashSessionToken(handoffCode),
    ]);
    await createAccountSessionAndHandoff(env.DB, {
      sessionTokenHash: accountSessionTokenHash,
      handoffCodeHash,
      userId: user.id,
      returnPath: attempt.returnPath,
      now,
      sessionExpiresAt: getSessionExpiry(now, env.ENVIRONMENT),
      handoffExpiresAt: now + LOGIN_HANDOFF_LIFETIME_MS,
    });

    const completionUrl = new URL("/auth/complete", config.toolOrigin);
    completionUrl.searchParams.set("code", handoffCode);
    return appendSessionCookie(
      redirectNoStore(completionUrl),
      env.ENVIRONMENT,
      "accounts",
      accountSessionToken,
    );
  } catch (error) {
    console.error(
      JSON.stringify({
        message: "google callback rejected",
        error: error instanceof Error ? error.name : "unknown",
      }),
    );
    return googleErrorRedirect(config);
  }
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
  if (url.origin !== config.toolOrigin) return textNoStore("Not Found\n", 404);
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
  if (!user) return jsonNoStore({ authenticated: false });

  return jsonNoStore({ authenticated: true, user });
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
    await revokeSession(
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

const routeRequest = async (
  request: Request,
  env: Env,
  provider: GoogleIdentityProvider,
): Promise<Response> => {
  const url = new URL(request.url);
  const config = getAccountRuntimeConfig(env);
  if (url.pathname === "/auth/dev/login") {
    return handleDevelopmentLogin(request, env);
  }
  if (url.pathname === "/auth/config") {
    return handleAuthenticationConfig(request, config);
  }
  if (url.pathname === "/auth/login") {
    return handleGoogleLogin(request, env, config, provider);
  }
  if (url.pathname === "/auth/google/callback") {
    return handleGoogleCallback(request, env, config, provider);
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
  provider: GoogleIdentityProvider = googleIdentityProvider,
) =>
  ({
    async fetch(request: Request, env: Env): Promise<Response> {
      try {
        return await routeRequest(request, env, provider);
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
  }) satisfies ExportedHandler<Env>;

export default createAccountWorker();
