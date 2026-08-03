import {
  createDevelopmentSession,
  findActiveSessionUser,
  revokeSession,
} from "./database";
import {
  createExpiredSessionCookie,
  createSessionCookie,
  createSessionToken,
  getDevelopmentSessionExpiry,
  hashSessionToken,
  isDevelopmentLoginAllowed,
  readSessionToken,
} from "./session";
import {
  isSameOriginMutation,
  jsonNoStore,
  textNoStore,
  withSecurityHeaders,
} from "./responses";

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
  const tokenHash = await hashSessionToken(token);
  await createDevelopmentSession(
    env.DB,
    tokenHash,
    now,
    getDevelopmentSessionExpiry(now),
  );

  const response = new Response(null, {
    status: 303,
    headers: {
      "Cache-Control": "no-store",
      Location: new URL("/", url).toString(),
    },
  });
  response.headers.append(
    "Set-Cookie",
    createSessionCookie(env.ENVIRONMENT, token),
  );
  return withSecurityHeaders(response);
};

const handleSession = async (request: Request, env: Env): Promise<Response> => {
  if (request.method !== "GET") {
    return textNoStore("Method Not Allowed\n", 405);
  }

  const token = readSessionToken(request, env.ENVIRONMENT);
  if (!token) return jsonNoStore({ authenticated: false });

  const user = await findActiveSessionUser(
    env.DB,
    await hashSessionToken(token),
    Date.now(),
  );
  if (!user) return jsonNoStore({ authenticated: false });

  return jsonNoStore({ authenticated: true, user });
};

const handleLogout = async (request: Request, env: Env): Promise<Response> => {
  if (request.method !== "POST") {
    return textNoStore("Method Not Allowed\n", 405);
  }
  if (!isSameOriginMutation(request)) {
    return textNoStore("Forbidden\n", 403);
  }

  const token = readSessionToken(request, env.ENVIRONMENT);
  if (token) {
    await revokeSession(env.DB, await hashSessionToken(token), Date.now());
  }

  const response = jsonNoStore({ loggedOut: true });
  response.headers.append(
    "Set-Cookie",
    createExpiredSessionCookie(env.ENVIRONMENT),
  );
  return response;
};

const routeRequest = async (request: Request, env: Env): Promise<Response> => {
  const pathname = new URL(request.url).pathname;
  if (pathname === "/auth/dev/login") {
    return handleDevelopmentLogin(request, env);
  }
  if (pathname === "/auth/session") return handleSession(request, env);
  if (pathname === "/auth/logout") return handleLogout(request, env);
  if (pathname.startsWith("/auth/")) return textNoStore("Not Found\n", 404);

  return withSecurityHeaders(await env.ASSETS.fetch(request));
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await routeRequest(request, env);
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "account request failed",
          error: error instanceof Error ? error.message : "unknown error",
          path: new URL(request.url).pathname,
        }),
      );
      return jsonNoStore({ error: "Internal Server Error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
