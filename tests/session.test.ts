import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import worker from "../src/worker";
import {
  hashSessionToken,
  isDevelopmentLoginAllowed,
} from "../src/worker/session";

const IncomingRequest = Request<unknown, IncomingRequestCfProperties>;

const dispatch = (request: Request): Promise<Response> =>
  worker.fetch(request, env);

const login = async (): Promise<{ cookie: string; token: string }> => {
  const response = await dispatch(
    new IncomingRequest("http://localhost/auth/dev/login", {
      method: "POST",
      headers: { Origin: "http://localhost" },
    }),
  );
  const setCookie = response.headers.get("Set-Cookie");
  expect(response.status).toBe(303);
  expect(setCookie).toContain("HttpOnly");
  expect(setCookie).toContain("SameSite=Lax");
  expect(setCookie).not.toContain("Secure");

  const cookie = setCookie?.split(";", 1)[0];
  if (!cookie) throw new Error("Session cookie was not set.");
  const token = cookie.slice(cookie.indexOf("=") + 1);
  return { cookie, token };
};

describe("account session Worker", () => {
  it("starts anonymous with no-store defensive headers", async () => {
    const response = await dispatch(
      new IncomingRequest("http://localhost/auth/session"),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ authenticated: false });
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
  });

  it("creates an opaque session and stores only its hash", async () => {
    const { cookie, token } = await login();
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/u);

    const row = await env.DB.prepare(
      "SELECT token_hash, session_group_id FROM sessions LIMIT 1",
    ).first<{ token_hash: string; session_group_id: string | null }>();
    expect(row?.token_hash).toBe(await hashSessionToken(token));
    expect(row?.token_hash).not.toBe(token);
    expect(row?.session_group_id).toMatch(/^[A-Za-z0-9_-]{43}$/u);

    const sessionResponse = await dispatch(
      new IncomingRequest("http://localhost/auth/session", {
        headers: { Cookie: cookie },
      }),
    );
    expect(await sessionResponse.json()).toEqual({
      authenticated: true,
      user: {
        id: "local-development-user",
        displayName: "ローカル利用者",
        lastLoginProvider: "development",
      },
      linkedProviders: ["development"],
    });
  });

  it("revokes the current session on same-origin logout", async () => {
    const { cookie } = await login();
    const logoutResponse = await dispatch(
      new IncomingRequest("http://localhost/auth/logout", {
        method: "POST",
        headers: { Cookie: cookie, Origin: "http://localhost" },
      }),
    );

    expect(logoutResponse.status).toBe(200);
    expect(logoutResponse.headers.get("Set-Cookie")).toContain("Max-Age=0");

    const sessionResponse = await dispatch(
      new IncomingRequest("http://localhost/auth/session", {
        headers: { Cookie: cookie },
      }),
    );
    expect(await sessionResponse.json()).toEqual({ authenticated: false });
    expect(sessionResponse.headers.get("Set-Cookie")).toContain("Max-Age=0");
  });

  it("rejects cross-origin mutations", async () => {
    const response = await dispatch(
      new IncomingRequest("http://localhost/auth/dev/login", {
        method: "POST",
        headers: { Origin: "https://attacker.example" },
      }),
    );

    expect(response.status).toBe(403);
    expect(response.headers.has("Set-Cookie")).toBe(false);
  });

  // W15: unknown paths below /auth/
  it("returns 404 for unknown paths below /auth/ (W15)", async () => {
    const response = await dispatch(
      new IncomingRequest("http://localhost/auth/unknown"),
    );

    expect(response.status).toBe(404);
    expect(await response.text()).toBe("Not Found\n");
  });

  // W16: paths outside /auth/ are handed to ASSETS
  it("serves the account page through ASSETS with security headers (W16)", async () => {
    const response = await dispatch(new IncomingRequest("http://localhost/"));

    expect(response.status).toBe(200);
    expect(await response.text()).toContain("Curiretasアカウント");
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("X-Frame-Options")).toBe("DENY");
  });

  it("does not expose development login away from loopback", async () => {
    const response = await dispatch(
      new IncomingRequest("https://accounts.curiretas.com/auth/dev/login", {
        method: "POST",
        headers: { Origin: "https://accounts.curiretas.com" },
      }),
    );

    expect(response.status).toBe(404);
    expect(response.headers.has("Set-Cookie")).toBe(false);
    expect(
      isDevelopmentLoginAllowed(
        "production",
        new URL("http://localhost/auth/dev/login"),
      ),
    ).toBe(false);
  });
});
