import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createAccountWorker } from "../src/worker";
import { getAccountRuntimeConfig } from "../src/worker/config";
import {
  googleIdentityProvider,
  type GoogleIdentityProvider,
} from "../src/worker/google-oidc";
import { hashSessionToken } from "../src/worker/session";

const IncomingRequest = Request<unknown, IncomingRequestCfProperties>;

const oauthEnv = {
  DB: env.DB,
  ASSETS: env.ASSETS,
  ENVIRONMENT: "production",
  ACCOUNT_ORIGIN: "https://accounts.curiretas.com",
  TOOL_ORIGIN: "https://curiretas.com",
  GOOGLE_REDIRECT_URI:
    "https://accounts.curiretas.com/auth/google/callback",
  GOOGLE_CLIENT_ID: "test-google-client",
  GOOGLE_CLIENT_SECRET: "test-google-secret",
  GOOGLE_LOGIN_ENABLED: "true",
} satisfies Env;

const readCookie = (response: Response): string => {
  const setCookie = response.headers.get("Set-Cookie");
  if (!setCookie) throw new Error("Expected a session cookie.");
  const cookie = setCookie.split(";", 1)[0];
  if (!cookie) throw new Error("Expected a cookie value.");
  return cookie;
};

const createFakeProvider = () => {
  const exchangedStates: string[] = [];
  const provider: GoogleIdentityProvider = {
    createAuthorizationRequest(input) {
      const state = `test-state-${crypto.randomUUID()}`;
      const authorizationUrl = new URL("https://accounts.google.test/auth");
      authorizationUrl.searchParams.set("client_id", input.clientId);
      authorizationUrl.searchParams.set("redirect_uri", input.redirectUri);
      authorizationUrl.searchParams.set("state", state);
      return Promise.resolve({
        authorizationUrl,
        state,
        codeVerifier: "v".repeat(43),
        nonce: "test-nonce-0123456789",
      });
    },
    exchangeAuthorizationCode(input) {
      if (input.callbackUrl.searchParams.get("code") !== "valid-code") {
        return Promise.reject(
          new Error("Provider rejected the authorization code."),
        );
      }
      exchangedStates.push(input.expectedState);
      return Promise.resolve({
        subject: "google-subject-1",
        displayName: "Google利用者A",
      });
    },
  };
  return { provider, exchangedStates };
};

describe("Google OIDC and cross-host handoff", () => {
  it("creates separate account and tool sessions through single-use artifacts", async () => {
    const fake = createFakeProvider();
    const worker = createAccountWorker(fake.provider);
    const loginResponse = await worker.fetch(
      new IncomingRequest(
        "https://curiretas.com/auth/login?return_to=%2Fgakumastool%2Ftimeline%2F",
      ),
      oauthEnv,
    );

    expect(loginResponse.status).toBe(302);
    const providerLocation = loginResponse.headers.get("Location");
    if (!providerLocation) throw new Error("Expected provider redirect.");
    const state = new URL(providerLocation).searchParams.get("state");
    if (!state) throw new Error("Expected OAuth state.");
    const attempt = await env.DB.prepare(
      "SELECT state_hash FROM oauth_login_attempts LIMIT 1",
    ).first<{ state_hash: string }>();
    expect(attempt?.state_hash).toBe(await hashSessionToken(state));
    expect(attempt?.state_hash).not.toBe(state);

    const callbackUrl = new URL(oauthEnv.GOOGLE_REDIRECT_URI);
    callbackUrl.searchParams.set("code", "valid-code");
    callbackUrl.searchParams.set("state", state);
    const callbackResponse = await worker.fetch(
      new IncomingRequest(callbackUrl),
      oauthEnv,
    );
    expect(callbackResponse.status).toBe(303);
    expect(fake.exchangedStates).toEqual([state]);
    const accountCookie = readCookie(callbackResponse);
    expect(accountCookie).toMatch(/^__Host-curiretas_accounts_session=/u);
    expect(callbackResponse.headers.get("Set-Cookie")).toContain("Secure");
    expect(callbackResponse.headers.get("Set-Cookie")).toContain(
      "Max-Age=2592000",
    );

    const replayedCallback = await worker.fetch(
      new IncomingRequest(callbackUrl),
      oauthEnv,
    );
    expect(replayedCallback.status).toBe(303);
    expect(replayedCallback.headers.get("Location")).toBe(
      "https://accounts.curiretas.com/?auth_error=google",
    );
    expect(fake.exchangedStates).toEqual([state]);

    const completionLocation = callbackResponse.headers.get("Location");
    if (!completionLocation) throw new Error("Expected handoff redirect.");
    const handoffCode = new URL(completionLocation).searchParams.get("code");
    if (!handoffCode) throw new Error("Expected handoff code.");
    const handoff = await env.DB.prepare(
      "SELECT code_hash FROM login_handoffs LIMIT 1",
    ).first<{ code_hash: string }>();
    expect(handoff?.code_hash).toBe(await hashSessionToken(handoffCode));
    expect(handoff?.code_hash).not.toBe(handoffCode);

    const completionResponse = await worker.fetch(
      new IncomingRequest(completionLocation),
      oauthEnv,
    );
    expect(completionResponse.status).toBe(303);
    expect(completionResponse.headers.get("Location")).toBe(
      "https://curiretas.com/gakumastool/timeline/",
    );
    const toolCookie = readCookie(completionResponse);
    expect(toolCookie).toMatch(/^__Host-curiretas_gakumastool_session=/u);

    const replayedCompletion = await worker.fetch(
      new IncomingRequest(completionLocation),
      oauthEnv,
    );
    expect(replayedCompletion.status).toBe(400);

    const accountSession = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/session", {
        headers: { Cookie: accountCookie },
      }),
      oauthEnv,
    );
    expect(await accountSession.json()).toMatchObject({
      authenticated: true,
      user: { displayName: "Google利用者A" },
    });

    const toolSession = await worker.fetch(
      new IncomingRequest("https://curiretas.com/auth/session", {
        headers: { Cookie: toolCookie },
      }),
      oauthEnv,
    );
    expect(await toolSession.json()).toMatchObject({
      authenticated: true,
      user: { displayName: "Google利用者A" },
    });

    const wrongAudience = await worker.fetch(
      new IncomingRequest("https://curiretas.com/auth/session", {
        headers: { Cookie: accountCookie },
      }),
      oauthEnv,
    );
    expect(await wrongAudience.json()).toEqual({ authenticated: false });

    const identityCount = await env.DB.prepare(
      `SELECT COUNT(*) AS count
       FROM external_identities
       WHERE provider = 'google' AND provider_subject = ?1`,
    )
      .bind("google-subject-1")
      .first<{ count: number }>();
    expect(identityCount?.count).toBe(1);
  });

  it("rejects return targets outside the gakumastool path", async () => {
    const worker = createAccountWorker(createFakeProvider().provider);
    for (const returnTarget of [
      "https://attacker.example/",
      "/gakumastool/../../admin",
      "/other/",
    ]) {
      const url = new URL("https://curiretas.com/auth/login");
      url.searchParams.set("return_to", returnTarget);
      const response = await worker.fetch(new IncomingRequest(url), oauthEnv);
      expect(response.status).toBe(400);
      expect(response.headers.has("Location")).toBe(false);
    }
  });

  it("rejects expired attempts before calling the provider", async () => {
    const fake = createFakeProvider();
    const worker = createAccountWorker(fake.provider);
    const loginResponse = await worker.fetch(
      new IncomingRequest("https://curiretas.com/auth/login"),
      oauthEnv,
    );
    const providerLocation = loginResponse.headers.get("Location");
    if (!providerLocation) throw new Error("Expected provider redirect.");
    const state = new URL(providerLocation).searchParams.get("state");
    if (!state) throw new Error("Expected OAuth state.");
    await env.DB.prepare("UPDATE oauth_login_attempts SET expires_at = ?1")
      .bind(Date.now() - 1)
      .run();

    const callbackUrl = new URL(oauthEnv.GOOGLE_REDIRECT_URI);
    callbackUrl.searchParams.set("code", "valid-code");
    callbackUrl.searchParams.set("state", state);
    const response = await worker.fetch(
      new IncomingRequest(callbackUrl),
      oauthEnv,
    );
    expect(response.status).toBe(303);
    expect(fake.exchangedStates).toEqual([]);
  });

  it("fails closed when Google configuration is disabled", async () => {
    const response = await createAccountWorker(
      createFakeProvider().provider,
    ).fetch(
      new IncomingRequest("http://localhost/auth/login"),
      env,
    );
    expect(response.status).toBe(503);

    const configResponse = await createAccountWorker().fetch(
      new IncomingRequest("http://localhost/auth/config"),
      env,
    );
    expect(await configResponse.json()).toEqual({
      google: { enabled: false, loginUrl: null },
    });
  });

  it("allows HTTP only for exact loopback origins", () => {
    expect(() =>
      getAccountRuntimeConfig({
        ...oauthEnv,
        ACCOUNT_ORIGIN: "http://evil-localhost.example",
        GOOGLE_REDIRECT_URI:
          "http://evil-localhost.example/auth/google/callback",
      }),
    ).toThrow("ACCOUNT_ORIGIN must be an origin URL.");
  });

  it("builds a Google request with exact OIDC scopes and S256 PKCE", async () => {
    const request = await googleIdentityProvider.createAuthorizationRequest({
      clientId: "client-id",
      redirectUri: oauthEnv.GOOGLE_REDIRECT_URI,
    });
    expect(request.authorizationUrl.origin).toBe("https://accounts.google.com");
    expect(request.authorizationUrl.searchParams.get("response_type")).toBe(
      "code",
    );
    expect(request.authorizationUrl.searchParams.get("scope")).toBe(
      "openid profile",
    );
    expect(
      request.authorizationUrl.searchParams.get("code_challenge_method"),
    ).toBe("S256");
    expect(request.authorizationUrl.searchParams.get("state")).toBe(
      request.state,
    );
    expect(request.authorizationUrl.searchParams.get("nonce")).toBe(
      request.nonce,
    );
    expect(request.authorizationUrl.searchParams.has("email")).toBe(false);
  });
});
