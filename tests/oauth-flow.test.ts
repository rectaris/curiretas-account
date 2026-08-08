import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createAccountWorker } from "../src/worker";
import { getAccountRuntimeConfig } from "../src/worker/config";
import { linkExternalIdentity } from "../src/worker/database";
import {
  googleIdentityProvider,
  type GoogleIdentityProvider,
} from "../src/worker/google-oidc";
import type { IdentityProvider } from "../src/worker/identity-provider";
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
  DISCORD_REDIRECT_URI:
    "https://accounts.curiretas.com/auth/discord/callback",
  DISCORD_CLIENT_ID: "test-discord-client",
  DISCORD_CLIENT_SECRET: "test-discord-secret",
  DISCORD_LOGIN_ENABLED: "true",
} satisfies Env;

const readCookie = (response: Response): string => {
  const setCookie = response.headers.get("Set-Cookie");
  if (!setCookie) throw new Error("Expected a session cookie.");
  const cookie = setCookie.split(";", 1)[0];
  if (!cookie) throw new Error("Expected a cookie value.");
  return cookie;
};

const readNamedCookie = (response: Response, name: string): string => {
  const setCookie = response.headers.get("Set-Cookie");
  if (!setCookie) throw new Error(`Expected ${name} cookie.`);
  const match = new RegExp(`(?:^|, )(${name}=[^;]+)`, "u").exec(setCookie);
  if (!match?.[1]) throw new Error(`Expected ${name} cookie.`);
  return match[1];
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

const createFakeDiscordProvider = (): IdentityProvider => ({
  createAuthorizationRequest(input) {
    const state = `discord-state-${crypto.randomUUID()}`;
    const authorizationUrl = new URL("https://discord.test/oauth2/authorize");
    authorizationUrl.searchParams.set("client_id", input.clientId);
    authorizationUrl.searchParams.set("redirect_uri", input.redirectUri);
    authorizationUrl.searchParams.set("state", state);
    return Promise.resolve({
      authorizationUrl,
      state,
      codeVerifier: null,
      nonce: null,
    });
  },
  exchangeAuthorizationCode(input) {
    const code = input.callbackUrl.searchParams.get("code");
    if (
      code !== "discord-code-1" &&
      code !== "discord-code-2" &&
      code !== "discord-code-3"
    ) {
      return Promise.reject(new Error("Discord rejected the code."));
    }
    const identityNumber =
      code === "discord-code-1"
        ? "111111111111111111"
        : code === "discord-code-2"
          ? "222222222222222222"
          : "333333333333333333";
    return Promise.resolve({
      subject: identityNumber,
      displayName:
        code === "discord-code-1" ? "Discord利用者A" : "Discord利用者B",
    });
  },
});

describe("Google OIDC and cross-host handoff", () => {
  it("creates separate account and tool sessions through single-use artifacts", async () => {
    const fake = createFakeProvider();
    const worker = createAccountWorker({ google: fake.provider });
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
    const lastLoginProviderCookie = readNamedCookie(
      callbackResponse,
      "__Host-curiretas_last_login_provider",
    );
    expect(accountCookie).toMatch(/^__Host-curiretas_accounts_session=/u);
    expect(lastLoginProviderCookie).toBe(
      "__Host-curiretas_last_login_provider=google",
    );
    expect(callbackResponse.headers.get("Set-Cookie")).toMatch(
      /__Host-curiretas_last_login_provider=google; Path=\/; HttpOnly; SameSite=Lax; Max-Age=31536000; Secure/u,
    );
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
      "https://accounts.curiretas.com/?account_notice=login-failed",
    );
    expect(fake.exchangedStates).toEqual([state]);
    expect(replayedCallback.headers.has("Set-Cookie")).toBe(false);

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

    const configResponse = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/config", {
        headers: { Cookie: lastLoginProviderCookie },
      }),
      oauthEnv,
    );
    expect(await configResponse.json()).toMatchObject({
      lastLoginProvider: "google",
    });

    const logoutResponse = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/logout", {
        method: "POST",
        headers: {
          Cookie: `${accountCookie}; ${lastLoginProviderCookie}`,
          Origin: "https://accounts.curiretas.com",
        },
      }),
      oauthEnv,
    );
    expect(logoutResponse.status).toBe(200);
    expect(logoutResponse.headers.get("Set-Cookie")).not.toContain(
      "curiretas_last_login_provider",
    );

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
    const worker = createAccountWorker({
      google: createFakeProvider().provider,
    });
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
    const worker = createAccountWorker({ google: fake.provider });
    const loginResponse = await worker.fetch(
      new IncomingRequest("https://curiretas.com/auth/login"),
      oauthEnv,
    );
    const providerLocation = loginResponse.headers.get("Location");
    if (!providerLocation) throw new Error("Expected provider redirect.");
    const state = new URL(providerLocation).searchParams.get("state");
    if (!state) throw new Error("Expected OAuth state.");
    await env.DB.prepare(
      "UPDATE oauth_login_attempts SET created_at = ?1, expires_at = ?2",
    )
      .bind(0, 1)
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
    const response = await createAccountWorker({
      google: createFakeProvider().provider,
    }).fetch(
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
      discord: { enabled: false, loginUrl: null },
      lastLoginProvider: null,
    });
  });

  it("ignores invalid or disabled previous-login cookie values", async () => {
    const worker = createAccountWorker();
    const invalidResponse = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/config", {
        headers: {
          Cookie: "__Host-curiretas_last_login_provider=unexpected",
        },
      }),
      oauthEnv,
    );
    expect(await invalidResponse.json()).toMatchObject({
      lastLoginProvider: null,
    });

    const disabledResponse = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/config", {
        headers: {
          Cookie: "__Host-curiretas_last_login_provider=discord",
        },
      }),
      { ...oauthEnv, DISCORD_LOGIN_ENABLED: "false" },
    );
    expect(await disabledResponse.json()).toMatchObject({
      lastLoginProvider: null,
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

describe("multi-provider login and account linking", () => {
  it("keeps Google attempt inserts from the previously deployed Worker compatible", async () => {
    const stateHash = `legacy-${crypto.randomUUID()}`;
    await env.DB.prepare(
      `INSERT INTO oauth_login_attempts
         (state_hash, code_verifier, nonce, return_path, created_at,
          expires_at, consumed_at)
       VALUES (?1, ?2, ?3, '/gakumastool/', ?4, ?5, NULL)`,
    )
      .bind(
        stateHash,
        "v".repeat(43),
        "legacy-nonce-0123456789",
        Date.now(),
        Date.now() + 60_000,
      )
      .run();

    const attempt = await env.DB.prepare(
      `SELECT provider, purpose
       FROM oauth_login_attempts
       WHERE state_hash = ?1`,
    )
      .bind(stateHash)
      .first<{ provider: string; purpose: string }>();
    expect(attempt).toEqual({ provider: "google", purpose: "login" });
  });

  it("rejects cross-account identities and a second identity for one provider", async () => {
    const now = Date.now();
    const firstUser = `first-${crypto.randomUUID()}`;
    const secondUser = `second-${crypto.randomUUID()}`;
    await env.DB.batch([
      env.DB
        .prepare(
          `INSERT INTO users
             (id, display_name, status, created_at, updated_at)
           VALUES (?1, 'First', 'active', ?3, ?3),
                  (?2, 'Second', 'active', ?3, ?3)`,
        )
        .bind(firstUser, secondUser, now),
      env.DB
        .prepare(
          `INSERT INTO external_identities
             (provider, provider_subject, user_id, created_at)
           VALUES ('google', ?1, ?2, ?4),
                  ('discord', ?3, ?5, ?4)`,
        )
        .bind(
          `google-${crypto.randomUUID()}`,
          firstUser,
          `discord-${crypto.randomUUID()}`,
          now,
          secondUser,
        ),
    ]);

    const secondUserIdentity = await env.DB.prepare(
      `SELECT provider_subject
       FROM external_identities
       WHERE user_id = ?1 AND provider = 'discord'`,
    )
      .bind(secondUser)
      .first<{ provider_subject: string }>();
    if (!secondUserIdentity) throw new Error("Expected seeded Discord identity.");
    expect(
      await linkExternalIdentity(
        env.DB,
        firstUser,
        "discord",
        secondUserIdentity.provider_subject,
        now,
      ),
    ).toBe("identity-in-use");
    expect(
      await linkExternalIdentity(
        env.DB,
        firstUser,
        "discord",
        `new-${crypto.randomUUID()}`,
        now,
      ),
    ).toBe("linked");
    expect(
      await linkExternalIdentity(
        env.DB,
        firstUser,
        "discord",
        `another-${crypto.randomUUID()}`,
        now,
      ),
    ).toBe("provider-slot-in-use");
  });

  it("logs in with Discord and records it as the last login provider", async () => {
    const worker = createAccountWorker({
      discord: createFakeDiscordProvider(),
    });
    const loginResponse = await worker.fetch(
      new IncomingRequest("https://curiretas.com/auth/discord/login"),
      oauthEnv,
    );
    expect(loginResponse.status).toBe(302);
    const authorizationLocation = loginResponse.headers.get("Location");
    if (!authorizationLocation) throw new Error("Expected Discord redirect.");
    const state = new URL(authorizationLocation).searchParams.get("state");
    if (!state) throw new Error("Expected Discord state.");

    const attempt = await env.DB.prepare(
      `SELECT provider, purpose, code_verifier, nonce
       FROM oauth_login_attempts
       WHERE state_hash = ?1`,
    )
      .bind(await hashSessionToken(state))
      .first<{
        provider: string;
        purpose: string;
        code_verifier: string | null;
        nonce: string | null;
      }>();
    expect(attempt).toEqual({
      provider: "discord",
      purpose: "login",
      code_verifier: null,
      nonce: null,
    });

    const callbackUrl = new URL(oauthEnv.DISCORD_REDIRECT_URI);
    callbackUrl.searchParams.set("code", "discord-code-1");
    callbackUrl.searchParams.set("state", state);
    const callbackResponse = await worker.fetch(
      new IncomingRequest(callbackUrl),
      oauthEnv,
    );
    expect(callbackResponse.status).toBe(303);
    expect(
      readNamedCookie(
        callbackResponse,
        "__Host-curiretas_last_login_provider",
      ),
    ).toBe("__Host-curiretas_last_login_provider=discord");
    const accountCookie = readCookie(callbackResponse);

    const sessionResponse = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/session", {
        headers: { Cookie: accountCookie },
      }),
      oauthEnv,
    );
    expect(await sessionResponse.json()).toMatchObject({
      authenticated: true,
      user: {
        displayName: "Discord利用者A",
        lastLoginProvider: "discord",
      },
      linkedProviders: ["discord"],
    });
  });

  it("links one Discord identity, preserves the login marker, and protects the final identity", async () => {
    const google = createFakeProvider();
    const worker = createAccountWorker({
      google: google.provider,
      discord: createFakeDiscordProvider(),
    });

    const googleLogin = await worker.fetch(
      new IncomingRequest("https://curiretas.com/auth/login"),
      oauthEnv,
    );
    const googleAuthorization = googleLogin.headers.get("Location");
    if (!googleAuthorization) throw new Error("Expected Google redirect.");
    const googleState = new URL(googleAuthorization).searchParams.get("state");
    if (!googleState) throw new Error("Expected Google state.");
    const googleCallback = new URL(oauthEnv.GOOGLE_REDIRECT_URI);
    googleCallback.searchParams.set("code", "valid-code");
    googleCallback.searchParams.set("state", googleState);
    const googleCallbackResponse = await worker.fetch(
      new IncomingRequest(googleCallback),
      oauthEnv,
    );
    const accountCookie = readCookie(googleCallbackResponse);

    const crossOriginLink = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/discord/link", {
        method: "POST",
        headers: {
          Cookie: accountCookie,
          Origin: "https://attacker.example",
        },
      }),
      oauthEnv,
    );
    expect(crossOriginLink.status).toBe(403);

    const linkResponse = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/discord/link", {
        method: "POST",
        headers: {
          Cookie: accountCookie,
          Origin: "https://accounts.curiretas.com",
        },
      }),
      oauthEnv,
    );
    expect(linkResponse.status).toBe(303);
    const discordAuthorization = linkResponse.headers.get("Location");
    if (!discordAuthorization) throw new Error("Expected Discord redirect.");
    const discordState = new URL(discordAuthorization).searchParams.get("state");
    if (!discordState) throw new Error("Expected Discord state.");
    const linkAttempt = await env.DB.prepare(
      `SELECT provider, purpose, user_id, return_path
       FROM oauth_login_attempts
       WHERE state_hash = ?1`,
    )
      .bind(await hashSessionToken(discordState))
      .first<{
        provider: string;
        purpose: string;
        user_id: string | null;
        return_path: string | null;
      }>();
    expect(linkAttempt).toMatchObject({
      provider: "discord",
      purpose: "link",
      return_path: null,
    });
    expect(linkAttempt?.user_id).toBeTruthy();

    const discordCallback = new URL(oauthEnv.DISCORD_REDIRECT_URI);
    discordCallback.searchParams.set("code", "discord-code-2");
    discordCallback.searchParams.set("state", discordState);
    const linkedResponse = await worker.fetch(
      new IncomingRequest(discordCallback, {
        headers: { Cookie: accountCookie },
      }),
      oauthEnv,
    );
    expect(linkedResponse.headers.get("Location")).toBe(
      "https://accounts.curiretas.com/?account_notice=linked",
    );
    expect(linkedResponse.headers.has("Set-Cookie")).toBe(false);

    const linkedSession = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/session", {
        headers: { Cookie: accountCookie },
      }),
      oauthEnv,
    );
    expect(await linkedSession.json()).toMatchObject({
      authenticated: true,
      user: { lastLoginProvider: "google" },
      linkedProviders: ["discord", "google"],
    });

    const secondLink = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/discord/link", {
        method: "POST",
        headers: {
          Cookie: accountCookie,
          Origin: "https://accounts.curiretas.com",
        },
      }),
      oauthEnv,
    );
    const secondAuthorization = secondLink.headers.get("Location");
    if (!secondAuthorization) throw new Error("Expected second Discord redirect.");
    const secondState = new URL(secondAuthorization).searchParams.get("state");
    if (!secondState) throw new Error("Expected second Discord state.");
    const secondCallback = new URL(oauthEnv.DISCORD_REDIRECT_URI);
    secondCallback.searchParams.set("code", "discord-code-3");
    secondCallback.searchParams.set("state", secondState);
    const secondCallbackResponse = await worker.fetch(
      new IncomingRequest(secondCallback, {
        headers: { Cookie: accountCookie },
      }),
      oauthEnv,
    );
    expect(secondCallbackResponse.headers.get("Location")).toBe(
      "https://accounts.curiretas.com/?account_notice=link-failed",
    );

    const unlinkGoogle = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/google/unlink", {
        method: "POST",
        headers: {
          Cookie: accountCookie,
          Origin: "https://accounts.curiretas.com",
        },
      }),
      oauthEnv,
    );
    expect(unlinkGoogle.status).toBe(200);
    const afterUnlink = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/session", {
        headers: { Cookie: accountCookie },
      }),
      oauthEnv,
    );
    expect(await afterUnlink.json()).toMatchObject({
      authenticated: true,
      user: { lastLoginProvider: null },
      linkedProviders: ["discord"],
    });

    const unlinkOnlyIdentity = await worker.fetch(
      new IncomingRequest("https://accounts.curiretas.com/auth/discord/unlink", {
        method: "POST",
        headers: {
          Cookie: accountCookie,
          Origin: "https://accounts.curiretas.com",
        },
      }),
      oauthEnv,
    );
    expect(unlinkOnlyIdentity.status).toBe(409);
  });
});
