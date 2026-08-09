import { describe, expect, it } from "vitest";
import { createDiscordIdentityProvider } from "../src/worker/discord-oauth";

describe("Discord OAuth provider", () => {
  it("requests only identify with authorization code and state", async () => {
    const provider = createDiscordIdentityProvider();
    const request = await provider.createAuthorizationRequest({
      clientId: "discord-client",
      redirectUri: "https://accounts.curiretas.com/auth/discord/callback",
    });
    expect(request.authorizationUrl.origin).toBe("https://discord.com");
    expect(request.authorizationUrl.searchParams.get("response_type")).toBe(
      "code",
    );
    expect(request.authorizationUrl.searchParams.get("scope")).toBe("identify");
    expect(request.authorizationUrl.searchParams.has("email")).toBe(false);
    expect(request.authorizationUrl.searchParams.has("guilds")).toBe(false);
    expect(request.authorizationUrl.searchParams.get("state")).toBe(request.state);
    expect(request.codeVerifier).toBeNull();
    expect(request.nonce).toBeNull();
  });

  it("exchanges the code and returns the stable Discord user id", async () => {
    const calls: Array<{ url: string; authorization: string | null; body: string }> = [];
    const providerFetch = ((
      input: RequestInfo | URL,
      init?: RequestInit,
    ): Promise<Response> => {
      const url = input instanceof Request ? input.url : input.toString();
      const headers = new Headers(init?.headers);
      calls.push({
        url,
        authorization: headers.get("Authorization"),
        body:
          init?.body instanceof URLSearchParams ? init.body.toString() : "",
      });
      if (url.endsWith("/oauth2/token")) {
        return Promise.resolve(
          Response.json({
            access_token: "temporary-access-token",
            token_type: "Bearer",
            scope: "identify",
            expires_in: 604800,
            refresh_token: "temporary-refresh-token",
          }),
        );
      }
      return Promise.resolve(
        Response.json({
          id: "123456789012345678",
          username: "curiretas-user",
          global_name: "Curiretas利用者",
        }),
      );
    }) as typeof fetch;
    const provider = createDiscordIdentityProvider(providerFetch);
    const callbackUrl = new URL(
      "https://accounts.curiretas.com/auth/discord/callback",
    );
    callbackUrl.searchParams.set("code", "authorization-code");
    callbackUrl.searchParams.set("state", "expected-state");
    const identity = await provider.exchangeAuthorizationCode({
      callbackUrl,
      clientId: "discord-client",
      clientSecret: "discord-secret",
      redirectUri: "https://accounts.curiretas.com/auth/discord/callback",
      expectedState: "expected-state",
      codeVerifier: null,
      expectedNonce: null,
    });
    expect(identity).toEqual({
      subject: "123456789012345678",
      displayName: "Curiretas利用者",
    });
    expect(calls).toHaveLength(2);
    expect(calls[0]?.body).toContain("grant_type=authorization_code");
    expect(calls[1]?.authorization).toBe("Bearer temporary-access-token");
  });
});
