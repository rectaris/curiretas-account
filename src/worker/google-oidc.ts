import * as oauth from "oauth4webapi";

const GOOGLE_ISSUER = "https://accounts.google.com";
const GOOGLE_AUTHORIZATION_ENDPOINT =
  "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
const GOOGLE_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs";
const PROVIDER_TIMEOUT_MS = 5_000;

const googleAuthorizationServer: oauth.AuthorizationServer = {
  issuer: GOOGLE_ISSUER,
  authorization_endpoint: GOOGLE_AUTHORIZATION_ENDPOINT,
  token_endpoint: GOOGLE_TOKEN_ENDPOINT,
  jwks_uri: GOOGLE_JWKS_URI,
  code_challenge_methods_supported: ["S256"],
  id_token_signing_alg_values_supported: ["RS256"],
  token_endpoint_auth_methods_supported: ["client_secret_post"],
};

export type GoogleAuthorizationRequest = {
  authorizationUrl: URL;
  state: string;
  codeVerifier: string;
  nonce: string;
};

export type GoogleIdentity = {
  subject: string;
  displayName: string;
};

export type GoogleIdentityProvider = {
  createAuthorizationRequest(input: {
    clientId: string;
    redirectUri: string;
  }): Promise<GoogleAuthorizationRequest>;
  exchangeAuthorizationCode(input: {
    callbackUrl: URL;
    clientId: string;
    clientSecret: string;
    redirectUri: string;
    expectedState: string;
    codeVerifier: string;
    expectedNonce: string;
  }): Promise<GoogleIdentity>;
};

const getClient = (clientId: string): oauth.Client => ({
  client_id: clientId,
  token_endpoint_auth_method: "client_secret_post",
});

const providerRequestOptions = (): oauth.HttpRequestOptions<"GET"> => ({
  signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
});

export const googleIdentityProvider: GoogleIdentityProvider = {
  async createAuthorizationRequest(input) {
    const state = oauth.generateRandomState();
    const codeVerifier = oauth.generateRandomCodeVerifier();
    const nonce = oauth.generateRandomNonce();
    const authorizationUrl = new URL(GOOGLE_AUTHORIZATION_ENDPOINT);
    authorizationUrl.searchParams.set("client_id", input.clientId);
    authorizationUrl.searchParams.set("redirect_uri", input.redirectUri);
    authorizationUrl.searchParams.set("response_type", "code");
    authorizationUrl.searchParams.set("scope", "openid profile");
    authorizationUrl.searchParams.set("state", state);
    authorizationUrl.searchParams.set("nonce", nonce);
    authorizationUrl.searchParams.set(
      "code_challenge",
      await oauth.calculatePKCECodeChallenge(codeVerifier),
    );
    authorizationUrl.searchParams.set("code_challenge_method", "S256");
    return { authorizationUrl, state, codeVerifier, nonce };
  },

  async exchangeAuthorizationCode(input) {
    const client = getClient(input.clientId);
    const callbackParameters = oauth.validateAuthResponse(
      googleAuthorizationServer,
      client,
      input.callbackUrl.searchParams,
      input.expectedState,
    );
    const tokenResponse = await oauth.authorizationCodeGrantRequest(
      googleAuthorizationServer,
      client,
      oauth.ClientSecretPost(input.clientSecret),
      callbackParameters,
      input.redirectUri,
      input.codeVerifier,
      {
        signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
      },
    );
    const tokens = await oauth.processAuthorizationCodeResponse(
      googleAuthorizationServer,
      client,
      tokenResponse,
      {
        expectedNonce: input.expectedNonce,
        requireIdToken: true,
      },
    );
    await oauth.validateApplicationLevelSignature(
      googleAuthorizationServer,
      tokenResponse,
      providerRequestOptions(),
    );
    const claims = oauth.getValidatedIdTokenClaims(tokens);
    if (!claims || claims.sub.length === 0) {
      throw new Error("Google ID token did not include a subject.");
    }
    const name = claims.name;
    return {
      subject: claims.sub,
      displayName:
        typeof name === "string" && name.trim().length > 0
          ? name.trim().slice(0, 80)
          : "Google利用者",
    };
  },
};
