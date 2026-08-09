export type OAuthProviderName = "google" | "discord";
export type ExternalIdentityProvider = OAuthProviderName | "development";

export type ProviderAuthorizationRequest = {
  authorizationUrl: URL;
  state: string;
  codeVerifier: string | null;
  nonce: string | null;
};

export type ProviderIdentity = {
  subject: string;
  displayName: string;
};

export type IdentityProvider = {
  createAuthorizationRequest(input: {
    clientId: string;
    redirectUri: string;
  }): Promise<ProviderAuthorizationRequest>;
  exchangeAuthorizationCode(input: {
    callbackUrl: URL;
    clientId: string;
    clientSecret: string;
    redirectUri: string;
    expectedState: string;
    codeVerifier: string | null;
    expectedNonce: string | null;
  }): Promise<ProviderIdentity>;
};
