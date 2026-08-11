import type { SessionAudience } from "./config";
import type { OAuthProviderName } from "./identity-provider";

const SESSION_TOKEN_BYTES = 32;
const DEVELOPMENT_SESSION_SECONDS = 8 * 60 * 60;
const PRODUCTION_SESSION_SECONDS = 30 * 24 * 60 * 60;
const LAST_LOGIN_PROVIDER_SECONDS = 365 * 24 * 60 * 60;
const textEncoder = new TextEncoder();

export type ToolSessionCookie = Readonly<{
  name: string;
  value: string;
}>;

const bytesToBase64Url = (bytes: Uint8Array): string => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
};

const bytesToHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

export const isLoopbackHostname = (hostname: string): boolean =>
  hostname === "localhost" ||
  hostname === "127.0.0.1" ||
  hostname === "[::1]" ||
  hostname === "::1";

export const isDevelopmentLoginAllowed = (
  environment: string,
  url: URL,
): boolean => environment === "development" && isLoopbackHostname(url.hostname);

export const createSessionToken = (): string => {
  const bytes = new Uint8Array(SESSION_TOKEN_BYTES);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
};

export const hashSessionToken = async (token: string): Promise<string> => {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(token));
  return bytesToHex(new Uint8Array(digest));
};

export const getSessionCookieName = (
  environment: string,
  audience: SessionAudience,
): string => {
  const prefix = environment === "production" ? "__Host-" : "";
  return `${prefix}curiretas_${audience}_session`;
};

export const createSessionCookie = (
  environment: string,
  audience: SessionAudience,
  token: string,
): string => {
  const secure = environment === "production" ? "; Secure" : "";
  const maxAge =
    environment === "production"
      ? PRODUCTION_SESSION_SECONDS
      : DEVELOPMENT_SESSION_SECONDS;
  return `${getSessionCookieName(environment, audience)}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
};

export const createExpiredSessionCookie = (
  environment: string,
  audience: SessionAudience,
): string => {
  const secure = environment === "production" ? "; Secure" : "";
  return `${getSessionCookieName(environment, audience)}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`;
};

const getLastLoginProviderCookieName = (environment: string): string => {
  const prefix = environment === "production" ? "__Host-" : "";
  return `${prefix}curiretas_last_login_provider`;
};

export const createLastLoginProviderCookie = (
  environment: string,
  provider: OAuthProviderName,
): string => {
  const secure = environment === "production" ? "; Secure" : "";
  return `${getLastLoginProviderCookieName(environment)}=${provider}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${LAST_LOGIN_PROVIDER_SECONDS}${secure}`;
};

const readCookieValue = (request: Request, cookieName: string): string | null => {
  const cookieHeader = request.headers.get("Cookie");
  if (!cookieHeader) return null;

  for (const segment of cookieHeader.split(";")) {
    const separatorIndex = segment.indexOf("=");
    if (separatorIndex < 0) continue;
    const name = segment.slice(0, separatorIndex).trim();
    if (name !== cookieName) continue;
    const value = segment.slice(separatorIndex + 1).trim();
    return value.length > 0 ? value : null;
  }
  return null;
};

export const readLastLoginProvider = (
  request: Request,
  environment: string,
): OAuthProviderName | null => {
  const value = readCookieValue(
    request,
    getLastLoginProviderCookieName(environment),
  );
  return value === "google" || value === "discord" ? value : null;
};

export const readSessionToken = (
  request: Request,
  environment: string,
  audience: SessionAudience,
): string | null => {
  return readCookieValue(
    request,
    getSessionCookieName(environment, audience),
  );
};

export const readToolSessionCookieValue = (
  credential: ToolSessionCookie,
  environment: string,
): string | null => {
  if (
    typeof credential !== "object" ||
    credential === null ||
    Object.keys(credential).length !== 2 ||
    credential.name !== getSessionCookieName(environment, "gakumastool") ||
    !/^[A-Za-z0-9_-]{43}$/u.test(credential.value)
  ) {
    return null;
  }
  return credential.value;
};

export const getDevelopmentSessionExpiry = (now: number): number =>
  now + DEVELOPMENT_SESSION_SECONDS * 1000;

export const getSessionExpiry = (now: number, environment: string): number =>
  now +
  (environment === "production"
    ? PRODUCTION_SESSION_SECONDS
    : DEVELOPMENT_SESSION_SECONDS) *
    1000;
