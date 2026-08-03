const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
};

export const withSecurityHeaders = (response: Response): Response => {
  const secured = new Response(response.body, response);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    secured.headers.set(name, value);
  }
  return secured;
};

export const jsonNoStore = (value: unknown, status = 200): Response => {
  const response = Response.json(value, { status });
  response.headers.set("Cache-Control", "no-store");
  return withSecurityHeaders(response);
};

export const textNoStore = (body: string, status: number): Response => {
  const response = new Response(body, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
  return withSecurityHeaders(response);
};

export const redirectNoStore = (
  location: string | URL,
  status: 302 | 303 = 303,
): Response =>
  withSecurityHeaders(
    new Response(null, {
      status,
      headers: {
        "Cache-Control": "no-store",
        Location: location.toString(),
      },
    }),
  );

export const isSameOriginMutation = (request: Request): boolean => {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
};
