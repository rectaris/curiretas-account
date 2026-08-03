import "./style.css";

type AnonymousSession = { authenticated: false };
type AuthenticatedSession = {
  authenticated: true;
  user: { id: string; displayName: string };
};
type SessionResponse = AnonymousSession | AuthenticatedSession;
type AuthenticationConfig = {
  google: { enabled: boolean; loginUrl: string | null };
};

const parseSessionResponse = (value: unknown): SessionResponse => {
  if (!value || typeof value !== "object" || !("authenticated" in value)) {
    throw new Error("セッション応答の形式が正しくありません。");
  }
  if (value.authenticated === false) return { authenticated: false };
  if (
    value.authenticated !== true ||
    !("user" in value) ||
    !value.user ||
    typeof value.user !== "object" ||
    !("id" in value.user) ||
    typeof value.user.id !== "string" ||
    !("displayName" in value.user) ||
    typeof value.user.displayName !== "string"
  ) {
    throw new Error("セッション応答の形式が正しくありません。");
  }
  return {
    authenticated: true,
    user: { id: value.user.id, displayName: value.user.displayName },
  };
};

const parseAuthenticationConfig = (value: unknown): AuthenticationConfig => {
  if (
    !value ||
    typeof value !== "object" ||
    !("google" in value) ||
    !value.google ||
    typeof value.google !== "object" ||
    !("enabled" in value.google) ||
    typeof value.google.enabled !== "boolean" ||
    !("loginUrl" in value.google) ||
    (value.google.loginUrl !== null &&
      typeof value.google.loginUrl !== "string")
  ) {
    throw new Error("ログイン設定の形式が正しくありません。");
  }
  return {
    google: {
      enabled: value.google.enabled,
      loginUrl: value.google.loginUrl,
    },
  };
};

const panel = document.querySelector<HTMLDivElement>("#session-panel");
const googleLoginLink =
  document.querySelector<HTMLAnchorElement>("#google-login-link");
const loginForm = document.querySelector<HTMLFormElement>("#dev-login-form");
const logoutButton = document.querySelector<HTMLButtonElement>("#logout-button");
const environmentNote =
  document.querySelector<HTMLParagraphElement>("#environment-note");

if (
  !panel ||
  !googleLoginLink ||
  !loginForm ||
  !logoutButton ||
  !environmentNote
) {
  throw new Error("Account page elements are missing.");
}

const isLoopback =
  location.hostname === "localhost" ||
  location.hostname === "127.0.0.1" ||
  location.hostname === "[::1]" ||
  location.hostname === "::1";

const renderAnonymous = (config: AuthenticationConfig): void => {
  panel.replaceChildren();
  const label = document.createElement("p");
  label.className = "status-label";
  label.textContent = "ログインしていません";
  panel.append(label);
  logoutButton.hidden = true;
  googleLoginLink.hidden =
    !config.google.enabled || config.google.loginUrl === null;
  if (config.google.loginUrl) googleLoginLink.href = config.google.loginUrl;
  loginForm.hidden = !isLoopback;
  if (config.google.enabled) {
    environmentNote.textContent =
      "ログインしなくても、公開されているツールを利用できます。";
  } else if (isLoopback) {
    environmentNote.textContent =
      "Googleログインは未設定です。ローカル開発用ログインを利用できます。";
  } else {
    environmentNote.textContent = "Googleログインは現在利用できません。";
  }
};

const renderAuthenticated = (session: AuthenticatedSession): void => {
  panel.replaceChildren();
  const label = document.createElement("p");
  label.className = "status-label";
  label.textContent = "ログイン中";
  const name = document.createElement("p");
  name.className = "display-name";
  name.textContent = session.user.displayName;
  panel.append(label, name);
  googleLoginLink.hidden = true;
  loginForm.hidden = true;
  logoutButton.hidden = false;
  environmentNote.textContent = "セッションはHttpOnly Cookieで管理されています。";
};

const renderError = (error: unknown): void => {
  panel.replaceChildren();
  const message = document.createElement("p");
  message.className = "error-message";
  message.textContent =
    error instanceof Error
      ? error.message
      : "セッションの処理中にエラーが発生しました。";
  panel.append(message);
  googleLoginLink.hidden = true;
  loginForm.hidden = true;
  logoutButton.hidden = true;
  environmentNote.textContent = "時間をおいて再読み込みしてください。";
};

const loadSession = async (): Promise<void> => {
  const [sessionResponse, configResponse] = await Promise.all([
    fetch("/auth/session", {
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    }),
    fetch("/auth/config", {
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    }),
  ]);
  if (!sessionResponse.ok || !configResponse.ok) {
    throw new Error("ログイン状態を確認できませんでした。");
  }
  const [session, config] = await Promise.all([
    sessionResponse.json().then(parseSessionResponse),
    configResponse.json().then(parseAuthenticationConfig),
  ]);
  if (session.authenticated) renderAuthenticated(session);
  else renderAnonymous(config);
  if (new URLSearchParams(location.search).get("auth_error") === "google") {
    environmentNote.textContent =
      "Googleログインを完了できませんでした。もう一度お試しください。";
    history.replaceState(null, "", location.pathname);
  }
};

logoutButton.addEventListener("click", () => {
  void (async () => {
    logoutButton.disabled = true;
    try {
      const response = await fetch("/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (!response.ok) throw new Error("ログアウトできませんでした。");
      const configResponse = await fetch("/auth/config", {
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (!configResponse.ok) {
        throw new Error("ログイン設定を確認できませんでした。");
      }
      renderAnonymous(
        parseAuthenticationConfig(await configResponse.json()),
      );
    } catch (error: unknown) {
      renderError(error);
    } finally {
      logoutButton.disabled = false;
    }
  })();
});

void loadSession().catch(renderError);
