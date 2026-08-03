import "./style.css";

type AnonymousSession = { authenticated: false };
type AuthenticatedSession = {
  authenticated: true;
  user: { id: string; displayName: string };
};
type SessionResponse = AnonymousSession | AuthenticatedSession;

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

const panel = document.querySelector<HTMLDivElement>("#session-panel");
const loginForm = document.querySelector<HTMLFormElement>("#dev-login-form");
const logoutButton = document.querySelector<HTMLButtonElement>("#logout-button");
const environmentNote =
  document.querySelector<HTMLParagraphElement>("#environment-note");

if (!panel || !loginForm || !logoutButton || !environmentNote) {
  throw new Error("Account page elements are missing.");
}

const isLoopback =
  location.hostname === "localhost" ||
  location.hostname === "127.0.0.1" ||
  location.hostname === "[::1]" ||
  location.hostname === "::1";

const renderAnonymous = (): void => {
  panel.replaceChildren();
  const label = document.createElement("p");
  label.className = "status-label";
  label.textContent = "ログインしていません";
  panel.append(label);
  logoutButton.hidden = true;
  loginForm.hidden = !isLoopback;
  environmentNote.textContent = isLoopback
    ? "このログインはローカル開発環境だけで利用できます。"
    : "外部ログイン提供者はまだ設定されていません。";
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
  environmentNote.textContent = "時間をおいて再読み込みしてください。";
};

const loadSession = async (): Promise<void> => {
  const response = await fetch("/auth/session", {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (!response.ok) throw new Error("セッションを確認できませんでした。");
  const session = parseSessionResponse(await response.json());
  if (session.authenticated) renderAuthenticated(session);
  else renderAnonymous();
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
      renderAnonymous();
    } catch (error: unknown) {
      renderError(error);
    } finally {
      logoutButton.disabled = false;
    }
  })();
});

void loadSession().catch(renderError);
