import "./style.css";

type ProviderName = "development" | "google" | "discord";
type OAuthProviderName = Exclude<ProviderName, "development">;
type AnonymousSession = { authenticated: false };
type AuthenticatedSession = {
  authenticated: true;
  user: {
    id: string;
    displayName: string;
    lastLoginProvider: ProviderName | null;
  };
  linkedProviders: ProviderName[];
};
type SessionResponse = AnonymousSession | AuthenticatedSession;
type ProviderConfig = { enabled: boolean; loginUrl: string | null };
type AuthenticationConfig = Record<OAuthProviderName, ProviderConfig> & {
  lastLoginProvider: OAuthProviderName | null;
};

const PROVIDER_NAMES: Record<ProviderName, string> = {
  development: "ローカル開発",
  google: "Google",
  discord: "Discord",
};
const OAUTH_PROVIDERS: readonly OAuthProviderName[] = ["google", "discord"];

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

const isProviderName = (value: unknown): value is ProviderName =>
  value === "development" || value === "google" || value === "discord";

const isOAuthProviderName = (value: unknown): value is OAuthProviderName =>
  value === "google" || value === "discord";

const parseSessionResponse = (value: unknown): SessionResponse => {
  if (!isRecord(value) || !("authenticated" in value)) {
    throw new Error("セッション応答の形式が正しくありません。");
  }
  if (value.authenticated === false) return { authenticated: false };
  if (
    value.authenticated !== true ||
    !isRecord(value.user) ||
    typeof value.user.id !== "string" ||
    typeof value.user.displayName !== "string" ||
    (value.user.lastLoginProvider !== null &&
      !isProviderName(value.user.lastLoginProvider)) ||
    !Array.isArray(value.linkedProviders) ||
    !value.linkedProviders.every(isProviderName)
  ) {
    throw new Error("セッション応答の形式が正しくありません。");
  }
  return {
    authenticated: true,
    user: {
      id: value.user.id,
      displayName: value.user.displayName,
      lastLoginProvider: value.user.lastLoginProvider,
    },
    linkedProviders: value.linkedProviders,
  };
};

const parseProviderConfig = (value: unknown): ProviderConfig => {
  if (
    !isRecord(value) ||
    typeof value.enabled !== "boolean" ||
    (value.loginUrl !== null && typeof value.loginUrl !== "string")
  ) {
    throw new Error("ログイン設定の形式が正しくありません。");
  }
  return { enabled: value.enabled, loginUrl: value.loginUrl };
};

const parseAuthenticationConfig = (value: unknown): AuthenticationConfig => {
  if (
    !isRecord(value) ||
    !("google" in value) ||
    !("discord" in value) ||
    !("lastLoginProvider" in value) ||
    (value.lastLoginProvider !== null &&
      !isOAuthProviderName(value.lastLoginProvider))
  ) {
    throw new Error("ログイン設定の形式が正しくありません。");
  }
  return {
    google: parseProviderConfig(value.google),
    discord: parseProviderConfig(value.discord),
    lastLoginProvider: value.lastLoginProvider,
  };
};

const panel = document.querySelector<HTMLDivElement>("#session-panel");
const loginOptions = document.querySelector<HTMLDivElement>("#login-options");
const googleLoginLink =
  document.querySelector<HTMLAnchorElement>("#google-login-link");
const discordLoginLink =
  document.querySelector<HTMLAnchorElement>("#discord-login-link");
const loginForm = document.querySelector<HTMLFormElement>("#dev-login-form");
const logoutButton = document.querySelector<HTMLButtonElement>("#logout-button");
const providerManagement = document.querySelector<HTMLElement>(
  "#provider-management",
);
const providerList = document.querySelector<HTMLUListElement>("#provider-list");
const environmentNote =
  document.querySelector<HTMLParagraphElement>("#environment-note");

if (
  !panel ||
  !loginOptions ||
  !googleLoginLink ||
  !discordLoginLink ||
  !loginForm ||
  !logoutButton ||
  !providerManagement ||
  !providerList ||
  !environmentNote
) {
  throw new Error("Account page elements are missing.");
}

const isLoopback =
  location.hostname === "localhost" ||
  location.hostname === "127.0.0.1" ||
  location.hostname === "[::1]" ||
  location.hostname === "::1";

const showLoginHistory = (
  link: HTMLAnchorElement,
  provider: OAuthProviderName,
  lastLoginProvider: OAuthProviderName | null,
): void => {
  const badge = link.querySelector<HTMLElement>(".login-history-badge");
  if (!badge) throw new Error("Login history badge is missing.");
  badge.hidden = provider !== lastLoginProvider;
};

const renderAnonymous = (config: AuthenticationConfig): void => {
  panel.replaceChildren();
  const label = document.createElement("p");
  label.className = "status-label";
  label.textContent = "ログインしていません";
  panel.append(label);

  logoutButton.hidden = true;
  providerManagement.hidden = true;
  providerList.replaceChildren();
  googleLoginLink.hidden =
    !config.google.enabled || config.google.loginUrl === null;
  discordLoginLink.hidden =
    !config.discord.enabled || config.discord.loginUrl === null;
  if (config.google.loginUrl) googleLoginLink.href = config.google.loginUrl;
  if (config.discord.loginUrl) discordLoginLink.href = config.discord.loginUrl;
  showLoginHistory(
    googleLoginLink,
    "google",
    config.lastLoginProvider,
  );
  showLoginHistory(
    discordLoginLink,
    "discord",
    config.lastLoginProvider,
  );
  loginOptions.hidden = googleLoginLink.hidden && discordLoginLink.hidden;
  loginForm.hidden = !isLoopback;

  const enabledProviderCount = OAUTH_PROVIDERS.filter(
    (provider) => config[provider].enabled,
  ).length;
  if (enabledProviderCount > 0) {
    environmentNote.textContent =
      "ログインしなくても、公開されているツールを利用できます。";
  } else if (isLoopback) {
    environmentNote.textContent =
      "外部サービスのログインは未設定です。ローカル開発用ログインを利用できます。";
  } else {
    environmentNote.textContent = "ログインは現在利用できません。";
  }
};

const createProviderAction = (
  provider: OAuthProviderName,
  isLinked: boolean,
  canUnlink: boolean,
  config: AuthenticationConfig,
): HTMLElement => {
  if (!isLinked) {
    if (!config[provider].enabled) {
      const unavailable = document.createElement("span");
      unavailable.className = "provider-unavailable";
      unavailable.textContent = "現在追加できません";
      return unavailable;
    }
    const form = document.createElement("form");
    form.method = "post";
    form.action = `/auth/${provider}/link`;
    const button = document.createElement("button");
    button.type = "submit";
    button.className = "provider-action";
    button.textContent = "連携する";
    form.append(button);
    return form;
  }

  const button = document.createElement("button");
  button.type = "button";
  button.className = "provider-action provider-unlink";
  button.textContent = "解除する";
  button.disabled = !canUnlink;
  if (!canUnlink) {
    button.title = "ログイン手段を1つ以上残す必要があります。";
  }
  button.addEventListener("click", () => {
    void unlinkProvider(provider, button);
  });
  return button;
};

const renderAuthenticated = (
  session: AuthenticatedSession,
  config: AuthenticationConfig,
): void => {
  panel.replaceChildren();
  const label = document.createElement("p");
  label.className = "status-label";
  label.textContent = "ログイン中";
  const name = document.createElement("p");
  name.className = "display-name";
  name.textContent = session.user.displayName;
  panel.append(label, name);

  loginOptions.hidden = true;
  googleLoginLink.hidden = true;
  discordLoginLink.hidden = true;
  loginForm.hidden = true;
  logoutButton.hidden = false;
  providerManagement.hidden = false;
  providerList.replaceChildren();

  const visibleProviders: ProviderName[] = [
    ...OAUTH_PROVIDERS,
    ...(session.linkedProviders.includes("development")
      ? (["development"] as const)
      : []),
  ];
  for (const provider of visibleProviders) {
    const item = document.createElement("li");
    item.className = "provider-item";
    const details = document.createElement("div");
    details.className = "provider-details";
    const heading = document.createElement("div");
    heading.className = "provider-heading";
    const nameLabel = document.createElement("span");
    nameLabel.className = "provider-name";
    nameLabel.textContent = PROVIDER_NAMES[provider];
    heading.append(nameLabel);
    const status = document.createElement("span");
    status.className = "provider-status";
    const isLinked = session.linkedProviders.includes(provider);
    status.textContent = isLinked ? "連携済み" : "未連携";
    details.append(heading, status);
    item.append(details);
    if (provider !== "development") {
      item.append(
        createProviderAction(
          provider,
          isLinked,
          session.linkedProviders.length > 1,
          config,
        ),
      );
    }
    providerList.append(item);
  }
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
  loginOptions.hidden = true;
  googleLoginLink.hidden = true;
  discordLoginLink.hidden = true;
  loginForm.hidden = true;
  logoutButton.hidden = true;
  providerManagement.hidden = true;
  environmentNote.textContent = "時間をおいて再読み込みしてください。";
};

const readAccountState = async (): Promise<{
  session: SessionResponse;
  config: AuthenticationConfig;
}> => {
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
  return { session, config };
};

const renderAccountState = async (): Promise<void> => {
  const { session, config } = await readAccountState();
  if (session.authenticated) renderAuthenticated(session, config);
  else renderAnonymous(config);
};

const unlinkProvider = async (
  provider: OAuthProviderName,
  button: HTMLButtonElement,
): Promise<void> => {
  button.disabled = true;
  try {
    const response = await fetch(`/auth/${provider}/unlink`, {
      method: "POST",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    if (!response.ok) {
      throw new Error(
        response.status === 409
          ? "ログイン手段を1つ以上残してください。"
          : "連携を解除できませんでした。",
      );
    }
    await renderAccountState();
    environmentNote.textContent = "連携を解除しました。";
  } catch (error: unknown) {
    renderError(error);
  } finally {
    button.disabled = false;
  }
};

const loadSession = async (): Promise<void> => {
  await renderAccountState();
  const notice = new URLSearchParams(location.search).get("account_notice");
  if (notice === "linked") {
    environmentNote.textContent = "サービスを連携しました。";
  } else if (notice === "link-failed") {
    environmentNote.textContent =
      "サービスを連携できませんでした。登録状況を確認してください。";
  } else if (notice === "login-failed") {
    environmentNote.textContent =
      "ログインを完了できませんでした。もう一度お試しください。";
  }
  if (notice) history.replaceState(null, "", location.pathname);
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
      await renderAccountState();
    } catch (error: unknown) {
      renderError(error);
    } finally {
      logoutButton.disabled = false;
    }
  })();
});

void loadSession().catch(renderError);
