# Curiretas Account

Curiretasの公開サービスで共有するアカウントとログインセッションを管理するプロジェクトです。

現在は、Googleログイン、Discordログイン、複数のログインサービスを追加・解除する画面と、`accounts.curiretas.com`から`curiretas.com/gakumastool/`へログイン状態を安全に引き渡す基盤まで実装しています。
Googleログインは公開環境で有効ですが、Google CloudがTesting状態の間は登録済みテストユーザーだけが利用できます。

Discordログインも公開環境で有効です。
認可画面までの自動検証は完了しており、Discordの実アカウントを使用する認可とログイン後の画面は管理者による確認待ちです。

## 現在の範囲

- Cloudflare WorkerによるセッションAPI
- D1によるユーザー、外部ID、セッションの保存
- 推測困難なセッショントークンとハッシュ保存
- HttpOnly Cookieによるセッション維持
- ループバック環境だけで利用できる開発用ログイン
- Google OpenID Connectの認可コードフロー
- Discord OAuth 2.0の認可コードフロー
- 1サービスにつき1件の外部IDを追加・解除するアカウント画面
- 最後にログインで使用したサービスの「前回ログイン」表示
- ホストごとに分離した30日間のログインセッション
- 同じログインから作られたアカウント画面とツールの連動ログアウト
- 1回だけ利用できるコードによるツール側へのログイン引き渡し
- ログイン状態を確認する日本語画面

パスワード、メール認証、Discordのサーバーやロールとの連携、権限、投稿承認、アプリデータ同期はまだ含みません。
公開中のツールはログインせずに利用できます。

## ローカル開発

Node.js 24とnpmを使用します。

```sh
npm install
npm run db:migrate:local
npm run dev
```

`http://localhost:8787/`を開くと、ローカル開発用アカウントでログインできます。

開発用ログインは`ENVIRONMENT=development`かつループバックホストの場合だけ有効です。

Googleログインをローカルで試す場合は、Google CloudにWebアプリケーション用OAuthクライアントを登録し、リダイレクトURIを実際のローカルURLに合わせます。Client SecretはGit管理外の`.dev.vars`に保存し、リポジトリへ記載しません。

Discordログインをローカルで試す場合は、[Discord Developer Portal](https://discord.com/developers/applications)でApplicationを作成し、OAuth2 Redirectsへ`http://localhost:8787/auth/discord/callback`を登録します。

`wrangler.dev.jsonc`の`DISCORD_CLIENT_ID`と`DISCORD_LOGIN_ENABLED`を設定し、Client SecretはGit管理外の`.dev.vars`へ次の名前で保存します。

```text
DISCORD_CLIENT_SECRET=取得したClient Secret
```

Discordには`identify`だけを要求し、メールアドレス、サーバー一覧、外部サービス一覧、Bot権限は要求しません。

## 本番URL

- アカウント画面：`https://accounts.curiretas.com/`
- Googleコールバック：`https://accounts.curiretas.com/auth/google/callback`
- Discordコールバック：`https://accounts.curiretas.com/auth/discord/callback`
- ツール側認証API：`https://curiretas.com/auth/*`

これらのURLにはCloudflare Workerをデプロイしています。
Google CloudがTesting状態の間は、登録済みテストユーザーで動作確認します。

Discord ApplicationのOAuth2 Redirectsには本番コールバックを登録し、Client IDは`wrangler.jsonc`へ設定します。

Client Secretは、値をコマンド引数やチャットへ記載せず、次のコマンドの対話入力でCloudflareへ登録します。

```sh
npx wrangler secret put DISCORD_CLIENT_SECRET
```

このコマンドはWorkerの新しいバージョンを直ちにデプロイするため、Client Secretを再発行または差し替える場合は実行時期を確認してから使用します。

Discordログインを初めて有効にする場合は、資格情報を登録した後に`DISCORD_LOGIN_ENABLED`を`true`へ変更し、本番D1マイグレーション、検証、デプロイ、実ブラウザ確認を順に行います。

## 今後の無料ログイン候補

[LINE Login](https://developers.line.biz/en/docs/line-login/overview/)は公式に無料と明記され、OAuth 2.0とOpenID Connectを利用できるため、次の追加候補に適しています。

GitHub、Twitch、Steamも技術上は連携できますが、今回確認した公式ページには利用料金が常に発生しないという明記がありませんでした。
無料であることを実装時に公式条件で確認できるまでは、追加対象に含めません。

Sign in with AppleはApple Developer Programの年会費が必要になるため、無料連携という今回の条件から除外します。

## 検証

```sh
npm run verify
python3 scripts/security-static-check.py
python3 scripts/lint-plan-docs.py
```

`npm run verify`は型生成、型検査、lint、Workersランタイムテスト、ローカルD1マイグレーション、Viteビルド、Wrangler dry-runを実行します。

## 秘密情報

OAuth Client Secretや本番資格情報はリポジトリへ保存しません。

ローカル秘密情報にはGit管理外の`.dev.vars`を使用します。
本番秘密情報はCloudflareのsecret storeからWorkerへ渡します。

Curiretasからログアウトすると、同じログインから作られたアカウント画面とツールのセッションを失効させます。
別端末や別のログイン操作から作られたセッションと、GoogleまたはDiscord自体のログイン状態は変更しません。

## エージェントワークフロー

このリポジトリは`project-agent-workflow`の`v1.1.2`を採用しています。

実装前に`AGENTS.md`、`.project-agent-workflow/AGENTS.md`、`.project-agent-workflow/docs/agent/spec-index.yaml`、`docs/agent/PROJECT_POLICY.md`を確認します。

重要な作業は`docs/plan/`で追跡します。

`.copier-answers.yml`は、将来`../temp_project`から`copier update`するためにGit管理します。
