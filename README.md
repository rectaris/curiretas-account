# Curiretas Account

Curiretasの公開サービスで共有するアカウントとログインセッションを管理するプロジェクトです。

現在は、Googleログインと、`accounts.curiretas.com`から
`curiretas.com/gakumastool/`へログイン状態を安全に引き渡す基盤まで実装しています。
Googleログインは公開環境で有効ですが、Google CloudがTesting状態の間は登録済みテストユーザーだけが利用できます。

## 現在の範囲

- Cloudflare WorkerによるセッションAPI
- D1によるユーザー、外部ID、セッションの保存
- 推測困難なセッショントークンとハッシュ保存
- HttpOnly Cookieによるセッション維持
- ループバック環境だけで利用できる開発用ログイン
- Google OpenID Connectの認可コードフロー
- ホストごとに分離した30日間のログインセッション
- 1回だけ利用できるコードによるツール側へのログイン引き渡し
- ログイン状態を確認する日本語画面

パスワード、メール認証、Discord連携、権限、投稿承認、アプリデータ同期はまだ含みません。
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

## 本番URL

- アカウント画面：`https://accounts.curiretas.com/`
- Googleコールバック：`https://accounts.curiretas.com/auth/google/callback`
- ツール側認証API：`https://curiretas.com/auth/*`

これらのURLにはCloudflare Workerをデプロイしています。
Google CloudがTesting状態の間は、登録済みテストユーザーで動作確認します。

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

## エージェントワークフロー

このリポジトリは`project-agent-workflow`の`v0.5.0`から初期化されています。

実装前に`AGENTS.md`と`docs/agent/spec-index.yaml`を確認し、重要な作業は`docs/plan/`で追跡します。

`.copier-answers.yml`は、将来`../temp_project`から`copier update`するためにGit管理します。
