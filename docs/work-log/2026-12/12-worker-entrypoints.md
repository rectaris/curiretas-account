# Worker の入口ごとに、条件と結果と外部への働きかけを表にし、テストとそろえた

- Issue: #12（https://github.com/rectaris/curiretas-account/issues/12）
- プルリクエスト: #16（https://github.com/rectaris/curiretas-account/pull/16）
- 完了日: 2026-12-20
- 結果: 完了
- 記録の種別: 通常

## 決めたこと

- 入口はパスパターン単位で数え、HTTP 16行（W01〜W16）と、Service Binding の RPC 1行（R01、別表）にした（2026-12-20、ユーザーの設計許可時の決定。RPC を入口に含めること、認証入口へのテスト追加も範囲内とすること、PR での両方向照合で「気づける形」を満たすことを含む）。
- 表は新しい文書 `docs/worker-entrypoints.md` に置き、認証の境界文書からは参照だけにした。設計文書は `~/workspace/dev/work/repo-delegation/issue-account-12/DESIGN.md`。
- テストの追加は、行に対応するテストが無かった4行（W04、W06、W15、W16）だけにした。分岐単位への拡大はしない。
- W15 のテストは `tests/session.test.ts` に置いた（未知パスの性質がセッション側の基本動作に近いため）。G3 の置き場所は設計で実装段階の判断とされていた。

## 変更の概要

- `docs/worker-entrypoints.md` を新規作成し、HTTP 16行・共通事項・RPC 別表と、入口を変える PR での両方向照合の手順を書いた。
- `docs/agent/PROJECT_AUTHENTICATION.md` に、入口の表への参照を1か所足した。
- `tests/oauth-flow.test.ts` に W04（Google ログイン開始の正確なパス）と W06（Google 連携開始の正確なパス）のテストを足した。
- `tests/session.test.ts` に W15（未知の `/auth/` パスの404）と W16（ASSETS への受け渡し）のテストを足した。
- 表の全行について、`routeRequest` の分岐と処理関数の場所を根拠に照合した（W01 handleDevelopmentLogin、W02 handleAuthenticationConfig、W03〜W11 handleProviderAuthorization / handleProviderCallback / handleProviderUnlink と parseProviderRoute、W12 handleLoginCompletion、W13 handleSession、W14 handleLogout、W15 `/auth/` への404分岐、W16 ASSETS への受け渡し、R01 index.ts の再エクスポート）。

## 検証結果

- 行った検証（コマンド）: `npx vitest run tests/oauth-flow.test.ts tests/session.test.ts`（対象テスト）、`npm run verify`（型チェック・lint・全テスト・ローカル D1 への移行・ビルドとデプロイの dry-run）、`git diff --check`
- 結果: 対象テスト22件合格（追加した4件を含む）。`npm run verify` 合格（全テスト47件合格を含む）。`git diff --check` は問題なし。
- 確認した版: 土台 main の先頭 `37964dad75b5e49c926eb1ee8b4f44074e7eab82` に、このプルリクエストの変更を重ねた版
- CI: プルリクエスト #16 のチェックで確認する（この記録の作成時点では実行待ち）
- 行っていない検証と、その理由: 本番で ASSETS が同じ経路を通ることの確認は、この Issue の範囲外のため行っていない。W16 のテストで確かめられるのは、テスト環境での資産の応答とセキュリティヘッダーまでである。なお対象テストを資産ビルドなしで直接実行すると W16 が404で不合格になるが、これは資産が作られていないためであり、`npm run build:web` の後と `npm run verify`（pretest で資産が作られる）では合格する。

## 影響と、問題が起きたときに戻す方法

- 影響を受ける範囲: 文書とテストだけ。Worker の動き、ログイン方式、設定は変わらない。
- 戻す方法: このプルリクエストを revert する。

## 残件

なし
