# 番号付き plan から Issue + PR + 完了記録への移行

- Issue: [#4](https://github.com/rectaris/curiretas-account/issues/4)
- プルリクエスト: [#6](https://github.com/rectaris/curiretas-account/pull/6), [#7](https://github.com/rectaris/curiretas-account/pull/7)
- 完了日: 2026-12-11
- 結果: 完了
- 記録の種別: 通常

## 決めたこと

- 未完了の plan は0件だったため、テーマ単位の Issue への変換は行わなかった。
  棚卸しの実測（次の「変更の概要」）に基づく判断で、変換対象が存在しないことを確認したうえで決めた。
- ルート `AGENTS.md` に残っていた移行前の追跡行（`docs/plan/plan.md` で作業を追跡する旨）を、現行テンプレートの文言へ差し替えた。
  理由は、ルート `AGENTS.md` は Copier の `_skip_if_exists` 対象でプロジェクト側が所有するファイルのため、テンプレート取り込みでは自動では直らず、移行手順書の手順1「プロジェクト側の指示と矛盾させない」に当てはまるため。
- テンプレート側の段階D（plan 作成・実行部品の削除）を、このリポジトリでは受け入れ可能と判断した。
  理由は、未完了 plan が無く、新規の番号付き plan の作成を止め、開発記録を Issue + PR + 完了記録へ移したため。

## 変更の概要

- プルリクエスト #6 で temp_project v1.6.0 を取り込んだ。このリポジトリは生成時の版（v1.2.1）がテンプレートの対応更新範囲（v1.4.0 以降）の外だったため、通常の更新ではなく、一度きりの採用操作（`copier recopy`）で取り込んだ。あわせて、記録されていたテンプレートの取得元をローカルの相対パスから GitHub の URL へ変更した（Issue #4 での承認済みの判断）。Issue テンプレート、PR テンプレート、PR 本文チェック、`docs/work-log/` の置き場所と仕様、移行手順書が入った。
- plan の棚卸しを行った。`docs/plan/active/` と `docs/plan/backlog/` に plan ファイルは無く（使い方の README のみ）、`docs/plan/plan.md` は「No active development items.」、番号付き plan 001〜011 は全て `docs/plan/checked/` で完了済みだった。
- このプルリクエストで、ルート `AGENTS.md` の記録ルールを現行化し、最初の完了記録として本記録を追加した。

## 検証結果

- 行った検証（コマンド）:
  - `npm run verify`（型チェック `wrangler types --check` + `tsc`、lint `eslint`、テスト `vitest run`、ローカル DB マイグレーション `db:migrate:local`、ビルド `vite build` + `wrangler deploy --dry-run`）
  - `git diff --check`
  - plan 棚卸し（`docs/plan/active/`、`docs/plan/backlog/`、`docs/plan/plan.md`、`docs/plan/replanned.md`、`docs/plan/shelved/`、`docs/plan/checked.md` の実測確認）
- 結果:
  - `npm run verify` は合格した。テストは43件全て合格し、型チェック、lint、ローカル DB マイグレーション、ビルドも成功した。
  - `git diff --check` は合格した。
  - 未完了 plan は0件で、変換対象が無いことを確認した。
- CI: プルリクエスト #6 の CI は全て合格した。このプルリクエストの CI はプルリクエスト上で実行される。
- 行っていない検証と、その理由: なし。変更は文書のみで、製品コードの検証は `npm run verify` で行った。

## 影響と、問題が起きたときに戻す方法

- 影響を受ける範囲: 開発記録の運用だけ。製品コード、設定、検証の挙動は変わらない。
- 戻す方法: このプルリクエストを revert すると、`AGENTS.md` の文言と本記録が戻る。移行そのものを取りやめる場合は、移行手順書の記載どおりテンプレート取り込みを revert する。

## 残件

なし。
テンプレート側の段階Dの実施はテンプレート側の作業で、配布先全件の移行がそろった後に行われる。このリポジトリ側で残っている作業はない。
