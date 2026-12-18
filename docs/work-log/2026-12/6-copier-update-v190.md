# temp_project v1.9.0 の取り込み（テンプレート統一の段階3）

- Issue: [#5](https://github.com/rectaris/curiretas-account/issues/5)
- プルリクエスト: [#11](https://github.com/rectaris/curiretas-account/pull/11)
- 完了日: 2026-12-18
- 結果: 完了
- 記録の種別: 通常

## 決めたこと

- 取り込みは通常の copier update で行い、手作業の移行はしない。
  理由は、リリース前の配布先ベースライン検証でこのリポジトリが verified だったため。
  出典: リリース作業の指示（作成元チャット 74f1c7aa-b800-4560-89ab-aa8d93f4ce93）と、リリース記録 `~/workspace/dev/work/release-v190/STATE.md` の段階3の検証結果。
- 索引（`docs/work-log/index.md`）はこのプルリクエストでは編集しない。
  理由は、索引は生成物で、通常のプルリクエストでは行を編集しない作法のため。
  出典: テンプレートの `.project-agent-workflow/docs/agent/SPEC_WORK_LOG.md`。
- 前回（v1.8.0）に行った `docs/work-log/TEMPLATE.md` の手作業でのそろえ直しは、今回は行わない。
  理由は、v1.9.0 のテンプレート側でこのひな形に変更が無いため（v1.8.0 から v1.9.0 の差分に含まれていないことを実物で確認した）。

## 変更の概要

- `update-from-copier.sh --defaults --vcs-ref v1.9.0` で通常の copier update を実行し、`.copier-answers.yml` の `_commit` が v1.8.0 から v1.9.0 へ変わった。
- 管理対象ファイル8件が v1.9.0 の形になった（仕様書1件と `AGENTS.md`、スクリプト6件。うち `repair_validation.py` は削除）。
  変更はすべて `.project-agent-workflow/` 配下で、製品コードとプロジェクト所有ファイルには触れていない。
- v1.9.0 の配布先向けの注意2点（LEGACY 形式の計画検証の受理終了、修復の検証と separate repair 操作の廃止）について、このプロジェクトには LEGACY 形式の計画も修復の検証の運用も無いため、対応は不要である。

## 検証結果

- 行った検証（コマンド）:
  - `.project-agent-workflow/scripts/update-from-copier.sh --defaults --vcs-ref v1.9.0`（更新前後の `validate-copier-update.py` ゲートを含む）
  - `python3 .project-agent-workflow/scripts/validate-changes.py --all`
  - `npm run verify`（事前に `npm ci` で依存をそろえた）
  - `git diff --check`、`*.rej` ファイルと競合マーカーの探索
- 結果:
  - copier update は競合なしで完了し、更新前後の検証ゲートはどちらも合格した。
  - `validate-changes.py --all` は合格した（Ruff を PATH へ追加した環境で実行）。
  - `npm run verify` は合格した。
  - 変更ファイルの一覧は、テンプレートの v1.8.0 から v1.9.0 の差分（管理対象分）と一致した。
- 確認した版: 取り込み前の account main `52ce6b3`、テンプレート v1.9.0（タグ対象 `80b1843eee6d3878dbae0ee1538d1c503bc4a50d`）。
- CI: このプルリクエスト上で確認する。
- 行っていない検証と、その理由: なし。

## 影響と、問題が起きたときに戻す方法

- 影響を受ける範囲: テンプレート管理の開発ワークフロー（仕様書と検証スクリプト）だけ。製品コード、設定、公開物の挙動は変わらない。
- 戻す方法: このプルリクエストを revert すると、取り込み前の v1.8.0 の状態へ戻る。

## 残件

- Issue #5 の受け入れ条件のチェックとクローズは、このプルリクエストのマージ後に行う。
