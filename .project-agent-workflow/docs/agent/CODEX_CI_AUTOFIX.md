# Codex CI Autofix

**Codex CI Autofix** は、PR の通常 CI が失敗したときに Codex GitHub Action で最小修正を試す GitHub Actions ワークフローです。

この仕組みは同一リポジトリ内の PR ブランチだけを対象にします。

fork PR では Codex を起動せず、`OPENAI_API_KEY` を PR コードへ渡しません。

## Why This Exists

`@codex fix the CI failures` は単発の Codex タスクとして動くため、CI が再実行されてまだ失敗した場合に自動で次の修正を試しません。

このリポジトリの `codex-ci-autofix.yml` は、`CI` workflow の失敗を `workflow_run` で受け取り、確認用の patch artifact だけを生成します。

生成した artifact は workflow 自身では repository や pull request を変更しません。

## Workflow Interaction

`.github/workflows/project-agent-workflow.yml` は通常の検証 workflow です。

`pull_request`、`push`、`workflow_dispatch` で実行されます。

`.github/workflows/codex-ci-autofix.yml` は `CI` workflow の完了を監視します。

`CI` が PR イベントで失敗し、PR ブランチが同一リポジトリにある場合だけ Codex を起動します。

`prepare` は PR の checkout 前に、取得した PR 番号と repository、run の ID・repository・head repository・関連 PR を照合します。run が `CI` の `pull_request` 実行で、`completed`・`failure` であることも確認します。情報の欠落、不一致、取得失敗がある場合は修正生成へ進みません。

Codex は `.github/codex/prompts/ci-autofix.md` の指示を受け取り、`gh run view "$FAILED_RUN_ID" --log-failed` で失敗ログを確認します。

Codex はファイルを編集できますが、commit、push、merge はしません。

`generate-fix` job は差分を patch artifact にします。

PR が `.github/codex/prompts/ci-autofix.md` を変更している場合、`generate-fix` job は Codex の実行前に停止します。

Codex に渡す prompt は、PR の作業ツリーではなく、取得済み base branch から読み出します。

workflow は dependency installer の前後で checkout の状態を確認し、tracked、staged、または無視されていない untracked path が変わった場合は Codex の実行前に停止します。

workflow に branch、issue、pull request の write permission を持つ job はありません。

すべての実行は patch-only の artifact 出力です。

Copier の既定値は `disabled` です。

`patch_only` または `direct_push` を生成時に明示的に選択した場合だけ、`.github/workflows/codex-ci-autofix.yml` を生成します。

`direct_push` は Copier update 互換性のために保存されますが、生成される workflow の動作は `patch_only` と同じです。

## Required Secrets

`OPENAI_API_KEY` を GitHub repository secret に登録してください。

Codex GitHub Action はこの secret を使って Codex CLI を実行します。

`GITHUB_TOKEN` は GitHub Actions が発行する標準 token を使います。

workflow の job は repository の読み取りに必要な permission だけを持ち、branch、issue、pull request への write permission を持ちません。

## Enable Or Disable

有効化するには `ci_autofix_mode` を `patch_only` または `direct_push` に変更し、Copier update で `.github/workflows/codex-ci-autofix.yml` を生成します。

無効化するには `ci_autofix_mode` を `disabled` に変更して Copier update を実行します。

`workflow_dispatch` では `pr_number` と任意の `failed_run_id` だけを指定し、実行モードは選択しません。

自動実行の有無を変更する場合は、Copier の `ci_autofix_mode` 回答を更新します。

## Fork PR Restriction

fork PR では、外部 contributor が変更したコードが workflow 上で実行される可能性があります。

その状況で write token や `OPENAI_API_KEY` を渡すと、secret の露出や不正な repository 書き込みにつながります。

このため、workflow は `head_repository.full_name` または PR の `head.repo.full_name` が現在の repository と一致しない場合に停止します。

## Manual Run

GitHub Actions の `Codex CI Autofix` から `Run workflow` を選びます。

`pr_number` に同一リポジトリ PR の番号を指定します。

手動値は [workflow event の入力](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)から読みます。`github-script` action の独自入力や、未宣言の `INPUT_*` 環境変数への受渡しには依存しません。

`failed_run_id` を明示した場合、同じ repository の run を取得し、指定 ID と返却 ID、対象 PR との関連を確認します。同じ PR の古い commit で失敗した run も選べます。

明示 ID と自動実行では、失敗後に PR が進んでいても、その run を理由に除外しません。修正対象の checkout は、PR を取得した時点の HEAD であり、失敗 run の古い SHA ではありません。

`failed_run_id` を省略した場合だけ、先頭 30 件の取得結果から、対象 PR に関連し、取得時の PR HEAD と一致する失敗 `CI` run を探します。同じ branch・SHA の別 PR の run は使いません。見つからなければ停止し、全履歴に候補がないとは判定しません。

workflow は patch artifact を生成し、branch や pull request を変更しません。

## Review Patch Artifact

生成された patch artifact をダウンロードし、適用前に diff を確認してください。

テストを弱める変更、失敗テストの削除、secret や deployment 設定の変更が入っている場合は採用しないでください。


## Revert

仕組み全体を戻すには、`.github/workflows/codex-ci-autofix.yml`、`.github/codex/prompts/ci-autofix.md`、この文書、`AGENTS.md` の CI autofix section を削除します。

通常 CI から `workflow_dispatch` を外したい場合は、`.github/workflows/project-agent-workflow.yml` の該当 trigger も戻します。
