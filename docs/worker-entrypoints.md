# Worker の入口ごとの表

この文書は、`src/worker/index.ts` の `routeRequest` と、公開している RPC が置いている前提の一覧です。
入口ごとに、入力の条件、返す結果、呼ぶ外部のサービス、書き換えるデータを書きます。
認証の不変条件は `docs/agent/PROJECT_AUTHENTICATION.md` が決めます。
この表は、その入口ごとの内訳です。

- 確認した版: `37964dad75b5e49c926eb1ee8b4f44074e7eab82`
- 入口を足す、変える、消す場合は、実装より先にこの表を直します（Issue #12 の見直し条件）。
- 表と実物の食い違いが見つかった場合は、表ではなく実物の動きを先に確かめます。

## 数え方

- パスパターンごとに1行とし、メソッドは列に書きます。
- ログイン相手（Google / Discord）ごとにパスが分かれるものは、行を分けます。
  処理関数が同じでも、片方のパスだけテストがある状態では、もう片方のパスの配線が壊れても気づけないためです。
- Google ログイン開始の別名パス `/auth/login` も、利用側が実際に使うパスなので1行にします。
- 未知パスへの404と、ASSETS への受け渡しも、Worker が受けた要求への結果であるため行にします。
- `/auth`（末尾スラッシュなし）は `/auth/` で始まらないため、W15 ではなく W16 に落ちます。

## HTTP の入口

振り分けは `routeRequest`、相手ごとのパスの解釈は `parseProviderRoute`（正規表現 `/^\/auth\/(google|discord)\/(login|link|unlink|callback)$/`）です。

| ID | 入口 | 入力の条件 | 返す結果 | 外部への働きかけ | 書き換えるデータ | 対応するテスト |
| --- | --- | --- | --- | --- | --- | --- |
| W01 | POST `/auth/dev/login`（開発用ログイン、`handleDevelopmentLogin`） | 環境が development かつホストがループバックでなければ404。POST でなければ405。Origin が同一オリジンでなければ403 | 成功: 303 で同じオリジンの `/` へ転送、accounts 用セッション Cookie を付ける | 外部の呼び出しなし | D1 に書き込む: users へ開発用利用者を入れる（競合時は更新）、external_identities へ development の行を入れる、sessions へ accounts 用セッションを入れる | `tests/session.test.ts`: ログイン成功とセッション作成、同一オリジンでない要求の403、ループバックでない場合の404 |
| W02 | GET `/auth/config`（`handleAuthenticationConfig`） | GET でなければ405。その他の条件なし（未ログインでもよい） | 200 JSON: 相手ごとに `{enabled, loginUrl}`（loginUrl は有効な相手だけ。ツール側オリジンの `/auth/login` または `/auth/<相手>/login` に `return_to=/gakumastool/` を付けたもの）と `lastLoginProvider`（前回ログイン Cookie の値が google / discord で、その相手が有効なときだけ。それ以外は null） | 外部の呼び出しなし。Cookie を読むだけ | なし | `tests/oauth-flow.test.ts`: 両相手が無効なときの応答、前回ログイン Cookie の不正値と無効な相手を無視すること、ログイン後の前回ログインの値 |
| W03 | GET `/auth/login`（Google ログイン開始の別名。処理は W04 と同じ `handleProviderAuthorization`） | W04 と同じ | W04 と同じ（302 で Google の認可 URL へ転送） | W04 と同じ | W04 と同じ | `tests/oauth-flow.test.ts`: ログイン開始からコールバック、引き渡し、セッション確認、ログアウトまでの通し、戻り先の拒否、期限切れ試行の拒否、無効設定時の503 |
| W04 | GET `/auth/google/login` | GET でなければ405。Google が無効（有効フラグ、クライアント ID、秘密情報のいずれかが欠ける）なら503。オリジンがアカウント側かツール側でなければ404。`return_to` は省略時 `/gakumastool/`、`/gakumastool/` 配下で512文字以内、ハッシュなし、整形で変わらない形でなければ400 | 302 で Google の認可 URL へ転送 | Google の認可 URL を組み立てる（この時点ではネットワーク呼び出しなし。PKCE の challenge 計算を含む） | D1: 期限切れの oauth_login_attempts と login_handoffs を消す。oauth_login_attempts へ試行を入れる（state のハッシュ、相手 google、目的 login、利用者なし、code_verifier、nonce、戻り先、有効期限10分） | `tests/oauth-flow.test.ts`: 「starts Google login through the exact provider login path (W04)」 |
| W05 | GET `/auth/discord/login` | W04 と同じ条件で、相手が Discord（認可 URL の組み立てでは code_verifier と nonce はなし） | 302 で Discord の認可 URL へ転送 | Discord の認可 URL を組み立てる（ネットワーク呼び出しなし） | D1: W04 と同じ形で試行を入れる（相手 discord、code_verifier と nonce は空） | `tests/oauth-flow.test.ts`: Discord ログインと前回ログインの記録 |
| W06 | POST `/auth/google/link`（処理は W07 と同じ） | POST でなければ405。Google が無効なら503。オリジンがアカウント側でなければ404。同一オリジンでなければ403。有効な accounts 用セッションの利用者がいなければ401 | 303 で Google の認可 URL へ転送 | Google の認可 URL を組み立てる | D1: 期限切れの試行と引き渡しを消す。oauth_login_attempts へ目的 link、利用者 ID あり、戻り先なしで試行を入れる | `tests/oauth-flow.test.ts`: 「starts Google linking through the exact provider link path (W06)」 |
| W07 | POST `/auth/discord/link` | W06 と同じ条件で、相手が Discord | 303 で Discord の認可 URL へ転送 | Discord の認可 URL を組み立てる | D1: W06 と同じ形で試行を入れる（相手 discord） | `tests/oauth-flow.test.ts`: 同一オリジンでない連携の403、連携の成功、2件目の連携先が使われている場合の失敗 |
| W08 | POST `/auth/google/unlink`（`handleProviderUnlink`） | POST でなければ405。オリジンがアカウント側でなければ404。同一オリジンでなければ403。セッションの利用者がいなければ401 | 成功: 200 JSON `{unlinked:true}`。最後の1件の連携なら409 JSON。未連携なら404 JSON | 外部の呼び出しなし | D1: external_identities の該当行を消す（連携が2件以上あるときだけ）。その相手が前回ログインだった場合は users の last_login_provider を空にする | `tests/oauth-flow.test.ts`: Google の解除成功と、前回ログインが空になること |
| W09 | POST `/auth/discord/unlink` | W08 と同じ条件で、相手が Discord | W08 と同じ（成功200、最後の1件は409、未連携は404） | 外部の呼び出しなし | D1: W08 と同じ形で消す | `tests/oauth-flow.test.ts`: 最後の1件を解除しようとして409。解除成功（200）の分岐そのものには直接のテストは無い（行単位の対応としてはありと数える） |
| W10 | GET `/auth/google/callback`（`handleProviderCallback`） | GET でなければ405。Google が無効なら404。要求のオリジンとパスが設定済みのコールバック URI と一致しなければ404。`state` が単一で空でなく512文字以内でなければ、失敗の転送。試行が無い、消費済み、期限切れ、相手が違う場合は失敗の転送 | ログイン目的の成功: 303 でツール側 `/auth/complete?code=…` へ転送、accounts 用セッション Cookie と前回ログイン Cookie（google）を付ける。連携目的の成功: 303 でアカウント側 `/?account_notice=linked` へ転送。失敗: 303 でアカウント側 `/?account_notice=login-failed`（連携目的は `link-failed`）へ転送 | Google とコード交換する: token endpoint（`https://oauth2.googleapis.com/token`）と JWKS（`https://www.googleapis.com/oauth2/v3/certs`）へのネットワーク呼び出し（oauth4webapi 経由、ID トークンの検証を含む） | D1: 試行を消費済みにする。ログイン成功時: users と external_identities を作るか更新し（既存利用者は last_login_provider を更新）、sessions へ accounts 用セッションと login_handoffs へ引き渡しコードを入れる（同じセッショングループ）。連携成功時: external_identities へ行を入れる。連携時に今のセッションの利用者が試行の利用者と違う場合は書き込まず失敗の転送 | `tests/oauth-flow.test.ts`: ログインの通し、再送の拒否、期限切れ試行では相手を呼ばないこと。相手そのものの単体確認（PKCE とスコープ） |
| W11 | GET `/auth/discord/callback` | W10 と同じ条件で、相手が Discord | W10 と同じ（前回ログイン Cookie は discord。連携成功・失敗の転送も同じ） | Discord とコード交換する: token endpoint（`https://discord.com/api/oauth2/token`）へ POST し、access token で `/api/v10/users/@me` を GET する | D1: W10 と同じ | `tests/oauth-flow.test.ts`: Discord ログイン、Discord 連携。`tests/discord-oauth.test.ts`: 認可要求とコード交換の単体確認 |
| W12 | GET `/auth/complete`（`handleLoginCompletion`） | GET でなければ405。オリジンがツール側でなければ404。`code` が単一でなければ400。引き渡しが無い、消費済み、期限切れなら400 | 成功: 303 で引き渡しに記録された戻り先（ツール側オリジン上）へ転送、gakumastool 用セッション Cookie を付ける | 外部の呼び出しなし | D1: login_handoffs を消費済みにする。sessions へ gakumastool 用セッションを入れる（セッショングループは引き渡しのものを引き継ぎ、無い場合は新規に作る） | `tests/oauth-flow.test.ts`: ログインの通しでの成功と再送の400、旧形式の引き渡しでの成功 |
| W13 | GET `/auth/session`（`handleSession`） | GET でなければ405。オリジンがツール側なら audience は gakumastool、アカウント側なら accounts、どちらでもなければ404 | Cookie が無い: 200 JSON `{authenticated:false}`。トークンはあるが有効なセッションが無い（期限切れ、失効済み、利用者が無効、audience が違う）: 200 JSON `{authenticated:false}` と期限切れ Cookie。有効: 200 JSON `{authenticated:true, user:{id, displayName, lastLoginProvider}, linkedProviders:[…]}` | 外部の呼び出しなし | なし（D1 の sessions、users、external_identities を読むだけ） | `tests/session.test.ts`: 未ログイン、有効なセッション。`tests/oauth-flow.test.ts`: 両 audience、有効でない audience の組み合わせ、失効後の確認 |
| W14 | POST `/auth/logout`（`handleLogout`） | POST でなければ405。同一オリジンでなければ403。audience が決まらなければ404（条件の評価はこの順） | 200 JSON `{loggedOut:true}` と、その audience の期限切れ Cookie。トークンが無い場合も同じ応答 | 外部の呼び出しなし（相手側サービスのセッションは終わらせない） | D1: トークンがある場合だけ、同じ利用者と同じセッショングループの未失効セッションに revoked_at を書く。グループが無い旧形式のセッションは、そのセッションだけを失効させる | `tests/session.test.ts`: 同一オリジンでのログアウトと失効。`tests/oauth-flow.test.ts`: 同一オリジンでないログアウトの403、連動ログアウト、旧形式データの互換 |
| W15 | `/auth/` で始まるが W01〜W14 のどれにも当たらないパス（例: `/auth/github/login`、`/auth/google/unknown`、末尾スラッシュ付きの `/auth/login/`） | 条件なし（メソッドも問わない） | 404 text `Not Found`（no-store、セキュリティヘッダー付き） | 外部の呼び出しなし | なし | `tests/session.test.ts`: 「returns 404 for unknown paths below /auth/ (W15)」 |
| W16 | `/auth/` で始まらないパス全て（アカウント画面の表示など） | 条件なし | ASSETS の応答にセキュリティヘッダーを付けて返す（`withSecurityHeaders`）。資産の解決と見つからない場合の扱いは ASSETS バインディング側の設定に従う（本番と開発の両設定とも `not_found_handling: "single-page-application"`） | ASSETS バインディングを呼ぶ（`env.ASSETS.fetch(request)`） | なし | `tests/session.test.ts`: 「serves the account page through ASSETS with security headers (W16)」。ASSETS へ渡った要求そのものと、本番で同じ経路を通ることは、このテストでは確かめられない |

## HTTP の共通事項

- 最外側の `fetch`（`createAccountWorker`）は、処理中の例外を捕まえて 500 JSON `{error:"Internal Server Error"}` を返し、エラーの名前とパスだけをログに残します。
  これは入口ごとの行にはせず、ここに1回だけ書きます。
  設定値が不正な場合（例: オリジンの設定が origin の形でない）も、この500になります。
- 認証に関わる応答は全て no-store で、セキュリティヘッダーが付きます（`src/worker/responses.ts`）。
- セッショントークン、state、引き渡しコードは、D1 には SHA-256 のハッシュだけを保存します。

## RPC の入口（別表）

`src/worker/index.ts` が再エクスポートする `DiscordGuildMembershipService`（定義は `src/worker/discord-guild-membership.ts`）は、HTTP ではなく Service Binding の RPC として呼ばれる入口です。
呼び出し方、入力、結果の形が HTTP と全て違うため、同じ表には混ぜません。

| ID | 入口 | 入力の条件 | 返す結果 | 外部への働きかけ | 書き換えるデータ | 対応するテスト |
| --- | --- | --- | --- | --- | --- | --- |
| R01 | `DiscordGuildMembershipService.resolveDiscordGuildMembership(credential)` | 引数は gakumastool 用セッション Cookie の名前と値だけのオブジェクトで、名前が環境に応じた正しい Cookie 名で、値が43文字の決まった形でなければ無効なセッションとして扱う。呼び出し側はアカウント ID や Discord の利用者 ID を指定できない | 結果は5区分: `invalid-session`（アカウント ID なし）、`unavailable`（アカウント ID が分かる場合は付き、分からない場合はなし）、`discord-not-linked`、`not-guild-member`、`guild-member`（検証済みのロール ID の一覧付き）。設定が無効、Discord の応答が想定外、時間切れなどは全て `unavailable` 側に倒れる | D1 を読む（sessions で利用者を特定、external_identities で Discord の subject を読む）。Discord API `GET https://discord.com/api/v10/guilds/{guildId}/members/{subject}` を Bot トークンで呼ぶ（3秒で時間切れ、応答は32KBまで） | なし（所属情報とロールは保存しない） | `tests/discord-guild-membership.test.ts`（11件。全ての結果区分、資格情報の形の拒否、ログに資格情報を残さないこと、設定の検証）。`vitest.config.ts` がこの RPC を additionalExports として宣言している |

呼び出し元は、このリポジトリからは「Service Binding からだけ呼ばれる」という記載（README と `docs/agent/PROJECT_AUTHENTICATION.md`）までしか確認できません。
利用側 Worker の設定は相手側リポジトリにあります。

## 表に無い入口を足したときに気づける形

新しい検査の道具は入れません。
入口を足す、変える、消すときは、次の手順で照らし合わせます。

1. 入口を足す、変える、消す PR では、`routeRequest` の分岐と公開 RPC の差分から対象を洗い出し、変更後の入口の一覧をこの表と両方向に照らし合わせます（実装にあるが表に無い行、表にあるが実装に無い行の両方を見ます）。
2. 変わった行については、行 ID から、実際にその入口へ要求を送るテストと期待する結果までたどります。
3. PR の説明には、対象の行 ID と対応するテストを書きます。

検出できることと、できないことは次のとおりです。

- 検出できる: 表に載っている入口の動きの変化（対応テストが不合格になる）、行 ID を手がかりにした表とテストの対応の欠け（照合のときに見つかる）。
- 検出できない: 表とテストの両方に書き漏らした新しい入口そのもの。
  自動では見つけられないため、上の手順の照合で拾います。

行 ID の示し方: 既存のテストは、この表の「対応するテスト」列にテストファイル名とテストの題名を書いて示します。
Issue #12 で足したテスト（W04、W06、W15、W16）については、テストの題名にも行 ID を含めています。
