# CLAUDE.md

このリポジトリで作業する Claude への指示です。

## このリポジトリ

脆弱確認（zk）: サーバーから回収したソフトの一覧を、脆弱性の情報（OSV.dev、Amazon Linux の公式情報、Microsoft の公開データ）と突き合わせ、1 台ずつレポートを出す CLI。

| 場所 | 内容 |
|---|---|
| `src/zeijaku_kakunin/` | ツール本体（`cli.py` がコマンド、`judge.py` が判定、`vulndb/` が脆弱性データ、`report/` が出力） |
| `collectors/` | 対象マシンで使う回収スクリプト（`collect_linux.sh`、`collect_win.ps1`） |
| `scripts/` | 管理 PC で使うスクリプト（`check_all.sh` / `check_all.ps1`、`collect_remote.sh`、`get_syft.sh`） |
| `tools/` | 開発用（`build_portable.py` 配布物、`set_repository.py` リポジトリの URL の書き換え、`audit_vulndb.py` 実データの監査） |
| `docs/` | 文書（`docs/usage/` が使い方。仕組みは `DESIGN.md`、運用は `OPERATIONS.md`、導入計画は `ROLLOUT.md`、開発は `DEVELOPMENT.md`） |
| `.github/workflows/` | `ci.yml`（push ごとの試験）、`release.yml`（リリースに配布物を添付） |

## 作業の決まり

- 変更したら `python -m pip install -e ".[dev]"` の後に `pytest` を実行し、すべて通ることを確かめる。push したら CI（`gh run list`）が通ることも確かめる。
- 文書は日本語。やさしい言葉で、短い文にする。コマンドの例は、`cd` から書いてそのまま貼り付けて動く形にする（Linux は `~/zk` で `./zk`、Windows は PowerShell の `$HOME\zk` で `.\zk`）。
- 文書のリンクは、リポジトリの絶対 URL（`<リポジトリの URL>/blob/main/...`）で書く。基準の URL は `pyproject.toml` の `[project.urls] Repository`。`tests/test_static_checks.py` が、リンクの先が実在することと基準の URL と合っていることを確かめる。
- 回収スクリプトは、対象マシンで自分のフォルダの外に書かない・何も変えない（CI の足跡の試験で確かめている）。
- 変更は `CHANGELOG.md` に書き、版は `pyproject.toml` と `src/zeijaku_kakunin/__init__.py` の両方で上げる。
- 個人の名前・メールアドレス・個人の PC のパスやホスト名を、ファイルにもコミットにも入れない。

## 会社のリポジトリへの移行の手順

個人のリポジトリから会社のリポジトリに移すときの手順です。**移行が済んだら、この節は消してかまいません。**

方針: 個人の情報を会社のリポジトリに持ち込まないため、**これまでのコミットの履歴は移さず、今の内容を 1 つのコミットにして送る**（コミットの作者名や個人のリポジトリの URL が履歴に残るため）。タグとリリースも、会社のリポジトリで作り直す。

### 始める前に、人に確かめること

次が分からなければ、作業を始める前に聞く。推測で埋めない。

| 確かめること | 例 |
|---|---|
| 会社のリポジトリの URL（空のリポジトリを先に作ってもらう） | `https://github.com/<組織>/<リポジトリ>`、GitHub Enterprise なら `https://<社内ホスト>/<組織>/<リポジトリ>` |
| 著作権者として LICENSE に書く名前 | 会社名 |
| ライセンスをそのまま（MIT-0）にするか | 会社の方針で変えるなら、`LICENSE` と `pyproject.toml` の `license` を直す |
| 既定のブランチ名（`main` 以外なら） | `master` など |
| コミットに使う名前とメールアドレス（会社のもの） | `git config user.name` / `user.email` |
| `gh` が会社のホストにログインしているか | `gh auth status`（GitHub Enterprise は `--hostname <社内ホスト>`） |
| 個人のリポジトリを、移行後にどうするか（アーカイブ / 非公開 / 削除） | 人が決める。Claude は勝手に消さない |

### 1. 個人の情報が残っていないか確かめる

```
cd <このリポジトリ>
git status                          # 未コミットの変更が無いこと
git grep -n -i -e "<個人のアカウント名>" -e "<個人の名前>" -e "<個人のメールアドレス>" -- . ':!*.png' ':!*.xlsx' ':!*.zip' ':!*.sqlite'
```

- 出てきたのが「リポジトリの URL」と「LICENSE の著作権者」だけなら、次の手順で書き換わる。それ以外が出たら、人に見せて消すか書き換える。
- `work/`、`vulndb/`、`cache/`、`out/`、`dist/` は `.gitignore` で除いている（送られない）。

### 2. URL と著作権者を書き換え、試験を通す

```
python tools/set_repository.py --url <会社のリポジトリの URL> --copyright "<会社名>" --dry-run
python tools/set_repository.py --url <会社のリポジトリの URL> --copyright "<会社名>"
python -m pip install -e ".[dev]"
pytest
git grep -n "<元のリポジトリの URL>"     # 何も出ないこと（元の URL は書き換える前の pyproject.toml の Repository）
```

- 既定のブランチが `main` でなければ `--branch <名前>` も付ける。

### 3. 履歴を 1 つにまとめたコミットを作る

```
git checkout --orphan company-main
git add -A
git commit -m "Initial import of 脆弱確認（zk） v<版>"
git log --format='%an <%ae>' | sort -u      # 会社の名前とアドレスだけであること
```

### 4. 会社のリポジトリに送る

```
git remote add company <会社のリポジトリの URL>.git
git push company company-main:main
```

- タグは送らない（元の履歴のコミットを指しているため）。

### 5. 会社のリポジトリで CI を通す

- リポジトリの設定で GitHub Actions を有効にする。使う Actions は `actions/checkout`、`actions/setup-python`、`actions/upload-artifact` だけ。
- CI は python.org、github.com（syft と python-build-standalone）、Maven Central、OSV.dev、Microsoft からダウンロードする。組織の制限で止まったら、人に伝えて許可を相談する。

```
gh run list --repo <組織>/<リポジトリ> --limit 1
gh run watch --repo <組織>/<リポジトリ> <実行の ID> --exit-status
```

### 6. リリースを作る

```
gh release create v<版> --repo <組織>/<リポジトリ> --target main --title "v<版>" --notes "会社のリポジトリでの最初のリリース"
gh run list --repo <組織>/<リポジトリ> --workflow release.yml --limit 1
gh release view v<版> --repo <組織>/<リポジトリ>
```

- 添付が 5 つ（`zeijaku-kakunin-linux-x64.tar.gz`、`-linux-arm64.tar.gz`、`-windows-x64.zip`、`-windows-arm64.zip`、`zeijaku-kakunin.zip`）そろうことを確かめる。
- リポジトリが非公開なら、文書の `curl` / `Invoke-WebRequest` での取得は使えない。`gh release download` を使う旨が文書（`docs/usage/setup.md`）にある。

### 7. 手元の作業用のクローンを会社のリポジトリに向ける

```
git remote remove origin
git remote rename company origin
git branch -M company-main main
git branch --set-upstream-to=origin/main main
git fetch origin && git status
```

### 8. 人がすること（Claude は実行しない）

- 個人のリポジトリをアーカイブ・非公開・削除のどれにするか決めて行う。公開のままだと、元の履歴とリリースは見え続ける。
  - 例: `gh repo archive <個人のアカウント名>/<元のリポジトリ>`、`gh repo edit <個人のアカウント名>/<元のリポジトリ> --visibility private --accept-visibility-change-consequences`、`gh repo delete <個人のアカウント名>/<元のリポジトリ>`
- 利用者に新しい場所を知らせる（配布物の取得先が変わる）。
- 個人の PC に残るもの（このリポジトリの外）: 作業用のクローン、`work/` などの作業ファイル、Claude の記憶（`~/.claude/projects/` の下）。要らなければ人が消す。

### 確かめる一覧（すべて満たしたら移行は完了）

- [ ] `git grep` で元のリポジトリの URL と個人の名前が出ない
- [ ] `LICENSE` の著作権者が会社名
- [ ] 会社のリポジトリの履歴が 1 コミットで、作者が会社の名前とアドレス
- [ ] 会社のリポジトリで CI がすべて通る
- [ ] リリースに配布物が 5 つ添付されている
- [ ] 手元のクローンの `origin` が会社のリポジトリ
- [ ] 個人のリポジトリの扱いを人が決めた
