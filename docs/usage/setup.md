# 管理 PC の準備

管理 PC は Linux でも Windows でもかまいません。インストールも管理者の権限も要りません。

## ツールを置く

[リリース](https://github.com/hsgwa/cve_chk/releases)から、管理 PC に合ったファイルを取得してローカルのディスクに展開します。

| ファイル | 管理 PC |
|---|---|
| `zeijaku-kakunin-<版>-linux-x64.tar.gz` | Linux（x86_64）。Python 同梱 |
| `zeijaku-kakunin-<版>-linux-arm64.tar.gz` | Linux（arm64。Graviton など）。Python 同梱 |
| `zeijaku-kakunin-<版>-windows-x64.zip` | Windows。Python 同梱 |
| `zeijaku-kakunin-<版>-windows-arm64.zip` | ARM の Windows。Python 同梱 |
| `zeijaku-kakunin-<版>.zip` | Python 3.10 以降がすでにある PC（Python を同梱しない小さい版） |

**Linux**
```
mkdir -p ~/zk
tar -xzf zeijaku-kakunin-<版>-linux-x64.tar.gz -C ~/zk --strip-components=1
cd ~/zk
./zk --version
./zk demo          # demo/<サーバー名>/report.xlsx に見本ができる（ネット接続は不要）
```

- 同梱の Python は glibc の Linux（Amazon Linux 2 / 2023、RHEL 8 以降、Ubuntu 20.04 以降など）で動きます。Alpine などの musl の Linux では、Python 3.10 以降を用意して `zeijaku-kakunin-<版>.zip` を使います。
- 管理者の権限は要りません。ホームフォルダなど、自分が書き込める場所に置きます。
- コマンドは `./zk` と打ちます。どこからでも `zk` と打ちたいときは、`export PATH="$HOME/zk:$PATH"` を `~/.bashrc` に足します（任意）。

**Windows**: zip を `D:\zk` に展開します（zip の中のフォルダの中身を `D:\zk` に置く）。
```
cd /d D:\zk
zk --version
zk demo
```

- コマンドプロンプトでは `zk`、PowerShell では `.\zk` と打ちます。

**共通**
- 中身: `zk` / `zk.cmd`（コマンド）、`zk.pyz`（ツール本体と依存ライブラリ）、`python`（同梱の Python）、`scripts`（`check_all.sh` と `check_all.ps1`）、`collectors`（回収スクリプト）、`examples`（サンプル）、`config.yaml`、ライセンス。
- 同梱の Python は展開したフォルダの中だけを使います。PC の Python や設定には触れません。
- 脆弱性データ（`vulndb`）とキャッシュ（`cache`）は、ツールのフォルダにできます。

### pip で入れる場合（開発者向け）

リポジトリを取得したフォルダで `pip install -e .` を実行すると `zk` コマンドが使えます（Python 3.10 以降）。`zk` が見つからなければ `python -m zeijaku_kakunin` で実行します。別のツールの `zk` と重なる場合は、同じ働きの `zeijaku-kakunin` を使います。

## 脆弱性データを取得する

照合は、手元に取得した脆弱性データだけで行います。**`check_all.sh` / `check_all.ps1` が照合の前に自動で取得・更新するので、ふだんは何もしなくてかまいません。** 初回は数十分かかり、約 2.3 GB を使います（空きは 5 GB 以上）。

手で取得する場合は、回収物を置いてから実行します（Linux は `./zk`）。

```
zk update --inventory-dir ~/vuln/inventory          # Windows は D:\vuln\inventory
```

回収物に出てくるパッケージの種類だけを取得し、照合用の索引（SQLite）を作ります。

- 2 回目以降は差分だけを取り直します（OSV.dev の `modified_id.csv`）。7 日ごと（`vulndb.full_refresh_days`）と `--full` のときは全件を取り直します。
- 更新に失敗したデータは前回の内容のまま残ります（終了コード 1）。
- 最後の更新から 1 日を超えたデータで照合すると、サマリに警告が出ます。
- 取得済みのデータは `zk update --list` で確認できます。
- 分類していない系統がデータに現れると警告します（[DEFECTS.md](https://github.com/hsgwa/cve_chk/blob/main/docs/DEFECTS.md) の手順で確認）。

| データ | 取得元 | 初回の大きさ |
|---|---|---|
| Maven / PyPI / npm / NuGet / Go / Rust / Ruby など | OSV.dev | Maven 10 MB、PyPI 37 MB、npm 212 MB など |
| Amazon Linux 2 / 2023 | 公式リポジトリの updateinfo | 各 2〜3 MB |
| Ubuntu / Debian / RHEL / Rocky / AlmaLinux | OSV.dev | Ubuntu 784 MB、Debian 80 MB、Red Hat 28 MB |

接続先（HTTPS。Amazon Linux 2 は HTTP）: `osv-vulnerabilities.storage.googleapis.com`、`amazonlinux.default.amazonaws.com`、`cdn.amazonlinux.com`、`al2023-repos-*.s3.dualstack.*.amazonaws.com`、`api.msrc.microsoft.com`（Windows OS の判定）。プロキシは環境変数 `HTTPS_PROXY` / `HTTP_PROXY` で指定します。送るのはダウンロードの要求だけです。

接続できない場合は、別の PC で `https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip` などを保存し、`zk update --import Maven=Maven.zip` で取り込みます（差分更新はできません）。

## ツールを新しい版にする

新しい配布物を別のフォルダに展開し、古いフォルダの `vulndb` と `cache` を移します（移さなければ次の `update` で取り直します）。`config.yaml` を変えていれば、それも移します。

```
# Linux の例
mkdir ~/zk-new && tar -xzf zeijaku-kakunin-<新しい版>-linux-x64.tar.gz -C ~/zk-new --strip-components=1
mv ~/zk/vulndb ~/zk/cache ~/zk-new/
mv ~/zk ~/zk-old && mv ~/zk-new ~/zk      # 動きを確かめたら ~/zk-old を消す
```

## アンインストール

**レポート（作業フォルダの `reports`）は証跡なので、必要なら先に保管してください。**

| 消すもの | Linux | Windows |
|---|---|---|
| ツールのフォルダ（`vulndb`、`cache`、`out` を含む） | `rm -rf ~/zk` | `D:\zk` を削除 |
| 作業フォルダ | `rm -rf ~/vuln` | `D:\vuln` を削除 |
| 別の場所に置いた脆弱性データ（`--db-dir`、`vulndb.dir`） | フォルダを削除 | フォルダを削除 |
| pip で入れた場合 | `python3 -m pip uninstall -y zeijaku-kakunin` | `python -m pip uninstall -y zeijaku-kakunin` |
| `~/.bashrc` に足した PATH（足した場合） | その行を消す | — |

このほかに、設定ファイル・サービス・タスク・レジストリ・環境変数は変更しません。
