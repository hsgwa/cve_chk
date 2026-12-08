# 管理 PC の準備

管理 PC は Linux でも Windows でもかまいません。インストールも管理者の権限も要りません。コマンドはそのまま貼り付けて使えます（Windows は PowerShell）。

## ツールを置く

[リリース](https://github.com/hsgwa/cve_chk/releases)の配布物です。どれも中身は `zk` フォルダ 1 つで、Python を同梱しています。

| ファイル | 管理 PC |
|---|---|
| `zeijaku-kakunin-linux-x64.tar.gz` | Linux（x86_64） |
| `zeijaku-kakunin-linux-arm64.tar.gz` | Linux（arm64。Graviton など） |
| `zeijaku-kakunin-windows-x64.zip` | Windows |
| `zeijaku-kakunin-windows-arm64.zip` | ARM の Windows |
| `zeijaku-kakunin.zip` | Python 3.10 以降がすでにある PC（Python を同梱しない小さい版） |

**Linux**（CPU の種類は自動で選びます）
```
cd ~
curl -fLO "https://github.com/hsgwa/cve_chk/releases/latest/download/zeijaku-kakunin-linux-$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/').tar.gz"
tar -xzf zeijaku-kakunin-linux-*.tar.gz
rm zeijaku-kakunin-linux-*.tar.gz
cd ~/zk
./zk --version
./zk demo
```

- 同梱の Python は glibc の Linux（Amazon Linux 2 / 2023、RHEL 8 以降、Ubuntu 20.04 以降など）で動きます。Alpine などの musl の Linux では、Python 3.10 以降を用意して `zeijaku-kakunin.zip` を使います。
- 自分が書き込める場所（ホームフォルダなど）に置けば、管理者の権限は要りません。
- どこからでも `zk` と打ちたいときは（任意）: `echo 'export PATH="$HOME/zk:$PATH"' >> ~/.bashrc`

**Windows（PowerShell）**
```
cd $HOME
Invoke-WebRequest https://github.com/hsgwa/cve_chk/releases/latest/download/zeijaku-kakunin-windows-x64.zip -OutFile zeijaku-kakunin-windows-x64.zip
Expand-Archive zeijaku-kakunin-windows-x64.zip -DestinationPath $HOME
Remove-Item zeijaku-kakunin-windows-x64.zip
cd $HOME\zk
.\zk --version
.\zk demo
```

- コマンドプロンプトでも `cd /d %USERPROFILE%\zk` の後に `.\zk demo` で動きます。

**ダウンロードできないとき**
- リポジトリが非公開なら、[リリース](https://github.com/hsgwa/cve_chk/releases)のページからブラウザで取得するか、`gh release download --repo <組織>/<リポジトリ> --pattern 'zeijaku-kakunin-linux-x64.tar.gz'` を使います。
- プロキシは、Linux は `export HTTPS_PROXY=http://<プロキシ>:<ポート>`、PowerShell は `Invoke-WebRequest` に `-Proxy http://<プロキシ>:<ポート>` を付けます。

**中身**: `zk` / `zk.cmd`（コマンド）、`zk.pyz`（ツール本体と依存ライブラリ）、`python`（同梱の Python）、`scripts`（`check_all.sh`・`collect_remote.sh`・`get_syft.sh`・`check_all.ps1`）、`collectors`（回収スクリプト）、`examples`（サンプル）、`config.yaml`、ライセンス。同梱の Python は展開したフォルダの中だけを使い、PC の Python や設定には触れません。脆弱性データ（`vulndb`）とキャッシュ（`cache`）は、ツールのフォルダにできます。

### pip で入れる場合（開発者向け）

```
cd ~
git clone https://github.com/hsgwa/cve_chk.git
cd ~/cve_chk
python3 -m pip install -e .
zk --version
```

## 脆弱性データを取得する

照合は、手元に取得した脆弱性データだけで行います。**`check_all.sh` / `check_all.ps1` が照合の前に自動で取得・更新するので、ふだんは何もしなくてかまいません。** 初回は数十分かかり、約 2.3 GB を使います（空きは 5 GB 以上）。

手で取得する場合は、回収物を置いてから実行します。

**Linux**
```
cd ~/zk
./zk update --inventory-dir ~/vuln/inventory
./zk update --list
```

**Windows（PowerShell）**
```
cd $HOME\zk
.\zk update --inventory-dir $HOME\vuln\inventory
.\zk update --list
```

回収物に出てくるパッケージの種類だけを取得し、照合用の索引（SQLite）を作ります。

- 2 回目以降は差分だけを取り直します（OSV.dev の `modified_id.csv`）。7 日ごと（`vulndb.full_refresh_days`）と `--full` のときは全件を取り直します。
- 更新に失敗したデータは前回の内容のまま残ります（終了コード 1）。
- 最後の更新から 1 日を超えたデータで照合すると、サマリに警告が出ます。
- 分類していない系統がデータに現れると警告します（[DEFECTS.md](https://github.com/hsgwa/cve_chk/blob/main/docs/DEFECTS.md) の手順で確認）。

| データ | 取得元 | 初回の大きさ |
|---|---|---|
| Maven / PyPI / npm / NuGet / Go / Rust / Ruby など | OSV.dev | Maven 10 MB、PyPI 37 MB、npm 212 MB など |
| Amazon Linux 2 / 2023 | 公式リポジトリの updateinfo | 各 2〜3 MB |
| Ubuntu / Debian / RHEL / Rocky / AlmaLinux | OSV.dev | Ubuntu 784 MB、Debian 80 MB、Red Hat 28 MB |

接続先（HTTPS。Amazon Linux 2 は HTTP）: `osv-vulnerabilities.storage.googleapis.com`、`amazonlinux.default.amazonaws.com`、`cdn.amazonlinux.com`、`al2023-repos-*.s3.dualstack.*.amazonaws.com`、`api.msrc.microsoft.com`（Windows OS の判定）。プロキシは環境変数 `HTTPS_PROXY` / `HTTP_PROXY` で指定します。送るのはダウンロードの要求だけです。

接続できない場合は、別の PC で `https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip` などを保存し、取り込みます（差分更新はできません）。

```
cd ~/zk
./zk update --import Maven=$HOME/Maven.zip
```

## ツールを新しい版にする

新しい配布物を別の場所に展開し、取得済みの脆弱性データ（`vulndb`）とキャッシュ（`cache`）を移します。`config.yaml` を変えていれば、それも移します。

**Linux**
```
mkdir -p ~/zk-new
cd ~/zk-new
curl -fLO "https://github.com/hsgwa/cve_chk/releases/latest/download/zeijaku-kakunin-linux-$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/').tar.gz"
tar -xzf zeijaku-kakunin-linux-*.tar.gz
mv ~/zk/vulndb ~/zk/cache ~/zk-new/zk/ 2>/dev/null
mv ~/zk ~/zk-old
mv ~/zk-new/zk ~/zk
rm -rf ~/zk-new
cd ~/zk
./zk --version
```
動きを確かめたら `rm -rf ~/zk-old` で古い版を消します。

**Windows（PowerShell）**
```
cd $HOME
Invoke-WebRequest https://github.com/hsgwa/cve_chk/releases/latest/download/zeijaku-kakunin-windows-x64.zip -OutFile zeijaku-kakunin-windows-x64.zip
Expand-Archive zeijaku-kakunin-windows-x64.zip -DestinationPath $HOME\zk-new
Move-Item $HOME\zk\vulndb, $HOME\zk\cache $HOME\zk-new\zk\ -ErrorAction SilentlyContinue
Rename-Item $HOME\zk zk-old
Move-Item $HOME\zk-new\zk $HOME\zk
Remove-Item -Recurse $HOME\zk-new, zeijaku-kakunin-windows-x64.zip
cd $HOME\zk
.\zk --version
```
動きを確かめたら `Remove-Item -Recurse -Force $HOME\zk-old` で古い版を消します。

## アンインストール

**レポート（作業フォルダの `reports`）は証跡なので、必要なら先に保管してください。** ツールも作業フォルダも、フォルダを消すだけです。このほかに、設定ファイル・サービス・タスク・レジストリ・環境変数は変更しません。

| Linux | Windows（PowerShell） |
|---|---|
| `rm -rf ~/zk ~/vuln` | `Remove-Item -Recurse -Force $HOME\zk, $HOME\vuln` |

- 別の場所に置いた脆弱性データ（`--db-dir`、`vulndb.dir`）も消します。
- `~/.bashrc` に PATH を足していれば、その行を消します。
- pip で入れた場合は `python3 -m pip uninstall -y zeijaku-kakunin` も実行します。
