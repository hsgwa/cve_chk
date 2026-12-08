# はじめに

初めて使う人は、このページを上から順に進めてください。**コマンドはそのままコピーして貼り付ければ動きます**（`cd` も含めて書いています）。管理 PC は Linux でも Windows でも使えます。

## このツールでできること

サーバーに入っているソフトを調べて、**どの脆弱性があるか**と、**どのソフトをどの版に上げれば直るか**を Excel のレポートにします。インターネットにつながらないサーバーも調べられます。会社から「この CVE に対応すること」という通達が来たら、その CVE ごとに影響の有無も出せます。

![全体の構成](https://github.com/hsgwa/cve_chk/raw/main/docs/images/architecture.drawio.png)

1. 調べたいサーバーで、入っているソフトの一覧を作る（**回収**）。
2. 一覧を、インターネットにつながる PC（**管理 PC**）に持ってくる。
3. 管理 PC で、1 台ずつ脆弱性の情報と突き合わせ、レポートを作る。

## 言葉と、この文書で使う場所

| 言葉 | 意味 | Linux | Windows |
|---|---|---|---|
| 管理 PC | このツールを動かす PC。インターネットにつながっていること | | |
| ツールのフォルダ | 配布物を展開したフォルダ | `~/zk` | `$HOME\zk`（`C:\Users\<名前>\zk`） |
| 作業フォルダ | 回収物・CVE の一覧・レポートを置くフォルダ | `~/vuln` | `$HOME\vuln` |
| 対象マシン | 脆弱性を調べたいサーバー | | |
| 回収物 | 対象マシンで作った、ソフトの一覧のファイル。サーバー 1 台につきフォルダ 1 つ | | |
| CVE の一覧 | 調べたい CVE 番号の一覧。会社の通達の Excel をそのまま使える。無くてもよい | | |

Windows のコマンドは **PowerShell** に貼り付けます。

## 手順 0: ツールを置いて試す（5 分）

インストールは要りません（Python も同梱）。

**Linux**
```
cd ~
curl -fLO "https://github.com/hsgwa/cve_chk/releases/latest/download/zeijaku-kakunin-linux-$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/').tar.gz"
tar -xzf zeijaku-kakunin-linux-*.tar.gz
cd ~/zk
./zk demo
```

**Windows（PowerShell）**
```
cd $HOME
Invoke-WebRequest https://github.com/hsgwa/cve_chk/releases/latest/download/zeijaku-kakunin-windows-x64.zip -OutFile zeijaku-kakunin-windows-x64.zip
Expand-Archive zeijaku-kakunin-windows-x64.zip -DestinationPath $HOME
cd $HOME\zk
.\zk demo
```

ツールのフォルダの `demo/<サーバー名>/report.xlsx` に、サンプル（架空のサーバー 4 台）のレポートの見本ができます。読み方は [report.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/report.md) にあります。

- リポジトリが非公開でダウンロードできないときは、[リリース](https://github.com/hsgwa/cve_chk/releases)のページからブラウザで取得するか、`gh release download --repo <組織>/<リポジトリ> --pattern 'zeijaku-kakunin-linux-x64.tar.gz'` を使います。
- 社内のプロキシは、Linux は環境変数 `HTTPS_PROXY`、PowerShell は `-Proxy http://<プロキシ>:<ポート>` で指定します。

## 手順 1: 作業フォルダを作る（最初の 1 回）

**Linux**
```
cd ~/zk
./zk init ~/vuln
```

**Windows（PowerShell）**
```
cd $HOME\zk
.\zk init $HOME\vuln
```

作業フォルダに、回収物の置き場所（`inventory`）、CVE の一覧の置き場所（`cve_list`）、説明（`はじめに.txt`）ができます。

## 手順 2: 対象マシンで回収して、管理 PC に置く

### 対象マシンが Linux（管理 PC から SSH で入れる場合）

管理 PC（Linux）で、syft を取得してから、対象マシンの名前を並べて実行します。1 台ずつ、回収スクリプトを送って実行し、回収物を `~/vuln/inventory/` に持ってきて、対象マシンの作業用のフォルダを消します。

```
cd ~/zk
./scripts/get_syft.sh
./scripts/collect_remote.sh ~/vuln web01 web02 ec2-user@10.0.0.5
```

- sudo のパスワードを聞かれたら入力します。鍵や踏み台は `SSH_OPTS="-i ~/.ssh/key.pem -o ProxyJump=bastion" ./scripts/collect_remote.sh ...` のように指定します。
- スクリプトを使わない場合の 1 行（`H=` の後を対象マシンの名前にする）:

  ```
  cd ~/zk && H=web01 && D=$(ssh $H mktemp -d /var/tmp/vuln-collect.XXXXXX) && scp collectors/collect_linux.sh syft/syft_* $H:$D/ && ssh -t $H sudo bash $D/collect_linux.sh; scp -r "$H:$D/out/*" ~/vuln/inventory/; ssh $H rm -rf $D
  ```

### 対象マシンが Linux（SSH で入れない場合）

`~/zk/collectors/collect_linux.sh` と `~/zk/syft/` の中のファイル（`./scripts/get_syft.sh` で取得）を、媒体などで対象マシンの `/opt/vuln-collect` に運びます。対象マシンで次を実行します。

```
cd /opt/vuln-collect
sudo bash ./collect_linux.sh
tar -czf ~/inventory-$(hostname).tar.gz -C /opt/vuln-collect/out .
sudo rm -rf /opt/vuln-collect
```

できた `~/inventory-<ホスト名>.tar.gz` を管理 PC に運んで展開します（運んだら対象マシンの tar.gz は消す）。

```
cd ~/vuln/inventory
tar -xzf ~/inventory-web01.tar.gz
```

### 対象マシンが Windows

`$HOME\zk\collectors\collect_win.ps1` を、対象マシンの `C:\vuln-collect` に運びます。対象マシンで**管理者の PowerShell** を開いて実行します。

```
cd C:\vuln-collect
powershell -ExecutionPolicy Bypass -File .\collect_win.ps1
Compress-Archive -Path .\out\* -DestinationPath "$HOME\inventory-$env:COMPUTERNAME.zip"
cd C:\
Remove-Item -Recurse -Force C:\vuln-collect
```

できた `inventory-<ホスト名>.zip` を管理 PC に運んで、作業フォルダの `inventory` に展開します（運んだら対象マシンの zip は消す）。

| 管理 PC | 展開のコマンド |
|---|---|
| Linux | `cd ~/vuln/inventory && unzip ~/inventory-win01.zip` |
| Windows（PowerShell） | `Expand-Archive $HOME\inventory-win01.zip -DestinationPath $HOME\vuln\inventory` |

どの場合も、`inventory` の下にサーバーごとのフォルダ（`inventory/web01/` など）ができれば完了です。詳しくは [collect.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/collect.md)。

## 手順 3: CVE の一覧を置く（任意）

会社の通達の Excel などがあれば、作業フォルダの `cve_list` にコピーします。**書式は問いません。** どこかのセルに `CVE-2021-44228` のような CVE 番号が書いてあれば読みます。無ければ、見つかった脆弱性をすべて出します。

| Linux | Windows（PowerShell） |
|---|---|
| `cp ~/通達.xlsx ~/vuln/cve_list/` | `Copy-Item $HOME\Downloads\通達.xlsx $HOME\vuln\cve_list\` |

## 手順 4: 調べる

全サーバーを 1 台ずつ調べます。脆弱性の情報の取得・更新もまとめて行います。

**Linux**
```
cd ~/zk
./scripts/check_all.sh ~/vuln
```

**Windows（PowerShell）**
```
cd $HOME\zk
powershell -ExecutionPolicy Bypass -File .\scripts\check_all.ps1 -BaseDir $HOME\vuln
```

最後に「終了: 成功」と出れば完了です。**初回は脆弱性の情報の取得（約 2.3 GB）に数十分かかります。** 空きを 5 GB 以上用意してください。

1 台だけ調べるときは [check.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/check.md) を見てください。

## 手順 5: レポートを見る

レポートは `<作業フォルダ>/reports/<日付>/<サーバー名>/report.xlsx` です。

| シート | 見ること |
|---|---|
| CVE の判定 | CVE の一覧の CVE ごとに、影響あり / 影響なし / 判定不能（一覧を置いたときだけ） |
| 要更新ソフト | どのソフトを、どの版以上に上げれば直るか。**対応はここから** |
| 脆弱性の一覧 | 見つかった脆弱性すべて |
| 前回との差分 | 前回から新たに見つかったもの、解消したもの（2 回目から） |

Excel が無い Linux では、同じフォルダの CSV（`report_cve.csv`、`report_updates.csv`、`report_vulns.csv`）を使えます。

```
cd ~/vuln/reports/$(cat ~/vuln/reports/latest.txt)
column -s, -t < web01/report_updates.csv | less -S
```

詳しくは [report.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/report.md)。

## 次から

| こんなとき | すること |
|---|---|
| 通達が来た | 手順 3 → 4 |
| サーバーのソフトが変わった | 手順 2 → 4 |
| 定期の確認（週 1 回など） | 手順 4 だけ（新しい脆弱性は、回収し直さなくても見つかる） |

## 詳しい説明

| ページ | 内容 |
|---|---|
| [setup.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/setup.md) | 管理 PC の準備、脆弱性の情報の取得、版の入れ替え、アンインストール |
| [collect.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/collect.md) | 対象マシンでの回収（オプション、負荷、残るもの） |
| [scan-file.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/scan-file.md) | zip・jar・war のファイルを調べる（Lambda など） |
| [files.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/files.md) | 作業フォルダ、回収物、CVE の一覧 |
| [check.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/check.md) | 1 台だけ調べる、オプション |
| [report.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/report.md) | レポートの読み方、判定の意味、結果の限界 |
| [OPERATIONS.md](https://github.com/hsgwa/cve_chk/blob/main/docs/OPERATIONS.md) | 運用の注意と、困ったとき |
| [ROLLOUT.md](https://github.com/hsgwa/cve_chk/blob/main/docs/ROLLOUT.md) | 本番導入の計画（分担、チェックリスト、リスク） |

## コマンドの一覧

ツールのフォルダで、Linux は `./zk`、Windows は `.\zk` と打ちます。

| コマンド | すること |
|---|---|
| `zk demo` | サンプルでレポートの見本を作る |
| `zk init <フォルダ>` | 作業フォルダを作る |
| `zk update` | 脆弱性の情報を最新にする |
| `zk check <回収物のフォルダ>` | 1 台を調べてレポートを出す |
| `zk preview <回収物のフォルダ>` | 回収物と CVE の一覧が読めるかを見る（照合しない） |
| `zk scan-file` | zip・jar などのファイルを調べて回収物にする |
| `zk export-sbom` | Windows の回収物から SBOM を書き出す（Trivy を使う場合） |

| スクリプト（ツールのフォルダの `scripts`） | すること |
|---|---|
| `check_all.sh`（Linux）、`check_all.ps1`（Windows） | 作業フォルダの全サーバーを 1 台ずつ調べる |
| `get_syft.sh`（Linux） | 回収で使う syft を取得する |
| `collect_remote.sh`（Linux） | Linux の対象マシンから SSH で回収物を集める |

オプションは `./zk <コマンド> --help`（Windows は `.\zk <コマンド> --help`）で見られます。
