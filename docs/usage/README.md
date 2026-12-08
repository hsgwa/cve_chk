# はじめに

初めて使う人は、このページを上から順に読んで進めてください。管理 PC は Linux でも Windows でも使えます。手順ごとに両方のコマンドを書いています。

## このツールでできること

サーバーに入っているソフトを調べて、**どの脆弱性があるか**と、**どのソフトをどの版に上げれば直るか**を Excel のレポートにします。インターネットにつながらないサーバーも調べられます。会社から「この CVE に対応すること」という通達が来たら、その CVE ごとに影響の有無も出せます。

![全体の構成](https://github.com/hsgwa/cve_chk/raw/main/docs/images/architecture.drawio.png)

1. 調べたいサーバーで、入っているソフトの一覧を作る（**回収**）。
2. 一覧を、インターネットにつながる PC（**管理 PC**）に持ってくる。
3. 管理 PC で、1 台ずつ脆弱性の情報と突き合わせ、レポートを作る。

## 言葉

| 言葉 | 意味 |
|---|---|
| 対象マシン | 脆弱性を調べたいサーバー（Linux / Windows） |
| 管理 PC | このツールを動かす PC（Linux / Windows）。インターネットにつながっていること |
| ツールのフォルダ | 配布物を展開したフォルダ。この文書では Linux は `~/zk`、Windows は `D:\zk` |
| 作業フォルダ | 回収物・CVE の一覧・レポートを置くフォルダ。この文書では Linux は `~/vuln`、Windows は `D:\vuln` |
| 回収物 | 対象マシンで作った、ソフトの一覧のファイル。サーバー 1 台につきフォルダ 1 つ |
| CVE の一覧 | 調べたい脆弱性の CVE 番号の一覧。会社の通達の Excel をそのまま使える。無くてもよい |

## コマンドの打ち方

コマンドは**ツールのフォルダで**打ちます。インストールは要りません。

| 管理 PC | 打ち方 | 例 |
|---|---|---|
| Linux | `./zk` | `cd ~/zk` してから `./zk demo` |
| Windows（コマンドプロンプト） | `zk` | `cd /d D:\zk` してから `zk demo` |
| Windows（PowerShell） | `.\zk` | `cd D:\zk` してから `.\zk demo` |

## 手順 0: ツールを置いて試す（5 分）

[リリース](https://github.com/hsgwa/cve_chk/releases)から管理 PC に合ったファイルを取得します（[setup.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/setup.md)）。Python も同梱しているので、何もインストールしません。

**Linux**（x86_64。Graviton などの arm64 は `linux-arm64`）
```
mkdir -p ~/zk && tar -xzf zeijaku-kakunin-<版>-linux-x64.tar.gz -C ~/zk --strip-components=1
cd ~/zk
./zk demo
```

**Windows**: `zeijaku-kakunin-<版>-windows-x64.zip` を `D:\zk` に展開します（中のフォルダの中身を `D:\zk` に置く）。
```
cd /d D:\zk
zk demo
```

`demo/<サーバー名>/report.xlsx` に、同梱のサンプル（架空のサーバー 4 台）のレポートの見本ができます。読み方は [report.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/report.md) にあります。

## 手順 1: 作業フォルダを作る（最初の 1 回）

| Linux | Windows |
|---|---|
| `./zk init ~/vuln` | `zk init D:\vuln` |

作業フォルダに、回収物の置き場所（`inventory`）、CVE の一覧の置き場所（`cve_list`）、説明（`はじめに.txt`）ができます。

## 手順 2: 対象マシンで回収する

ツールのフォルダの `collectors` にある回収スクリプトを、対象マシンに持っていって実行します。何もインストールせず、スクリプトを置いたフォルダを消せば元どおりです。詳しくは [collect.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/collect.md)。

**対象マシンが Linux**: `collect_linux.sh` と [syft](https://github.com/anchore/syft/releases) の `syft_<版>_linux_amd64.tar.gz`（arm64 は `linux_arm64`）・`syft_<版>_checksums.txt` を `/opt/vuln-collect` に置きます。
```
sudo bash /opt/vuln-collect/collect_linux.sh
# できた /opt/vuln-collect/out/<ホスト名>/ を持ち出したら
sudo rm -rf /opt/vuln-collect
```

**対象マシンが Windows**: `collect_win.ps1` を `C:\vuln-collect` に置き、管理者の PowerShell で実行します。
```
powershell -ExecutionPolicy Bypass -File C:\vuln-collect\collect_win.ps1
# できた C:\vuln-collect\out\<ホスト名>\ を持ち出したら、C:\vuln-collect を消す
```

## 手順 3: 回収物を管理 PC に置く

持ち出した `out/<ホスト名>/` を、作業フォルダの `inventory` の下にフォルダごと置きます。

```
~/vuln/inventory/web01/      cdx_syft.json  os_info.json     （Windows なら D:\vuln\inventory\web01\）
~/vuln/inventory/win01/      inventory.json
```

調べたい CVE の一覧（会社の通達の Excel など）があれば `cve_list` に置きます。**書式は問いません。** どこかのセルに `CVE-2021-44228` のような CVE 番号が書いてあれば読みます。無ければ、見つかった脆弱性をすべて出します。

## 手順 4: 調べる

**全サーバーを 1 台ずつ調べる**（脆弱性の情報の取得・更新もまとめて行う）:

| Linux | Windows |
|---|---|
| `./scripts/check_all.sh ~/vuln` | `powershell -ExecutionPolicy Bypass -File scripts\check_all.ps1 -BaseDir D:\vuln` |

レポートは `<作業フォルダ>/reports/<日付>/<サーバー名>/report.xlsx` にできます。最後に「終了: 成功」と出れば完了です。

**1 台だけ調べる**（Linux の例。Windows は `./zk` を `zk` に、パスを `D:\vuln\...` に読み替える）:
```
./zk update --inventory-dir ~/vuln/inventory/web01
./zk check ~/vuln/inventory/web01 --cve-list ~/vuln/cve_list/通達.xlsx
```
レポートは、ツールのフォルダの `out/web01/report.xlsx` にできます。

**初回は脆弱性の情報の取得（約 2.3 GB）に数十分かかります。** 空きを 5 GB 以上用意してください。詳しくは [check.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/check.md)。

## 手順 5: レポートを見る

| シート | 見ること |
|---|---|
| CVE の判定 | CVE の一覧の CVE ごとに、影響あり / 影響なし / 判定不能（一覧を渡したときだけ） |
| 要更新ソフト | どのソフトを、どの版以上に上げれば直るか。**対応はここから** |
| 脆弱性の一覧 | 見つかった脆弱性すべて |
| 前回との差分 | 前回から新たに見つかったもの、解消したもの（`check_all` の 2 回目から） |

Linux の管理 PC で Excel が無いときは、CSV（`report_cve.csv`、`report_updates.csv`、`report_vulns.csv`）を使えます。詳しくは [report.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/report.md)。

## 次から

| こんなとき | すること |
|---|---|
| 通達が来た | CVE の一覧を `cve_list` に置き、手順 4 |
| サーバーのソフトが変わった | 手順 2 → 3 → 4 |
| 定期の確認（週 1 回など） | 手順 4 だけ（新しい脆弱性は、回収し直さなくても見つかる） |

## 詳しい説明

| ページ | 内容 |
|---|---|
| [setup.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/setup.md) | 管理 PC の準備（Linux / Windows）、脆弱性の情報の取得、版の入れ替え、アンインストール |
| [collect.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/collect.md) | 対象マシンでの回収 |
| [scan-file.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/scan-file.md) | zip・jar・war のファイルを調べる（Lambda など） |
| [files.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/files.md) | 作業フォルダ、回収物、CVE の一覧 |
| [check.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/check.md) | 調べ方とオプション |
| [report.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/report.md) | レポートの読み方、判定の意味、結果の限界 |
| [OPERATIONS.md](https://github.com/hsgwa/cve_chk/blob/main/docs/OPERATIONS.md) | 運用の注意と、困ったとき |
| [ROLLOUT.md](https://github.com/hsgwa/cve_chk/blob/main/docs/ROLLOUT.md) | 本番導入の計画（分担、チェックリスト、リスク） |

## コマンドの一覧

| コマンド | すること |
|---|---|
| `zk demo` | サンプルでレポートの見本を作る |
| `zk init <フォルダ>` | 作業フォルダを作る |
| `zk update` | 脆弱性の情報を最新にする |
| `zk check <回収物のフォルダ>` | 1 台を調べてレポートを出す |
| `zk preview <回収物のフォルダ>` | 回収物と CVE の一覧が読めるかを見る（照合しない） |
| `zk scan-file` | zip・jar などのファイルを調べて回収物にする |
| `zk export-sbom` | Windows の回収物から SBOM を書き出す（Trivy を使う場合） |
| `scripts/check_all.sh`（Linux）、`scripts\check_all.ps1`（Windows） | 作業フォルダの全サーバーを 1 台ずつ調べる |

オプションは `zk <コマンド> --help` で見られます。
