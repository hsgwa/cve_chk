# 調べる

コマンドはそのまま貼り付けて使えます（Windows は PowerShell）。ツールのフォルダは Linux が `~/zk`、Windows が `$HOME\zk`、作業フォルダは `~/vuln` と `$HOME\vuln` です。

## 全サーバーを 1 台ずつ調べる（ふだんはこれ）

脆弱性の情報を 1 回更新し、作業フォルダの `inventory` の下のサーバーごとに `zk check` を実行します。

**Linux**
```
cd ~/zk
./scripts/check_all.sh ~/vuln
tail -n 1 ~/vuln/logs/run_$(date +%Y%m%d).log
```

**Windows（PowerShell）**
```
cd $HOME\zk
powershell -ExecutionPolicy Bypass -File .\scripts\check_all.ps1 -BaseDir $HOME\vuln
Get-Content $HOME\vuln\logs\run_$(Get-Date -Format yyyyMMdd).log -Tail 1
```

- 作業フォルダの決まった場所を使います（[files.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/files.md)）。`cve_list` に一覧があれば、最も新しいファイルを使います。
- レポートは `<作業フォルダ>/reports/<日付>/<サーバー名>/` に出ます。同じ日の 2 回目は `<日付>_<時刻>` です。最新のフォルダ名は `reports/latest.txt` にあります。
- 前回のレポートがあれば、サーバーごとに「前回との差分」も出します。
- ログの最後の行が「終了: 成功」か「終了: 失敗」かで結果を確かめます。
- 終了コード: 0 = 成功、1 = 脆弱性の情報の更新の一部に失敗（前回の情報で照合した）、2 = 調べられなかったサーバーがある。

| Linux（`check_all.sh`） | Windows（`check_all.ps1`） | 内容 |
|---|---|---|
| 1 つ目の引数 | `-BaseDir` | 作業フォルダ（必須） |
| `--skip-update` | `-SkipDbUpdate` | 脆弱性の情報を更新しない（同じ日に更新済みのとき） |
| `--db-dir` / `--config` | `-DbDir` / `-Config` | 脆弱性の情報の場所 / 設定ファイル |
| 環境変数 `PYTHON` | `-Python` | 同梱の Python が無いときに使う Python |
| 環境変数 `KEEP_LOG_DAYS` | `-KeepLogDays` | ログを残す日数（既定 90） |

## 1 台だけ調べる

`web01` は `inventory` の下のフォルダ名（サーバー名）です。

**Linux**
```
cd ~/zk
./zk update --inventory-dir ~/vuln/inventory/web01
./zk check ~/vuln/inventory/web01 --cve-list ~/vuln/cve_list/通達.xlsx
```

**Windows（PowerShell）**
```
cd $HOME\zk
.\zk update --inventory-dir $HOME\vuln\inventory\web01
.\zk check $HOME\vuln\inventory\web01 --cve-list $HOME\vuln\cve_list\通達.xlsx
```

- `zk update` は初回と、ソフトの種類が増えたときに要ります（脆弱性の情報の取得）。
- CVE の一覧が無ければ `--cve-list` 以降を外します。見つかった脆弱性をすべて出します。
- レポートはツールのフォルダの `out/<サーバー名>/` に出ます（`--out-dir` で変更）。

読み込みだけ確かめるとき（照合はしない）:

```
cd ~/zk
./zk preview ~/vuln/inventory/web01 --cve-list ~/vuln/cve_list/通達.xlsx
```

主なオプション（全部は `./zk check --help`）:

| オプション | 内容 |
|---|---|
| `--cve-list ファイル` | 調べたい CVE の一覧（[files.md](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/files.md)） |
| `--out-dir フォルダ` | レポートの出力先（既定 `out/<サーバー名>`） |
| `--previous フォルダ` | 前回の出力フォルダ。比べて「前回との差分」を出す（出力先とは別のフォルダ） |
| `--db-dir フォルダ` | 脆弱性の情報の場所（既定 `vulndb`） |
| `--no-msrc` / `--offline` | Windows OS の判定をしない / キャッシュだけで行う |
| `--resolve-hashes` | 名前の分からない jar を SHA-1 で Maven Central に照会する（送るのは SHA-1 だけ） |
| `--no-xlsx` | Excel を出さない（CSV だけ） |
| `--scanner trivy` | 手元の脆弱性の情報の代わりに Trivy で照合する（下を参照） |

## Trivy を使う場合（任意）

```
cd ~/zk
./zk check ~/vuln/inventory/web01 --scanner trivy
```

`trivy`（Windows は `trivy.exe`）は PATH に置くか、`config.yaml` の `trivy.path` に書きます。**Trivy は syft の SBOM の Amazon Linux を「未対応の OS」として扱い、OS パッケージを照合しません。** Amazon Linux なら既定の照合を使います。
