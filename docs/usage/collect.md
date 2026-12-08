# 回収（対象マシン）

手順だけを知りたいときは [はじめに](https://github.com/hsgwa/cve_chk/blob/main/docs/usage/README.md) の手順 2 を見てください。このページは、回収スクリプトの詳しい動きとオプションです。

## 共通

回収スクリプトが書き込むのは、**スクリプトを置いたフォルダの中だけ**です。回収物を持ち出したらフォルダを消せば、元の状態に戻ります。

- 何もインストールせず、設定・レジストリ・サービス・タスクを変えません。ファイルは読むだけで、ロックしません。
- 既定で優先度を下げて実行します（Linux: `nice -n 19`・`ionice -c3`、Windows: 通常以下）。
- 出力先の空きが 500 MB 未満なら、何も書かずに止めます（終了コード 4）。
- CI で毎回、実行前とフォルダ削除後を比べて差が無いことを確かめています（`tests/e2e/footprint_*`）。
- 残るもの: OS の記録（sudo のログ、シェルの履歴、イベントログ）。
- サーバーへの負荷は [OPERATIONS.md](https://github.com/hsgwa/cve_chk/blob/main/docs/OPERATIONS.md) の 2 章にあります。
- 対象マシンのホスト名が、そのままサーバー名（`inventory` の下のフォルダ名）になります。

## Linux（EC2、EMR の各ノード）

使うもの: `collectors/collect_linux.sh` と、syft の tar.gz（`syft_<版>_linux_amd64.tar.gz`、arm64 は `linux_arm64`）・`syft_<版>_checksums.txt`。syft は管理 PC で取得します。

```
cd ~/zk
./scripts/get_syft.sh
ls ~/zk/syft
```

### 管理 PC から SSH でまとめて回収する

`scripts/collect_remote.sh` が 1 台ずつ、次を行います。

1. 対象マシンに作業用のフォルダを作る（`mktemp -d /var/tmp/vuln-collect.XXXXXX`）
2. `collect_linux.sh` と、対象マシンの CPU に合う syft を送る
3. 対象マシンで `collect_linux.sh` を root で実行する（sudo。パスワードを聞かれたら入力する）
4. 回収物を `<作業フォルダ>/inventory/` に持ってくる
5. 対象マシンの作業用のフォルダを消す

```
cd ~/zk
./scripts/collect_remote.sh ~/vuln web01 web02 ec2-user@10.0.0.5
```

ホストの一覧をファイルに書いておく場合:

```
cd ~/zk
./scripts/collect_remote.sh ~/vuln $(cat ~/vuln/hosts.txt)
```

| 環境変数 | 内容 | 例 |
|---|---|---|
| `SSH_OPTS` | ssh と scp に渡すオプション（ユーザー名は `user@host` で書く） | `SSH_OPTS="-i ~/.ssh/key.pem -o ProxyJump=bastion"` |
| `REMOTE_BASE` | 対象マシンで作業用のフォルダを作る場所（既定 `/var/tmp`。noexec なら変える） | `REMOTE_BASE=/opt` |
| `COLLECT_ENV` | `collect_linux.sh` に渡す環境変数（下の表） | `COLLECT_ENV="SYFT_TIMEOUT_SEC=3600"` |

終了コード: 0 = すべて成功、2 = 回収できなかったマシンがある（最後に一覧を出す）。

スクリプトを使わない場合の 1 行（1 台ぶん。`H=` の後を対象マシンの名前にする）:

```
cd ~/zk && H=web01 && D=$(ssh $H mktemp -d /var/tmp/vuln-collect.XXXXXX) && scp collectors/collect_linux.sh syft/syft_* $H:$D/ && ssh -t $H sudo bash $D/collect_linux.sh; scp -r "$H:$D/out/*" ~/vuln/inventory/; ssh $H rm -rf $D
```

### 対象マシンで直接回収する（SSH で入れない場合）

`~/zk/collectors/collect_linux.sh` と `~/zk/syft/` の中のファイルを、対象マシンの `/opt/vuln-collect` に運び、対象マシンで実行します。

```
cd /opt/vuln-collect
sudo bash ./collect_linux.sh
tar -czf ~/inventory-$(hostname).tar.gz -C /opt/vuln-collect/out .
sudo rm -rf /opt/vuln-collect
```

`~/inventory-<ホスト名>.tar.gz` を管理 PC に運び、`cd ~/vuln/inventory && tar -xzf ~/inventory-<ホスト名>.tar.gz` で展開します。運んだら対象マシンの tar.gz は消します。

### 動きとオプション

- 出力: `out/<ホスト名>/` に `cdx_syft.json`（SBOM）、`os_info.json`、`collect.log`。sudo で実行すると、`out` は実行した人の持ち物になります（sudo なしで持ち出し・削除ができる）。
- root で実行します。root でないと読めないフォルダの中身が漏れます。
- チェックサムが合わなければ syft を実行しません。チェックサムが無いときも止めるには `REQUIRE_SYFT_CHECKSUM=1` を付けます。
- NFS などのネットワーク上の領域と、コンテナの保存領域は走査しません。
- EMR はクラスタの動作中に、マスター 1 台とコア 1 台で実行します。
- 終了コード: 0 = 成功、1 = 出力先を作れない、3 = syft の失敗（`os_info.json` は出る）、4 = 空き容量不足。

| 環境変数 | 既定 | 内容 |
|---|---|---|
| `SYFT_TIMEOUT_SEC` | 10800 | syft を打ち切るまでの秒数 |
| `SYFT_MEMORY_LIMIT` | 1GiB | syft のメモリの目安（`GOMEMLIMIT`。上限ではない） |
| `LOW_PRIORITY` | 1 | 0 で通常の優先度 |
| `MIN_FREE_MB` | 500 | 必要な空き容量 |
| `EXTRA_EXCLUDES` | | 走査から外すフォルダ（空白区切り。例 `./data/** ./backup/**`） |

その他はスクリプト冒頭のコメントにあります。直接実行するときは `sudo SYFT_TIMEOUT_SEC=3600 bash ./collect_linux.sh` のように付けます。

### syft だけで回収する場合

syft が作った CycloneDX のファイルだけでも照合できます。OS は SBOM から判別します。

```
cd /opt/vuln-collect
tar -xzf syft_*_linux_amd64.tar.gz syft
sudo SYFT_CHECK_FOR_APP_UPDATE=false ./syft scan dir:/ --exclude './proc/**' --exclude './sys/**' --exclude './dev/**' --exclude './run/**' --exclude './tmp/**' --exclude './var/lib/docker/**' --exclude './var/lib/containerd/**' -o cyclonedx-json=cdx_syft.json
```

- 管理 PC では `<作業フォルダ>/inventory/<サーバー名>/cdx_syft.json` に置きます。
- この方法では、syft が `/tmp` やホームフォルダに一時ファイルを残すことがあります。
- ネットワーク上の領域は自動で除外されません。`findmnt -t nfs,nfs4,cifs,fuse.s3fs,lustre -o TARGET` で確かめて `--exclude` に足します。
- 取れないもの: EMR のリリースラベル、syft の失敗の記録。

## Windows

使うもの: `collectors/collect_win.ps1` だけです。対象マシンの `C:\vuln-collect` に運び、**管理者の PowerShell** で実行します。

```
cd C:\vuln-collect
powershell -ExecutionPolicy Bypass -File .\collect_win.ps1
Compress-Archive -Path .\out\* -DestinationPath "$HOME\inventory-$env:COMPUTERNAME.zip"
cd C:\
Remove-Item -Recurse -Force C:\vuln-collect
```

`inventory-<ホスト名>.zip` を管理 PC に運び、作業フォルダの `inventory` に展開します（Linux: `cd ~/vuln/inventory && unzip ~/inventory-<ホスト名>.zip`、Windows: `Expand-Archive $HOME\inventory-<ホスト名>.zip -DestinationPath $HOME\vuln\inventory`）。運んだら対象マシンの zip は消します。

アプリを別の場所に置いている場合は、走査するフォルダを指定します。

```
cd C:\vuln-collect
powershell -ExecutionPolicy Bypass -File .\collect_win.ps1 -ScanRoots 'D:\apps','E:\hulft'
```

- 出力: `out\<ホスト名>\` に `inventory.json`、`collect.log`。
- 既定の走査対象は `Program Files`、`Program Files (x86)`、`ProgramData` です。**アプリが他の場所にあれば `-ScanRoots` か `-AllDrives`（固定ドライブすべて）を付けます。**
- 取得するもの: OS のビルド番号、適用済み KB、インストール済みソフト、exe / dll の版、jar / war / ear の中身、Python・npm・NuGet のパッケージ、実行中のプロセスの場所。
- その他の引数: `-NormalPriority`（通常の優先度）、`-MinFreeMB`、`-SkipDll`（dll を読まない）。
- 終了コード: 0 = 成功、4 = 空き容量不足。

## 商用ソフト（HULFT、DataMagic など）

脆弱性の情報に無いので、このツールでは判定できません。製品の告知で人が確かめます。
