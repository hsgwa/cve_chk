# 開発

```
pip install -e ".[dev]"
pytest
python examples/make_cve_list.py                    # サンプルの CVE の一覧を作り直す
python tools/build_portable.py --out dist           # インストール不要の配布物を作る
python tools/audit_vulndb.py --db-dir vulndb --inventory-dir inventory   # 実データの監査
```

- `examples/vulndb/` は、本物の OSV.dev / Amazon Linux のデータからサンプルに関係する記録だけを抜き出したものです（`zk update --import` で作成）。
- CI（`.github/workflows/ci.yml`）は push のたびに、単体テスト、Windows Server・Amazon Linux 2023・Ubuntu 24.04 での回収から照合まで、対象マシンに残らないことの確認、配布物の試験を行います。
- リリースを公開すると、`.github/workflows/release.yml` が配布物の zip を作って添付します。
- 図は `docs/images/*.drawio.png` です。図のデータを埋め込んだ PNG なので、draw.io でそのまま開いて編集し、同じ形式（PNG、「図のコピーを含める」をオン）で保存します。
- 変更履歴は [CHANGELOG.md](https://github.com/hsgwa/cve_chk/blob/main/CHANGELOG.md)、不具合の記録は [DEFECTS.md](https://github.com/hsgwa/cve_chk/blob/main/docs/DEFECTS.md) にあります。

## 会社のリポジトリに移す

リポジトリの場所は `pyproject.toml` の `[project.urls] Repository` が基準です。文書のリンク（スマホでも開けるよう絶対 URL で書いている）、ツールが表示する URL、テストの基準も、ここと同じ URL を使います。移すときは `tools/set_repository.py` でまとめて書き換えます。

1. 会社の GitHub（GitHub Enterprise でも可）に、空のリポジトリを作る。
2. 手元でこのリポジトリを取得し、場所と著作権者を書き換える。

   ```
   git clone <今のリポジトリの URL> zk && cd zk
   python tools/set_repository.py --url https://github.com/<組織>/<リポジトリ> --copyright "<会社名>" --dry-run   # 変わるファイルを確かめる
   python tools/set_repository.py --url https://github.com/<組織>/<リポジトリ> --copyright "<会社名>"
   python -m pip install -e ".[dev]" && pytest                                    # 文書のリンクの検査も通ること
   git commit -am "Move the repository to <組織>/<リポジトリ>"
   ```

   - 既定のブランチが `main` でなければ `--branch <名前>` を付ける（文書のリンクのブランチ名も書き換わる）。
   - ライセンス（今は MIT-0）を会社の方針に合わせて変えるなら、`LICENSE` と `pyproject.toml` の `license` を直す。
3. 新しいリポジトリに送る。

   ```
   git remote set-url origin https://github.com/<組織>/<リポジトリ>.git
   git push origin main --tags
   ```

   - これまでのコミットの作者名（個人のアカウント名）も一緒に移ります。残したくなければ、履歴を 1 つにまとめた新しいブランチを送る（`git checkout --orphan fresh && git commit -m "Initial import"` の後、`git push origin fresh:main`）。
4. 新しいリポジトリで GitHub Actions を有効にする。使う Actions は `actions/checkout`、`actions/setup-python`、`actions/upload-artifact` だけです。CI は python.org、github.com（syft と python-build-standalone）、Maven Central、OSV.dev からダウンロードするので、組織の制限で止まらないか確かめる。
5. リリースを作る（`gh release create v<版> --title v<版> --notes-file <変更点>`）。`.github/workflows/release.yml` が Linux / Windows の配布物を作って添付する。
6. 元のリポジトリは、利用者が新しい場所に移ったら、アーカイブするか消す（README の先頭に移転先を書いておくとよい）。
