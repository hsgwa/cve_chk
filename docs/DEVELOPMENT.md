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

## リポジトリを移す

リポジトリの場所は `pyproject.toml` の `[project.urls] Repository` が基準です。文書のリンク（スマホでも開けるよう絶対 URL で書いている）、ツールが表示する URL、テストの基準も、ここと同じ URL を使います。移すときは `tools/set_repository.py` でまとめて書き換えます。

```
cd <このリポジトリ>
python tools/set_repository.py --url https://github.com/<組織>/<リポジトリ> --copyright "<会社名>" --dry-run
python tools/set_repository.py --url https://github.com/<組織>/<リポジトリ> --copyright "<会社名>"
pytest
```

会社のリポジトリへの移行の全手順（履歴を移さずに 1 コミットで送る、CI とリリースを作り直す、確かめる一覧）は [CLAUDE.md](https://github.com/hsgwa/cve_chk/blob/main/CLAUDE.md) の「会社のリポジトリへの移行の手順」にあります。
