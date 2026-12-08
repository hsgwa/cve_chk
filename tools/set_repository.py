"""リポジトリの場所（と著作権者）を、まとめて書き換える。会社のリポジトリに移したときに使う。

    python tools/set_repository.py --url https://github.com/<組織>/<リポジトリ> [--branch main] [--copyright "<会社名>"] [--dry-run]

書き換えるもの（git で管理しているテキストファイルすべて）:
    - 今のリポジトリの URL（pyproject.toml の [project.urls] Repository）を新しい URL に。
      文書のリンク（.../blob/main/...、.../raw/main/...、.../releases）、pyproject.toml、
      src/zeijaku_kakunin/__init__.py の REPOSITORY_URL、テストの基準の URL も含む
    - --branch を付けたら、リンクの main をそのブランチ名に
    - --copyright を付けたら、LICENSE の Copyright の行

GitHub Enterprise など github.com 以外でも、URL の形（<URL>/blob/<ブランチ>/<パス>）が同じなら使える。
書き換えた後に `pytest` を実行し、リンクの検査（test_markdown_links_are_absolute_and_exist）が通ることを確かめる。
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = {".png", ".xlsx", ".xlsm", ".zip", ".gz", ".sqlite", ".jar", ".war", ".whl", ".pyz", ".exe", ".dll"}


def current_url() -> str:
    """pyproject.toml の [project.urls] Repository（Python 3.10 でも動くよう、tomllib を使わずに読む）。"""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^Repository\s*=\s*"([^"]+)"', text)
    if not match:
        raise SystemExit("pyproject.toml に [project.urls] Repository がありません")
    return match.group(1).rstrip("/")


def tracked_files() -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    return [ROOT / name for name in out.decode("utf-8").split("\0") if name]


def main() -> int:
    for stream in (sys.stdout, sys.stderr):   # 英語版の Windows（cp1252）でも日本語の表示で止まらない
        stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True, help="新しいリポジトリの URL（例 https://github.com/acme/zk）")
    parser.add_argument("--branch", help="文書のリンクに使うブランチ（既定は main のまま）")
    parser.add_argument("--copyright", help="LICENSE の著作権者（例 \"Acme Corporation\"）")
    parser.add_argument("--dry-run", action="store_true", help="書き換えずに、変わるファイルと件数だけを表示する")
    args = parser.parse_args()

    old = current_url()
    new = args.url.rstrip("/")
    if not re.match(r"^https?://[^/\s]+/[^/\s]+/[^/\s]+$", new):
        print(f"URL は https://<ホスト>/<組織>/<リポジトリ> の形で指定してください: {new}", file=sys.stderr)
        return 2
    changed = 0
    for path in tracked_files():
        if path.suffix.lower() in BINARY or not path.is_file():
            continue
        raw = path.read_bytes()
        bom = raw.startswith(b"\xef\xbb\xbf")
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue
        updated = text.replace(old + "/", new + "/").replace(f'"{old}"', f'"{new}"').replace(old + ")", new + ")")
        if args.branch and args.branch != "main":
            updated = re.sub(re.escape(new) + r"/(blob|raw|tree)/main/", lambda m: f"{new}/{m.group(1)}/{args.branch}/", updated)
        if args.copyright and path.name == "LICENSE":
            updated = re.sub(r"(?m)^Copyright (\d{4}) .*$", lambda m: f"Copyright {m.group(1)} {args.copyright}", updated)
        if updated == text:
            continue
        changed += 1
        count = sum(text.count(s) for s in (old + "/", f'"{old}"', old + ")"))
        print(f"{path.relative_to(ROOT)}: {count} 箇所")
        if not args.dry_run:
            data = updated.encode("utf-8")
            path.write_bytes((b"\xef\xbb\xbf" if bom else b"") + data)
    left = [p.relative_to(ROOT) for p in tracked_files()
            if p.suffix.lower() not in BINARY and p.is_file() and old.encode() in p.read_bytes()]
    if args.dry_run:
        print(f"（試しに実行）書き換わるファイル: {changed} 件。{old} → {new}")
    else:
        print(f"書き換えたファイル: {changed} 件。{old} → {new}")
        if left:
            print("まだ古い URL が残っているファイル: " + "、".join(map(str, left)), file=sys.stderr)
            return 1
        print("次に pytest を実行して、文書のリンクの検査が通ることを確かめてください。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
