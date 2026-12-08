#!/usr/bin/env bash
# =============================================================================
# get_syft.sh - Linux の回収で使う syft を取得する（管理 PC で実行。インターネット接続が要る）
#
#   ./scripts/get_syft.sh            最新の版
#   ./scripts/get_syft.sh 1.18.1     版を指定する
#
# ツールのフォルダの syft/ に、amd64 と arm64 の tar.gz と、配布元のチェックサムを置く。
# 取得したファイルはチェックサムで確かめる。古い版のファイルは消す（syft/ の中だけ）。
# プロキシは環境変数 HTTPS_PROXY で指定する。
# =============================================================================
set -eu

TOOL_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-${SYFT_VERSION:-}}"
if [ -z "$VERSION" ]; then
  latest="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/anchore/syft/releases/latest)"
  VERSION="${latest##*/v}"
fi
VERSION="${VERSION#v}"
case "$VERSION" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "syft の版が分かりません: $VERSION" >&2; exit 1 ;;
esac

DEST="$TOOL_DIR/syft"
mkdir -p "$DEST"
cd "$DEST"
base="https://github.com/anchore/syft/releases/download/v$VERSION"
for file in "syft_${VERSION}_checksums.txt" "syft_${VERSION}_linux_amd64.tar.gz" "syft_${VERSION}_linux_arm64.tar.gz"; do
  echo "取得: $file"
  curl -fsSL -o "$file.part" "$base/$file"
  mv "$file.part" "$file"
done
grep -E " syft_${VERSION}_linux_(amd64|arm64)\.tar\.gz\$" "syft_${VERSION}_checksums.txt" | sha256sum -c -
find . -maxdepth 1 -type f -name 'syft_*' ! -name "syft_${VERSION}_*" -delete
echo "完了: $DEST（syft $VERSION）"
