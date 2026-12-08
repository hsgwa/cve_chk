#!/usr/bin/env bash
# =============================================================================
# collect_remote.sh - Linux の対象マシンから、SSH で回収物を集める（Linux の管理 PC で実行）
#
#   ./scripts/collect_remote.sh <作業フォルダ> <ホスト> [<ホスト> ...]
#   ./scripts/collect_remote.sh ~/vuln web01 ec2-user@10.0.0.5
#   ./scripts/collect_remote.sh ~/vuln $(cat hosts.txt)
#
# 1 台ごとに次を行う（対象マシンに残すものは無い）:
#   1. 対象マシンに作業用のフォルダを作る（mktemp -d /var/tmp/vuln-collect.XXXXXX）
#   2. collect_linux.sh と、対象マシンの CPU に合う syft（ツールのフォルダの syft/）を送る
#   3. 対象マシンで collect_linux.sh を root で実行する（sudo。パスワードを聞かれたら入力する）
#   4. 回収物（out/<ホスト名>/）を <作業フォルダ>/inventory/ に持ってくる
#   5. 対象マシンの作業用のフォルダを消す
#
# 先に ./scripts/get_syft.sh で syft を取得しておく。
#
# 環境変数:
#   SSH_OPTS     ssh と scp に渡すオプション（例 "-i ~/.ssh/key.pem -o ProxyJump=bastion"）。
#                ユーザー名は user@host の形で書く
#   REMOTE_BASE  対象マシンで作業用のフォルダを作る場所（既定 /var/tmp。noexec なら /opt などにする）
#   COLLECT_ENV  collect_linux.sh に渡す環境変数（例 "EXTRA_EXCLUDES=./data/** SYFT_TIMEOUT_SEC=3600"）
#
# 終了コード: 0 = すべて成功、2 = 回収できなかったマシンがある
# =============================================================================
set -u

if [ $# -lt 2 ]; then
  echo "使い方: $0 <作業フォルダ> <ホスト> [<ホスト> ...]" >&2
  exit 2
fi
BASE_DIR="$1"; shift
TOOL_DIR="$(cd "$(dirname "$0")/.." && pwd)"
INVENTORY_DIR="$BASE_DIR/inventory"
SYFT_DIR="$TOOL_DIR/syft"
REMOTE_BASE="${REMOTE_BASE:-/var/tmp}"
COLLECT_ENV="${COLLECT_ENV:-}"
# shellcheck disable=SC2206  # SSH_OPTS は空白で区切って渡す
SSH=(${SSH:-ssh} ${SSH_OPTS:-})
# shellcheck disable=SC2206
SCP=(${SCP:-scp} ${SSH_OPTS:-})

mkdir -p "$INVENTORY_DIR" || exit 2
if ! ls "$SYFT_DIR"/syft_*_checksums.txt >/dev/null 2>&1; then
  echo "syft がありません: $SYFT_DIR。先に ./scripts/get_syft.sh を実行してください" >&2
  exit 2
fi

FAILED=()
for host in "$@"; do
  echo "==== $host ===="
  # 1. 作業用のフォルダ（と CPU の種類）
  info="$("${SSH[@]}" "$host" "uname -m; mktemp -d '$REMOTE_BASE/vuln-collect.XXXXXX'")" || { FAILED+=("$host（接続できない）"); continue; }
  arch="$(printf '%s\n' "$info" | sed -n 1p)"
  dir="$(printf '%s\n' "$info" | sed -n 2p)"
  case "$dir" in
    "$REMOTE_BASE"/vuln-collect.??????) ;;
    *) FAILED+=("$host（作業用のフォルダを作れない: $dir）"); continue ;;
  esac
  case "$arch" in
    x86_64|amd64) syft_arch=amd64 ;;
    aarch64|arm64) syft_arch=arm64 ;;
    *) syft_arch="$arch" ;;
  esac
  cleanup() { "${SSH[@]}" "$host" "rm -rf -- '$dir' 2>/dev/null || sudo -n rm -rf -- '$dir'" \
                || echo "注意: $host の $dir を消せませんでした。対象マシンで sudo rm -rf $dir を実行してください" >&2; }

  # 2. 回収スクリプトと syft を送る
  if ! "${SCP[@]}" -q "$TOOL_DIR/collectors/collect_linux.sh" "$SYFT_DIR"/syft_*_checksums.txt \
       "$SYFT_DIR"/syft_*_linux_"$syft_arch".tar.gz "$host:$dir/"; then
    FAILED+=("$host（送れない。syft_*_linux_$syft_arch.tar.gz はあるか）"); cleanup; continue
  fi

  # 3. 回収（root で。sudo のパスワードを聞かれたら入力する）
  run="env $COLLECT_ENV bash '$dir/collect_linux.sh'"
  "${SSH[@]}" -t "$host" "if [ \"\$(id -u)\" -eq 0 ]; then $run; else sudo $run; fi"
  code=$?

  # 4. 回収物を持ってくる（syft が失敗した場合（終了コード 3）も、OS の情報があるので持ってくる）
  if [ "$code" -eq 0 ] || [ "$code" -eq 3 ]; then
    if "${SCP[@]}" -q -r "$host:$dir/out/*" "$INVENTORY_DIR/"; then
      [ "$code" -eq 3 ] && FAILED+=("$host（syft が失敗。回収物の collect.log を見る）")
    else
      FAILED+=("$host（回収物を持ってこられない）")
    fi
  else
    FAILED+=("$host（回収スクリプトの終了コード $code）")
  fi

  # 5. 対象マシンの作業用のフォルダを消す
  cleanup
done

echo "==== 結果 ===="
echo "回収物: $INVENTORY_DIR"
if [ ${#FAILED[@]} -gt 0 ]; then
  printf '失敗: %s\n' "${FAILED[@]}"
  exit 2
fi
echo "すべて成功（$# 台）"
