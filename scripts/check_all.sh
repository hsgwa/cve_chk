#!/usr/bin/env bash
# =============================================================================
# check_all.sh - 作業フォルダのサーバーを 1 台ずつ調べる（Linux の管理 PC 用。Windows は check_all.ps1）
#
#   1. 脆弱性データの更新（zk update。--skip-update で省略）
#   2. inventory/ の下のサーバーごとに zk check を実行する。
#      cve_list/ に CVE の一覧があれば、最も新しいファイルを使う（無くてもよい）
#   3. レポートを reports/<日付>/<サーバー名>/ に出す。前回のレポートがあれば「前回との差分」も出す
#
#   作業フォルダの構成（zk init で作れる）:
#     <作業フォルダ>/inventory/<サーバー名>/   回収物（人が置く）
#     <作業フォルダ>/cve_list/                 CVE の一覧（任意。.xlsx / .xlsm / .csv / .txt）
#     <作業フォルダ>/reports/<日付>/           レポート（自動。reports/latest.txt に最新のフォルダ名）
#     <作業フォルダ>/logs/                     実行ログ（自動。run_YYYYMMDD.log。90 日で消える）
#
#   終了コード: 0 = 成功、1 = データの更新の一部に失敗したが照合はできた、2 = 調べられなかったサーバーがある
#
# 実行（ツールのフォルダで）:
#   ./scripts/check_all.sh ~/vuln
#   ./scripts/check_all.sh ~/vuln --skip-update            # 同じ日に更新済みなら
#   ./scripts/check_all.sh ~/vuln --db-dir DIR --config FILE
# =============================================================================
set -u

usage() { echo "使い方: $0 <作業フォルダ> [--skip-update] [--db-dir DIR] [--config FILE]" >&2; exit 2; }
[ $# -ge 1 ] || usage
BASE_DIR="$1"; shift
SKIP_UPDATE=0
COMMON=()
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-update) SKIP_UPDATE=1 ;;
    --db-dir) [ $# -ge 2 ] || usage; COMMON+=(--db-dir "$2"); shift ;;
    --config) [ $# -ge 2 ] || usage; COMMON+=(--config "$2"); shift ;;
    *) usage ;;
  esac
  shift
done
KEEP_LOG_DAYS="${KEEP_LOG_DAYS:-90}"

TOOL_DIR="$(cd "$(dirname "$0")/.." && pwd)"
if [ ! -d "$BASE_DIR" ]; then
  echo "作業フォルダがありません: $BASE_DIR。先に、ツールのフォルダで ./zk init $BASE_DIR を実行してください" >&2
  exit 2
fi
BASE_DIR="$(cd "$BASE_DIR" && pwd)"
cd "$TOOL_DIR" || exit 2

# インストール不要の配布物なら同梱の zk（と Python）を使う。リポジトリなら src/ のコードを使う
if [ -f "$TOOL_DIR/zk.pyz" ]; then
  ZK=("$TOOL_DIR/zk")
else
  [ -d "$TOOL_DIR/src/zeijaku_kakunin" ] && export PYTHONPATH="$TOOL_DIR/src${PYTHONPATH:+:$PYTHONPATH}"
  ZK=("${PYTHON:-python3}" -m zeijaku_kakunin)
fi
export PYTHONUTF8=1

INVENTORY_DIR="$BASE_DIR/inventory"
CVE_LIST_DIR="$BASE_DIR/cve_list"
REPORTS_DIR="$BASE_DIR/reports"
LOG_DIR="$BASE_DIR/logs"
mkdir -p "$REPORTS_DIR" "$LOG_DIR" || exit 2
LOG_FILE="$LOG_DIR/run_$(date +%Y%m%d).log"

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE"; }
run_tool() {
  log "実行: ${ZK[*]} $*"
  "${ZK[@]}" "$@" 2>&1 | tee -a "$LOG_FILE"
  return "${PIPESTATUS[0]}"
}

log "開始: 作業フォルダ $BASE_DIR"
SERVERS=()
if [ -d "$INVENTORY_DIR" ]; then
  while IFS= read -r dir; do SERVERS+=("$dir"); done < <(find "$INVENTORY_DIR" -mindepth 1 -maxdepth 1 -type d | sort)
fi
if [ ${#SERVERS[@]} -eq 0 ]; then
  log "終了: 失敗。回収物がありません: $INVENTORY_DIR の下に、対象マシンから持ち出したホストごとのフォルダを置いてください"
  exit 2
fi

# 1. 脆弱性データの更新（全サーバーで出てくるソフトの種類をまとめて 1 回）
UPDATE_CODE=0
if [ "$SKIP_UPDATE" -eq 0 ]; then
  run_tool update --inventory-dir "$INVENTORY_DIR" ${COMMON[@]+"${COMMON[@]}"}
  UPDATE_CODE=$?
  [ "$UPDATE_CODE" -ne 0 ] && log "注意: 脆弱性データの更新に失敗したものがあります（終了コード $UPDATE_CODE）。前回のデータで照合します"
fi

# 2. CVE の一覧（任意。最も新しいファイル。Excel の一時ファイル ~$*.xlsx は除く）
CVE_LIST=""
if [ -d "$CVE_LIST_DIR" ]; then
  CVE_LIST="$(find "$CVE_LIST_DIR" -maxdepth 1 -type f \( -name '*.xlsx' -o -name '*.xlsm' -o -name '*.csv' -o -name '*.txt' \) \
    ! -name '~$*' -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n 1 | cut -d' ' -f2-)"
fi
if [ -n "$CVE_LIST" ]; then log "CVE の一覧: $(basename "$CVE_LIST")"; else log "CVE の一覧: なし（見つかった脆弱性をすべて出します）"; fi

# 3. 出力先と、前回のレポート
PREVIOUS_RUN="$(find "$REPORTS_DIR" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | tail -n 1)"
NAME="$(date +%Y-%m-%d)"
[ -e "$REPORTS_DIR/$NAME" ] && NAME="$(date +%Y-%m-%d_%H%M%S)"
RUN_DIR="$REPORTS_DIR/$NAME"

# 4. 1 台ずつ調べる
FAILED=()
for server in "${SERVERS[@]}"; do
  name="$(basename "$server")"
  args=(check "$server" --out-dir "$RUN_DIR/$name" --cache-dir "$BASE_DIR/cache" ${COMMON[@]+"${COMMON[@]}"})
  [ -n "$CVE_LIST" ] && args+=(--cve-list "$CVE_LIST")
  if [ -n "$PREVIOUS_RUN" ] && [ -f "$PREVIOUS_RUN/$name/report_vulns.csv" ]; then
    args+=(--previous "$PREVIOUS_RUN/$name")
  fi
  run_tool "${args[@]}"
  code=$?
  if [ "$code" -ne 0 ]; then FAILED+=("$name"); log "失敗: $name（終了コード $code）"; fi
done

[ -d "$RUN_DIR" ] && printf '%s\n' "$NAME" > "$REPORTS_DIR/latest.txt"
if [ ${#FAILED[@]} -gt 0 ]; then
  EXIT_CODE=2
  log "終了: 失敗。調べられなかったサーバー: ${FAILED[*]}。ログを確認してください"
else
  EXIT_CODE=0
  [ "$UPDATE_CODE" -ne 0 ] && EXIT_CODE=1
  log "終了: 成功。${#SERVERS[@]} 台。レポート: $RUN_DIR"
fi

# 古いログを消す（ログのフォルダの run_*.log だけ。レポートは証跡なので消さない）
find "$LOG_DIR" -maxdepth 1 -type f -name 'run_*.log' -mtime +"$KEEP_LOG_DAYS" -delete 2>/dev/null
exit "$EXIT_CODE"
