#!/bin/zsh
# Local Article Vault（本機文章收藏庫）WebUI 啟動腳本
# 預設綁定 127.0.0.1，連接埠可透過 PORT 環境變數調整（預設 5136）。
# 在 macOS 上可直接雙擊啟動；伺服器以 nohup 背景常駐，關閉視窗不會中斷。

set -u
export LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8

PORT="${PORT:-5136}"
if ! [[ "$PORT" =~ '^[0-9]+$' ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "錯誤：無效的 PORT 環境變數：$PORT（須為 1–65535 整數）"
  exit 1
fi

cd "$(dirname "$0")" || exit 1
DIR="$(pwd -P)"
URL="http://127.0.0.1:${PORT}/"
mkdir -p logs articles

open_browser() {
  if command -v open >/dev/null 2>&1; then
    open "$1"
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$1" >/dev/null 2>&1 &
  fi
}

if command -v lsof >/dev/null 2>&1; then
  PIDS="$(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN -t 2>/dev/null)"
  if [ -n "$PIDS" ]; then
    for P in ${(f)PIDS}; do
      CWD="$(lsof -a -p "$P" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' | head -n 1)"
      if [ -n "$CWD" ] && [ "$CWD" != "$DIR" ]; then
        echo "錯誤：port $PORT 已被其他程序（PID $P，cwd=$CWD）占用，不會結束它。請改用 PORT=<其他埠> 啟動。"
        exit 1
      fi
    done
    echo "文章收藏庫已在執行，直接開啟 $URL"
    open_browser "$URL"
    exit 0
  fi
fi

PY_BIN="$(command -v python3 || true)"
if [ -z "$PY_BIN" ] || [ ! -x "$PY_BIN" ]; then
  echo "錯誤：找不到 python3 執行檔，請先安裝 Python 3.10 以上版本。"
  exit 1
fi

if [ ! -f data/index.sqlite ] || [ ! -f data/catalog.json ]; then
  echo "找不到索引檔案，先執行 build_index.py 重建 SQLite FTS5 與目錄…"
  "$PY_BIN" build_index.py || { echo "錯誤：build_index.py 失敗，未啟動。"; exit 1; }
fi

nohup "$PY_BIN" server.py --port "$PORT" >> logs/server.log 2>&1 &
for i in {1..20}; do
  if curl -fsS "${URL}api/health" >/dev/null 2>&1; then
    echo "已啟動：$URL"
    open_browser "$URL"
    exit 0
  fi
  sleep 0.5
done

echo "錯誤：10 秒內伺服器未就緒，請查看 $DIR/logs/server.log"
exit 1
