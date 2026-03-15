#!/bin/bash
echo ""
echo "  ████  LAN VAULT v5  ████"
echo ""
PYTHON=""
for cmd in python3 python3.13 python3.12 python3.11 python3.10; do
    if command -v "$cmd" &>/dev/null; then PYTHON="$cmd"; break; fi
done
[ -z "$PYTHON" ] && echo "[ERROR] Không tìm thấy Python 3! Cài: sudo apt install python3 python3-venv python3-full" && exit 1
echo "[OK] $($PYTHON --version)"

get_env(){ grep -E "^$1=" .env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'; }
UPLOAD_DIR=$(get_env UPLOAD_DIR); DOWNLOAD_DIR=$(get_env DOWNLOAD_DIR); PORT=$(get_env PORT)
UPLOAD_DIR=${UPLOAD_DIR:-./uploads}; DOWNLOAD_DIR=${DOWNLOAD_DIR:-./downloads}; PORT=${PORT:-8000}
mkdir -p "$UPLOAD_DIR" 2>/dev/null; mkdir -p "$DOWNLOAD_DIR" 2>/dev/null
echo "[OK] Upload : $UPLOAD_DIR"
echo "[OK] Library: $DOWNLOAD_DIR"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"
if [ ! -f "$VENV_DIR/bin/activate" ]; then
    echo "[INFO] Tạo virtual environment..."
    $PYTHON -m venv "$VENV_DIR" || { echo "[ERROR] Cài: sudo apt install python3-venv python3-full"; exit 1; }
fi
source "$VENV_DIR/bin/activate"
echo "[INFO] Cài thư viện..."
pip install -r "$SCRIPT_DIR/requirements.txt" -q --disable-pip-version-check || exit 1
echo "[OK] Sẵn sàng!"

LOCAL_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo ""
echo "  ┌─────────────────────────────────────┐"
printf "  │  Local   : http://localhost:%-8s  │\n" "$PORT"
[ -n "$LOCAL_IP" ] && printf "  │  LAN     : http://%-19s  │\n" "${LOCAL_IP}:${PORT}"
echo "  │  Monitor : /monitor                 │"
echo "  │  Bảo mật : /security                │"
echo "  │  Ctrl+C để dừng                     │"
echo "  └─────────────────────────────────────┘"
echo ""
cd "$SCRIPT_DIR" && python server.py
