#!/usr/bin/env bash
# نصب یک‌مرحله‌ای و کامل پیش‌نیازهای Xray Proxy Engine v86 روی Android 15/16 بدون روت (Termux)
# سازگار با آخرین نسخه Python 3.14 (بسته بومی python) و همچنین Python 3.11 (tur-repo)
# شامل Rust/Maturin + c-ares برای بیلد بومی orjson و aiodns (با Fallback خودکار به حالت سبک Pure-Python)
set -euo pipefail

echo "[*] Updating Termux packages & enabling tur-repo..."
pkg update && pkg upgrade -y
pkg install -y tur-repo || true

echo "[*] Installing latest Termux Python (3.14/3.13/3.12), Rust/Maturin, c-ares, SSL/SQLite & sing-box..."
pkg install -y \
  python python-pip rust maturin binutils clang c-ares libffi pkg-config \
  cmake make ninja openssl zlib sqlite ca-certificates patchelf git curl unzip sing-box \
  || pkg install -y \
  python python-pip python3.11 rust maturin binutils clang c-ares libffi pkg-config \
  cmake make ninja openssl zlib sqlite ca-certificates patchelf git curl unzip

PY_BIN="$(command -v python3.14 || command -v python3 || command -v python || command -v python3.11)"
echo "[*] Using Python binary: ${PY_BIN} ($(${PY_BIN} --version))"

# نکته حیاتی Termux: هرگز pip را دستی upgrade نکنید تا بسته پچ‌شده Termux خراب نشود
export PYCARES_USE_SYSTEM_LIB=1
export ANDROID_API_LEVEL=24
export CARGO_BUILD_TARGET="$(rustc -Vv 2>/dev/null | awk '/^host:/{print $2}' || true)"
export RUSTFLAGS="-C lto=no"
export CARGO_BUILD_JOBS=2

echo "[*] Installing full high-performance Python dependencies (orjson + aiodns + aiosqlite + rich)..."
if ! "${PY_BIN}" -m pip install --no-cache-dir -r requirements.txt; then
    echo "[!] Native build fallback: installing lightweight pure-Python dependencies..."
    "${PY_BIN}" -m pip install --no-cache-dir -r requirements-android.txt
fi

if [ -d "bin" ]; then
    chmod +x bin/xray* bin/sing-box* 2>/dev/null || true
fi

echo ""
echo "[OK] Android 16 / Termux setup complete (v86 — Python 3.11–3.14+)!"
echo "Tips for unrooted Android 16:"
echo "  1) Keep project in Termux internal storage (~/xray_proxy_engine), NOT /sdcard (faster SQLite WAL)."
echo "  2) Run 'termux-wake-lock' before long scans so Android 16 Doze does not pause the scan."
echo "  3) Download/update xray & sing-box automatically via:"
echo "       ${PY_BIN} main.py --install-cores"
echo "  4) Launch live Web Dashboard:"
echo "       ${PY_BIN} main.py --web"
