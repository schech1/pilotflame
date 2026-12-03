#!/usr/bin/env bash
# Builds the platform-independent firmware core (ghcore) for the host:
#   build/host/libghcore.(dylib|so)   – used by the Python integration tests via ctypes
#   build/host/fuzz_hub               – ASan/UBSan random fuzzer for the hub parser
set -euo pipefail
DEV="$(cd "$(dirname "$0")/../.." && pwd)"; ROOT="$(dirname "$DEV")"
OUT="$ROOT/build/host"; mkdir -p "$OUT"
CJSON="${CJSON_DIR:-}"
if [[ -z "$CJSON" ]]; then
  for c in "${IDF_PATH:-}/components/json/cJSON" "$HOME/.espressif/v5.5.1/esp-idf/components/json/cJSON" /opt/esp/idf/components/json/cJSON; do
    [[ -f "$c/cJSON.c" ]] && CJSON="$c" && break
  done
fi
[[ -f "$CJSON/cJSON.c" ]] || { echo "cJSON not found (set CJSON_DIR)"; exit 1; }
SODIUM_CFLAGS="$(pkg-config --cflags libsodium 2>/dev/null || echo -I/opt/homebrew/include)"
SODIUM_LIBS="$(pkg-config --libs libsodium 2>/dev/null || echo "-L/opt/homebrew/lib -lsodium")"
SRC="$ROOT/firmware/components/ghcore/gh_noise.c $ROOT/firmware/components/ghcore/gh_hub.c $ROOT/firmware/components/ghcore/gh_vault.c $ROOT/firmware/components/ghcore/gh_rendezvous.c $ROOT/firmware/components/ghcore/gh_notify.c $CJSON/cJSON.c"
INC="-I$ROOT/firmware/components/ghcore/include -I$CJSON"
CC="${CC:-cc}"
WARN="-Wall -Wextra -Werror -Wno-unused-parameter -Wno-missing-field-initializers -Wno-deprecated-declarations"
EXT=so; [[ "$(uname)" == Darwin ]] && EXT=dylib
$CC -std=c11 -O1 -g -fPIC -shared $WARN $INC $SODIUM_CFLAGS $SRC $SODIUM_LIBS -o "$OUT/libghcore.$EXT"
$CC -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer $WARN $INC $SODIUM_CFLAGS \
    $SRC "$DEV/tests/fuzzing/fuzz_hub.c" $SODIUM_LIBS -o "$OUT/fuzz_hub"
echo "built: $OUT/libghcore.$EXT $OUT/fuzz_hub"
