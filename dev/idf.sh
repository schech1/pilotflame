#!/usr/bin/env bash
# Runs idf.py from a local ESP-IDF installation (native, faster than Docker).
# IDF_ACTIVATE may point to an EIM activation script (default: v5.5.1).
ACT="${IDF_ACTIVATE:-$HOME/.espressif/tools/activate_idf_v5.5.1.sh}"
if [[ -z "${IDF_PATH:-}" ]]; then
  OLDPATH="$PATH"
  while IFS='=' read -r k v; do
    [[ "$k" =~ ^[A-Z_]+$ && "$k" != SYSTEM_PATH ]] && export "$k=$v"
  done < <(bash "$ACT" -e)
  export PATH="$PATH:$OLDPATH"
fi
exec "$IDF_PYTHON_ENV_PATH/bin/python" "$IDF_PATH/tools/idf.py" "$@"
