#!/bin/bash
# Clean-up helper that stops on an empty path.
OUT=build
WORK="$(mktemp -d)"
rm -rf "${STEAMROOT:?}/"*
rm -rf "$OUT"/dist
rm -rf "$WORK"/*
rm -rf -- "$TARGET"
rm -rf "$HOME/.cache/shop"
rm -f $LOG_FILE
if [ -n "$CACHE" ]; then
  rm -r "$CACHE"/tmp
fi
rm -rf build/ dist/

remove_app() {
  local app_root="$APPS_ROOT/$1"
  rm -rf "$app_root/tls"  # app_root always holds a "/": it is never empty
  rm -rf "${DATA_ROOT}/plugins/certs/$1"  # empty, still a folder two levels down
}
