#!/bin/sh
# Runs fixed commands, and hands outside values to a program as its own arguments.
echo "Content-type: text/plain"
echo

host=$(echo "$QUERY_STRING" | sed 's/^host=//')
ping -c 1 -- "$host"
sh -c 'ping -c 1 -- "$1"' _ "$host"
cmd="make build"
eval "$cmd"
eval "$(direnv hook bash)"
eval 'echo $1'
# eval "$1"

# A saved value read and written by a name built from the domain given (no arrays in sh).
domain="$1"
cert_id=$(eval echo "\$CERT_ID_${domain}")

# The run helper with a fixed command, a configured program, or the caller's own words handed on.
run() {
  eval "$@"
}
run "nginx -s reload"
run "$APACHECTL" -t
run $APACHECTL graceful
retry() {
  run "$@"
}
eval "SAVED_${domain}=\"\$cert_id\""

set_saved() {
  _key="$1"
  eval SAVED_"$_key"=
  eval "_is_set=\"\${${_key}+true}\""
}
