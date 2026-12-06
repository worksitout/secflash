#!/bin/sh
# A CGI script and a helper that run what they are given.
echo "Content-type: text/plain"
echo

host=$(echo "$QUERY_STRING" | sed 's/^host=//')
eval "ping -c 1 $host"  # expect: own-sh-eval
sh -c "nslookup ${QUERY_STRING#name=}"  # expect: own-sh-eval

action="$1"
eval "$action"  # expect: own-sh-eval
bash -c "tar czf backup.tgz $@"  # expect: own-sh-eval

# A helper that runs what it is given, called with a command line built from a value that came
# back from a server.
run() {
  eval "$@"
}
owner=$(curl -s https://acme.example.com/challenge | cut -d: -f2)
run "chown -R \"$owner\" /var/www/.well-known"  # expect: own-sh-eval
