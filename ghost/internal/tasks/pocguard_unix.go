//go:build !windows

package tasks

// curlGuard stands in front of curl on the script's PATH.
const curlGuard = `#!/bin/bash
dir=${0%/bin/curl}
block() { echo "$1" >> "$dir/blocked"; echo "blocked: $1" >&2; exit 97; }
n=0; [ -f "$dir/count" ] && read -r n < "$dir/count"; n=$((n+1)); echo "$n" > "$dir/count"
[ "$n" -le ` + guardRequests + ` ] || block "more than ` + guardRequests + ` curl requests"
method() { case "${1^^}" in GET|HEAD|OPTIONS) ;; *) block "curl tried to send a ${1:0:20} request" ;; esac; }
next=
for a in "$@"; do
  case "$next" in
    method) method "$a"; next=; continue ;;
    value) next=; continue ;;
  esac
  case "$a" in
    --request) next=method ;;
    --request=*) method "${a#*=}" ;;
    --data*|--form*|--json*|--upload-file*|--config*|--user|--user=*|--next|--retry*) block "curl ${a%%=*}" ;;
    --output|--write-out|--max-time|--header|--dump-header|--connect-timeout|--range|--max-redirs|--tls-max|--url|--user-agent) next=value ;;
    --*) ;;
    -?*)
      rest=${a#-}
      while [ -n "$rest" ]; do
        c=${rest:0:1}; rest=${rest:1}
        case "$c" in
          X) if [ -n "$rest" ]; then method "$rest"; else next=method; fi; break ;;
          d|F|T|K|u) block "curl -$c" ;;
          o|w|m|H|D|r|A|e|b|c|E|x|y|Y|z|C|P|Q|t|U) [ -n "$rest" ] || next=value; break ;;
        esac
      done ;;
  esac
done
exec /usr/bin/curl -q "$@"
`
