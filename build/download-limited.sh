#!/bin/bash -p
# Shared by the trusted CI and both mirror runners. Only the explicit HTTPS
# URL reaches curl. Never forward the caller's tokens or SSH configuration.
export PATH=/usr/bin:/bin LC_ALL=C
set -euo pipefail
[[ $# -eq 3 && "$1" =~ ^[0-9]+$ && "$1" -gt 0 ]] || exit 2
limit="$1"
output="$2"
url="$3"
part="${output}.part"
rm -f -- "$part"
if /usr/bin/python3 -I -c '
import os
import resource
import sys

limit = int(sys.argv[1])
path = sys.argv[2]
with open(path, "xb"):
    pass
resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
os.execv(sys.argv[3], sys.argv[3:])
' "$limit" "$part" /usr/bin/env -i PATH=/usr/bin:/bin \
    /usr/bin/timeout --signal=TERM --kill-after=5s 180s \
    /usr/bin/curl --disable --fail --location --silent --show-error \
      --connect-timeout 20 --max-time 120 --retry 3 --retry-delay 1 \
      --retry-all-errors --retry-max-time 150 --max-filesize "$limit" \
      --proto '=https' --proto-redir '=https' --output "$part" "$url" \
    && mv -f -- "$part" "$output"; then
  exit 0
fi
rm -f -- "$part"
exit 1
