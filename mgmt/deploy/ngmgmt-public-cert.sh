#!/bin/sh
# Copies the browser-trusted certificate of the server's name to where ngmgmt may read it.
# Started by ngmgmt-public-cert.path at every renewal and by deploy.sh; ngmgmt sees the new
# files by itself. Usage: ngmgmt-public-cert.sh <fullchain.pem> <privkey.pem>
set -eu
src_crt=$1 src_key=$2 dst=/etc/ngmgmt
umask 077
tmp=$(mktemp -d "$dst/.public.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
# The renewal writes the key and the certificate one after the other: wait for a matching pair.
i=0
while :; do
  cp "$src_crt" "$tmp/crt"
  cp "$src_key" "$tmp/key"
  a=$(openssl x509 -in "$tmp/crt" -noout -pubkey 2>/dev/null || echo none)
  b=$(openssl pkey -in "$tmp/key" -pubout 2>/dev/null || echo other)
  [ "$a" = "$b" ] && break
  i=$((i + 1))
  [ "$i" -lt 15 ] || { echo "certificate and key do not match, nothing copied" >&2; exit 1; }
  sleep 2
done
chgrp ngmgmt "$tmp/crt" "$tmp/key"
chmod 640 "$tmp/crt" "$tmp/key"
# The key first: ngmgmt reloads the pair when the certificate file changes.
mv -f "$tmp/key" "$dst/public.key"
mv -f "$tmp/crt" "$dst/public.crt"
openssl x509 -in "$dst/public.crt" -noout -enddate
