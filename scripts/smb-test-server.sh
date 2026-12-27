#!/bin/sh
# A throwaway Samba for the Ghost's file share tests
# (ghost/internal/tasks/smb_live_test.go). CI runs it in a container, bound
# to loopback. It holds nothing real: one share open to anyone, one that
# refuses, and one hidden.
#
#   docker run -d --rm --name oddjob-smb-test -p 127.0.0.1:1445:445 \
#     -v "$PWD/scripts/smb-test-server.sh:/run.sh:ro" alpine:3 sh /run.sh
#   ODDJOB_TEST_SMB=127.0.0.1:1445 go test -run SambaLive ./internal/tasks/
set -eu
apk add --no-cache samba-server >/dev/null
mkdir -p /srv/public/reports /srv/private
echo test > /srv/public/readme.txt
chmod -R a+rX /srv
chmod 700 /srv/private
cat > /etc/samba/smb.conf <<'CONF'
[global]
  server role = standalone server
  map to guest = ${MAP_TO_GUEST}
  restrict anonymous = 0
  server min protocol = SMB2_02
  disable netbios = yes
  load printers = no
  log level = 0
[public]
  comment = Test files
  path = /srv/public
  guest ok = yes
  read only = yes
[private]
  path = /srv/private
  guest ok = no
CONF
sed -i "s/\${MAP_TO_GUEST}/${MAP_TO_GUEST:-Never}/" /etc/samba/smb.conf
exec smbd --foreground --no-process-group --debug-stdout
