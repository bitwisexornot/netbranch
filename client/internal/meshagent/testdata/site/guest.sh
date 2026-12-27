#!/bin/bash
# guest.sh|client/internal/meshagent/testdata/site/guest.sh|rev 5.0.1
# Isolated Debian guest only. The two application hosts are separate
# Linux network namespaces behind the locally installed station.
set -euo pipefail
test "$EUID" = 0
test "$(systemd-detect-virt --vm)" = qemu
test -f /run/netbranch-qemu-stage01
test -z "$(ip route show default)"
test -z "$(ip -6 route show default)"
test ! -e /etc/netbranch/station-agent.toml
test ! -e /etc/site-ssh
modprobe wireguard
modprobe veth
echo '127.0.0.1 arm-a.mesh.test arm-b.mesh.test' >>/etc/hosts
echo '10.0.2.20 db.local' >>/etc/hosts
echo 1 >/proc/sys/net/ipv4/ip_forward
./mesh.test -test.v -test.run '^TestOpenSSHIngress$'
./manager.test -test.v -test.run '^Test(SiteManager|OpenSSHRule)$'
bash prepare
(cd /; sha256sum -c --quiet /usr/share/doc/netbranch-mesh-agent/SHA256SUMS)
useradd --system --shell /usr/sbin/nologin site-browser
useradd -m -s /bin/sh -p '*' site-operator
install -d -m755 /run/site-pins /run/sshd /etc/site-ssh /var/lib/xkb
install -d -m700 -o site-browser /run/site-browser
(
 cd /etc/site-ssh
 ssh-keygen -q -t ed25519 -N '' -f host
 ssh-keygen -q -t ed25519 -N '' -f operator
 printf 'restrict ' >authorized_keys
 cat operator.pub >>authorized_keys
 printf '172.29.1.9 ' >known_hosts
 cat host.pub >>known_hosts
 chmod 644 authorized_keys
 cat >server <<'END'
ListenAddress 172.29.1.9
HostKey /etc/site-ssh/host
PidFile /run/site-sshd.pid
AllowUsers site-operator
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AuthenticationMethods publickey
AuthorizedKeysFile /etc/site-ssh/authorized_keys
DisableForwarding yes
PermitTTY no
ForceCommand /usr/bin/id -un
END
 cat >client <<'END'
Host station-service
 HostName 172.29.1.9
 BindAddress 10.123.2.9
 User site-operator
 UserKnownHostsFile /etc/site-ssh/known_hosts
 StrictHostKeyChecking yes
 IdentitiesOnly yes
 IdentityFile /etc/site-ssh/operator
 BatchMode yes
 ConnectionAttempts 1
 ConnectTimeout 3
 RequestTTY no
 LogLevel ERROR
END
 /usr/sbin/sshd -t -f server
)
auth=/run/site-browser/.Xauthority
install -m600 -o site-browser /dev/null "$auth"
runuser -u site-browser -- xauth -f "$auth" add :71 . "$(od -An -N16 -tx1 /dev/urandom | tr -d ' ')"
/usr/lib/xorg/Xorg :71 -nolisten tcp -auth "$auth" -config "$PWD/dummy.conf" -noreset >/run/display.log 2>&1 &
display=$!
sleep 2
kill -0 "$display" || { tail -40 /run/display.log; exit 6; }
python3 -IB - <<'SYNC'
import time, socket
samples = []
with socket.create_connection(('10.0.2.21', 12345), timeout=4) as s:
    f = s.makefile('rb')
    for i in range(9):
        a = time.time_ns()
        s.sendall(b'utc\n')
        stamp = int(f.readline())
        b = time.time_ns()
        samples.append((b - a, stamp - (a + b) // 2))
rtt, delta = min(samples)
assert rtt < 100000000 and abs(delta) < 5000000000
time.clock_settime_ns(time.CLOCK_REALTIME, time.time_ns() + delta)
SYNC
echo SITE_READY
./site.test -test.v -test.timeout=420s -test.run '^TestInstalledSiteManager$' -mesh-site-guest
