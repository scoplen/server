#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
set -eu

mkdir -p /run/sshd /run/governed-ssh
cd /run/governed-ssh
cp /fixture/ca.pub /fixture/certificate.pub /fixture/principals .
if test "${1:-}" = "--key-stdin"; then
    (umask 077 && cat > device-key)
else
    cp /fixture/device-key .
fi
chmod 600 device-key
chmod 644 ca.pub certificate.pub principals
ssh-keygen -q -t ed25519 -N '' -f host-key
printf '[127.0.0.1]:2222 %s\n' "$(cat host-key.pub)" > known_hosts
cat > sshd_config <<'CONFIG'
Port 2222
ListenAddress 127.0.0.1
HostKey /run/governed-ssh/host-key
AuthorizedKeysFile none
AuthorizedPrincipalsFile /run/governed-ssh/principals
TrustedUserCAKeys /run/governed-ssh/ca.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin no
AllowUsers deploy
Subsystem sftp internal-sftp
CONFIG
if test "${1:-}" = "--key-stdin"; then
    cp /fixture/initial.krl active.krl
    printf 'RevokedKeys /run/governed-ssh/active.krl\n' >> sshd_config
fi
/usr/sbin/sshd -t -f sshd_config
/usr/sbin/sshd -D -e -f sshd_config > sshd.log 2>&1 &
server=$!
trap 'ssh -F ssh_config -S control.sock -O exit acceptance 2>/dev/null || true; kill "$server" 2>/dev/null || true' EXIT HUP INT TERM

cat > ssh_config <<'CONFIG'
Host acceptance
    HostName 127.0.0.1
    Port 2222
    User deploy
    IdentityFile /run/governed-ssh/device-key
    CertificateFile /run/governed-ssh/certificate.pub
    IdentitiesOnly yes
    BatchMode yes
    PreferredAuthentications publickey
    StrictHostKeyChecking yes
    UserKnownHostsFile /run/governed-ssh/known_hosts
    GlobalKnownHostsFile /dev/null
    ConnectTimeout 5
CONFIG
attempt=0
until ssh -F ssh_config -S control.sock -MNf acceptance; do
    attempt=$((attempt + 1))
    test "$attempt" -lt 30
    kill -0 "$server"
    sleep 0.1
done
touch /fixture/connected
attempt=0
until test -f /fixture/offboarded; do
    attempt=$((attempt + 1))
    test "$attempt" -lt 300
    sleep 0.1
done
ssh -F ssh_config -S control.sock -O check acceptance
ssh -F ssh_config -S control.sock -o ProxyCommand=false acceptance true
ssh -F ssh_config acceptance true
printf 'ls\n' | sftp -F ssh_config -b - acceptance >/dev/null
printf 'Verified established SSH, new SSH and SFTP with the already-issued certificate.\n'
if test "${1:-}" = "--key-stdin"; then
    touch /fixture/usable
    attempt=0
    until test -f /fixture/install; do
        attempt=$((attempt + 1))
        test "$attempt" -lt 2400
        kill -0 "$server"
        sleep 0.1
    done
    # Publication alone cannot affect a direct host still using its previous list.
    ssh-keygen -Q -f active.krl certificate.pub >/dev/null
    ssh -F ssh_config acceptance true
    printf 'ls\n' | sftp -F ssh_config -b - acceptance >/dev/null
    cp /fixture/revoked.krl replacement.krl
    if ssh-keygen -Q -f replacement.krl certificate.pub > key-check 2>&1; then
        exit 1
    fi
    grep -q 'REVOKED' key-check
    mv replacement.krl active.krl
    /usr/sbin/sshd -t -f sshd_config
    if ssh -F ssh_config acceptance true > new-ssh 2>&1; then
        exit 1
    fi
    grep -q 'Permission denied' new-ssh
    if printf 'ls\n' | sftp -F ssh_config -b - -N acceptance > new-sftp 2>&1; then
        exit 1
    fi
    grep -q 'Permission denied' new-sftp
    ssh -F ssh_config -S control.sock -O check acceptance
    ssh -F ssh_config -S control.sock -o ProxyCommand=false acceptance true
    touch /fixture/enforced
fi
