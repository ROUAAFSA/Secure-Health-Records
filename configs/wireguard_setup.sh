#!/bin/bash
# Run ON the web EC2 (as root): sudo bash wireguard_setup.sh
# Creates a WireGuard server (10.8.0.1) and ONE admin client (10.8.0.2). Prints the client config to paste
# into the WireGuard app on your laptop. After it works, close public SSH:  python setup_infra.py --revoke-ssh
set -euo pipefail
dnf install -y wireguard-tools || {
  echo "wireguard-tools not in the repo: building from source"
  dnf install -y git make gcc
  git clone https://git.zx2c4.com/wireguard-tools /tmp/wg-tools && make -C /tmp/wg-tools/src install
}
umask 077
mkdir -p /etc/wireguard && cd /etc/wireguard
wg genkey | tee server.key | wg pubkey > server.pub
wg genkey | tee admin.key  | wg pubkey > admin.pub
IFACE=$(ip route | awk '/default/ {print $5; exit}')
PUBIP=$(curl -s -H "X-aws-ec2-metadata-token: $(curl -s -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')" http://169.254.169.254/latest/meta-data/public-ipv4)
cat > wg0.conf <<CONF
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = $(cat server.key)

[Peer]
# cloud admin laptop
PublicKey = $(cat admin.pub)
AllowedIPs = 10.8.0.2/32
CONF
systemctl enable --now wg-quick@wg0
echo
echo "=== Paste this into the WireGuard app on the admin laptop ==="
cat <<CLIENT
[Interface]
Address = 10.8.0.2/24
PrivateKey = $(cat admin.key)

[Peer]
PublicKey = $(cat server.pub)
Endpoint = ${PUBIP}:51820
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
CLIENT
echo "=== Then, with the tunnel up:  ssh -i clinic-key.pem ec2-user@10.8.0.1 ==="
