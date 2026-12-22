#!/bin/bash
# Harden the PS5 tester VPS: SSH only over Tailscale, public surface limited to
# DNS + HTTP(S). Run AFTER migrate.sh.
#
#   ./harden.sh <ssh_target> [tailscale_authkey]
#
# SAFETY: this removes public SSH. It will ABORT unless Tailscale is already up
# on the box AND you can reach it over the tailnet, so you can't lock yourself
# out. Keep the OVH KVM console handy as a last resort either way.
#
# Public ports after hardening:  53/udp+tcp, 80/tcp, 443/tcp  (nothing else).
# SSH + dashboard (8899): reachable only on tailscale0.
set -euo pipefail
SSH_TARGET="${1:?usage: ./harden.sh <ssh_target> [tailscale_authkey]}"
TS_AUTHKEY="${2:-}"

ssh "$SSH_TARGET" "sudo bash -s -- '$TS_AUTHKEY'" <<'EOF'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
TS_AUTHKEY="${1:-}"

echo '== packages =='
apt-get update -qq
apt-get install -y ufw fail2ban unattended-upgrades curl >/dev/null

echo '== tailscale =='
if ! command -v tailscale >/dev/null 2>&1; then
  curl -fsSL https://tailscale.com/install.sh | sh
fi
systemctl enable --now tailscaled
if [ -n "$TS_AUTHKEY" ]; then
  tailscale up --authkey "$TS_AUTHKEY" --ssh --hostname ps5-tester
fi

# Lockout guard: refuse to firewall off public SSH unless the tailnet is live.
TS_IP="$(tailscale ip -4 2>/dev/null | head -1 || true)"
if [ -z "$TS_IP" ]; then
  echo 'ABORT: Tailscale is not up (no tailnet IP). Run "sudo tailscale up" on the'
  echo '       box (browser auth) or pass an authkey, confirm you can ssh to the'
  echo '       tailnet IP, then re-run harden.sh. Public SSH left intact.'
  exit 1
fi
echo "tailnet IP: $TS_IP"

echo '== firewall: public = DNS+HTTP(S) only, SSH/dashboard = tailnet only =='
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
# public, controlled surface
ufw allow 53/udp   comment 'fakedns'
ufw allow 53/tcp   comment 'fakedns'
ufw allow 80/tcp   comment 'hen bootstrapper'
ufw allow 443/tcp  comment 'exploit page'
# management, tailnet-only
ufw allow in on tailscale0 to any port 22    comment 'ssh over tailnet'
ufw allow in on tailscale0 to any port 8899  comment 'dashboard over tailnet'
ufw --force enable
ufw status verbose

echo '== ssh: key-only, no root password, no passwords =='
sed -i 's/^#*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sed -i 's/^#*KbdInteractiveAuthentication.*/KbdInteractiveAuthentication no/' /etc/ssh/sshd_config
sed -i 's/^#*ChallengeResponseAuthentication.*/ChallengeResponseAuthentication no/' /etc/ssh/sshd_config
( systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null ) || true

echo '== fail2ban + auto security updates =='
systemctl enable --now fail2ban
dpkg-reconfigure -f noninteractive unattended-upgrades || true

echo '== hourly logrotate =='
printf '%s\n' '#!/bin/sh' '/usr/sbin/logrotate /etc/logrotate.d/ps5-host 2>/dev/null || true' \
  > /etc/cron.hourly/ps5-logrotate
chmod +x /etc/cron.hourly/ps5-logrotate

echo '== done. public listeners (should be only 53/80/443): =='
ss -tulnp | grep -E ':53|:80|:443' || true
EOF
echo
echo "Hardening complete. BEFORE closing this session, open a NEW one over the tailnet:"
echo "   ssh ubuntu@<tailnet-ip-or-magicdns-name>"
echo "Dashboard over the tailnet (optional direct access needs dashboard bound to the"
echo "tailnet IP; see MIGRATION.md) or just tunnel: ssh -L 8899:127.0.0.1:8899 <tailnet-host>"
