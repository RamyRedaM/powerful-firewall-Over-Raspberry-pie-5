# Security model

## Threats considered

| Threat | Mitigation |
|---|---|
| Someone on the Wi-Fi changes the rules | Login required; scrypt-hashed passwords; default password banner until changed; optional TOTP; viewer role for read-only users; option to restrict the dashboard to protected admin devices (`FF_MGMT_ACCESS=admins`) |
| Password guessing | 5 failures per IP in 5 minutes, then a 5 minute lockout; every attempt logged |
| Session theft / CSRF | Random 256-bit session tokens (only SHA-256 stored), HttpOnly + SameSite=Strict + Secure cookies, 30 min idle / 12 h absolute expiry, per-session CSRF token required on every state change |
| XSS | All UI text escaped by default; strict Content-Security-Policy (`script-src 'self'`, no inline scripts); X-Frame-Options DENY |
| Web app compromise leads to root | The web app runs as `ffweb` with no capabilities, `ProtectSystem=strict`; it can only send validated desired state to `ff-policyd`, which has no command execution feature, validates every value and checks the caller's credentials |
| Firewall rule injection | Strict regex/type validation in the API and again in the renderer; values never pass through a shell; ruleset dry-run with `nft -c` before applying |
| Broken update locks everyone out | Atomic apply; last known-good ruleset kept; protected admin devices can never be blocked; input rules always allow the LAN to reach the Pi; `ff-recover` works without the dashboard |
| Exposure to the internet | Caddy binds to the LAN address only; input chain refuses management ports from the WAN; no port forwarding is created; AdGuard's UI is bound to localhost |
| Supply chain | Packages from Raspberry Pi OS / Debian; AdGuard Home checked against its published SHA-256 checksums; Chart.js and the font are vendored (no CDNs) |
| Privacy of browsing data | DNS logs only, never page contents; per-device logging opt-out; retention limits; DNS logs visible to admins only; backups exclude TOTP secrets |

## HTTPS certificate

Caddy creates a local certificate authority on first start. Browsers warn until you trust its root certificate:

```bash
sudo cp /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt /home/youruser/family-firewall-ca.crt
```

Copy the file to your computer or phone and install it as a trusted root (macOS Keychain: "Always Trust"; Windows: Trusted Root Certification Authorities; iOS: install profile, then Settings > General > About > Certificate Trust Settings; Android: Settings > Security > Encryption > Install a certificate > CA certificate). If you prefer no HTTPS on your LAN, set `FF_HTTPS=0` and re-run the installer (not recommended).

## SSH hardening (recommended)

```bash
# after copying your key with ssh-copy-id
sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
echo "AllowUsers youruser" | sudo tee -a /etc/ssh/sshd_config
sudo systemctl restart ssh
```

The firewall already refuses SSH from the WAN side. With `FF_MGMT_ACCESS=admins` only protected admin devices reach SSH and the dashboard.

## Updates

Enable unattended security updates:

```bash
sudo apt install -y unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades
```

AdGuard Home updates itself from its UI (https://192.168.1.53:8443) or by re-running the installer after removing `/opt/AdGuardHome`.

## Secrets

`/etc/family-firewall/firewall.env` (root:ffweb 0640) holds the generated AdGuard Home API password. It is never committed; the repository only has `config/firewall.env.example` with an empty value.
