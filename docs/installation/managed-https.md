<!-- managed-https.md|docs/installation/managed-https.md|rev 4.1.0 -->
# Operate the NetBranch HTTPS endpoint

Use this procedure on a commissioned Ubuntu 26.04 central server with
`https_mode = "auto"`. For `https_mode = "existing"`, the external proxy
operator owns the certificate, renewal schedule and public listeners.
The installer generates a proxy fragment for that owner. Never start
another Caddy instance against the same public address.

The [host master](../INSTALLATION-TOML.md) derives the site name from
`coordinator`. Set `https_mode`, `email`, `zerossl_eab_kid`,
`zerossl_eab_hmac` and any `caddy_source_zip` override under `[central]`.
Keep the private master and generated central recipe outside Git. The separate
browser gateway uses its own certificate files and reviewed executable.

## How renewal works

The installer builds Caddy from the pinned source and generates
[the Caddyfile](../../examples/installers/generated/netbranch.Caddyfile)
and [systemd unit](../../examples/installers/generated/netbranch-caddy.service).
The unit runs Caddy continuously. Caddy manages initial issuance,
validation, renewal scheduling and activation of replacement certificates.
**No cron job, separate renewal timer or second ACME client is needed.**
This site explicitly selects ZeroSSL's ACME directory
`https://acme.zerossl.com/v2/DV90`. Use the ACME email and ZeroSSL external
account binding ID and MAC key in the protected installer recipe.
Do not enter the web account password in an EAB field.

Keep the following in service across upgrades and reboots.

- The public hostname must resolve by A record to the approved ingress.
  Publish no IPv6 record for this IPv4 deployment. Allow inbound TCP
  80 and 443 through the upstream network and the [local policy](../../installers/native/FIREWALL.md).
  The host needs outbound DNS, HTTPS to the issuer and an accurate clock.
- Retain the entire persistent `/var/lib/netbranch-caddy` directory,
  owned by `netbranch-caddy` and mode 0700. It holds private keys, ACME
  account state and certificates. Include it in protected backups.
  Preserve ownership and permissions on restore. Never copy state or
  the Caddyfile into a shared build cache or diagnostic archive.
- The service starts on boot and restarts on failure. Its administrative
  API is disabled. Automatic renewal runs in the existing process.
  A reviewed configuration change requires validation and a restart.

## Monitor issuance and renewal

Verify service health locally and run a separate certificate check from
an approved external IPv4 monitoring host. Substitute the actual DNS name.
An active service alone cannot prove certificate issuance.

```bash
sudo systemctl is-enabled netbranch-caddy.service
sudo systemctl is-active netbranch-caddy.service
sudo journalctl -u netbranch-caddy.service --since '24 hours ago' --no-pager
sudo -u netbranch-caddy test -w /var/lib/netbranch-caddy
```

```bash
set -o pipefail
name=connect.example.org
openssl s_client -4 -connect "${name}:443" -servername "$name" \
  -verify_hostname "$name" -verify_return_error -CApath /etc/ssl/certs </dev/null |
  openssl x509 -noout -issuer -subject -dates -checkend 604800
```

Alert on a nonzero exit, failed hostname validation, unexpected issuer,
persistent ACME errors or fewer than seven days remaining. Adjust the
warning window to the certificate's actual lifetime. Check all published
ingress addresses and repeat after failover. Keep logs local and remove
sensitive fields before sharing evidence.

## Recovery

1. Inspect the journal, DNS answer, NAT path, both challenge ports, system
   time, available disk space and service directory permissions. Confirm
   the configured public name and issuer. Resolve conflicting ingress
   owners before starting anything.
2. Correct the protected recipe or reviewed Caddyfile. If the EAB was
   rejected, obtain the correct credentials from the ZeroSSL account
   owner. Preserve existing ACME data. Repeatedly deleting the account
   or forcing new orders can hit issuer limits.
3. Validate the reviewed configuration as the service identity. Restart
   only after validation succeeds, then recheck the served certificate.

```bash
sudo -u netbranch-caddy /usr/local/libexec/netbranch/caddy validate \
  --adapter caddyfile --config /etc/caddy/netbranch.Caddyfile &&
  sudo systemctl restart netbranch-caddy.service
```

A local ACME test or Caddyfile validation does not prove public issuance.
Use [Caddy Automatic HTTPS](https://caddyserver.com/docs/automatic-https)
for challenge, storage and renewal behavior and
[ZeroSSL certificate renewal automation](https://zerossl.com/blog/how-to-automate-ssl-certificate-renewal)
for the ACME issuer workflow.
