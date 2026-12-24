# Multi-endpoint live monitoring (authorized Windows + Kali VMware lab)

This is a new opt-in Linux journal metadata collector and a dedicated TLS
relay. Existing Windows collector, API, dashboards, detector, MySQL, and
Alembic 0012 stay unchanged. This is not an Internet-facing deployment or a
claim of Linux attack detection: CNX-001–008 keep their existing scopes.

## Scope and safety

- Only operate on your own authorized private VMware lab. Do not select a
  Wi-Fi, Ethernet public-facing or bridged public-network address.
- The normal local backend stays on 127.0.0.1:8001, frontend on
  127.0.0.1:5173 and MySQL stays local. Relay accepts one explicit private
  IPv4 peer, a dedicated new collector key and exactly two POST routes:
  heartbeat and event batch. No arbitrary proxy, admin JWT, browser access,
  network scanning, system changes, or new background service.
- A short-lived self-signed TLS certificate is explicitly verified by its
  SHA-256 fingerprint and IP SAN, using only that certificate as a trust
  anchor. Never disable TLS verification. The private key remains on Windows;
  create it in private, user-access-controlled LocalAppData, not Git.
- Start/stop the relay manually. The collector prompts for its own API key
  at each launch; no key on command line, in shell history, state files,
  logs, screenshots, or this package. Do not reuse Windows collector 7.
  This is collector authentication, not hardware attestation. A compromised
  authorized collector can provide inaccurate event data.
- The Linux process runs as a normal user with existing journal permissions;
  no sudo, group changes, audit configuration, or SSH service needed.
  It collects the **visible journal metadata**: priority, systemd unit,
  syslog identifier and transport; message text, command line, raw payload,
  and arbitrary journal fields are not sent. Metadata can still be sensitive.
- The first poll reads up to the latest 50 visible entries; subsequent
  polls read up to 50 earliest entries after a saved cursor (requires
  journalctl supporting `--lines=+N`). The collector stops on errors and
  only advances after a complete accepted/duplicate receipt. It does not
  establish archival completeness: rotation, permissions, lost cursors,
  clock changes and unavailable journal entries can limit collection.

## 1. Prerequisites

Install the package on the exact clean feature/multi-endpoint-validation
branch. Run the targeted and full tests before configuring the lab.

Windows normal terminal:

```powershell
Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object InterfaceAlias -Like '*VMware*' |
    Select-Object InterfaceAlias,IPAddress,PrefixLength
$openssl = "C:\Program Files\Git\usr\bin\openssl.exe"
Test-Path -LiteralPath $openssl
if (Test-Path -LiteralPath $openssl) { & $openssl version }
```

Kali normal terminal:

```bash
hostname
ip -br addr
journalctl --version
journalctl --help | grep -- '--lines'
journalctl --no-pager --lines=1 --output=json --output-fields=PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_TRANSPORT
```

Check that the VM's actual private address and VMware host adapter share the
intended subnet, and the journal is accessible without root. If no metadata
is visible, stop and review permissions rather than automatically elevating.

## 2. Run existing local stack and Windows collector

Follow docs/service-collector-automation.md (stack normal PowerShell, collector
elevated same Windows user, ID 7 only if still active). Confirm existing
readiness, independent heartbeats, and both local UI and API. Do not bind the
existing API to 0.0.0.0.

## 3. Register a separate Kali asset and collector

Use only the local API docs (http://127.0.0.1:8001/docs). Authenticate as the
existing authorized admin using POST /api/v1/auth/login and the resulting
Bearer token in Authorize. Do not share the token/password/key.

POST /api/v1/assets: hostname equal to actual `hostname` (nirvana), os_family
linux, ip_address equal to actual VM private address (192.168.52.128 in
this lab), description "Authorized Kali VMware lab". Save the returned asset
ID. If already registered, reuse the correct asset instead of duplicating it.
POST /api/v1/collectors: the new Linux asset ID and unique name, e.g.
"Kali journal metadata". Save the returned collector ID and its newly issued
key in a secure password manager or directly use it at the two interactive
prompts. Do not paste credentials into chat, code, terminals as arguments,
or Git. No key is persisted by the new scripts. Revoke test credentials once
validation finishes if they will not be used.

## 4. Create the short-lived relay certificate (normal Windows terminal)

From E:\CYBERNEX, choose the verified VMware adapter address (not assumed).
Set the variables in one terminal. The certificate directory must not
already exist; use a fresh random suffix.

```powershell
$hostIP = Read-Host "Verified VMware Windows adapter IPv4"
$vmIP = "192.168.52.128"
$certDir = Join-Path $env:LOCALAPPDATA ("CYBERNEX\lab-relay-" + [guid]::NewGuid().ToString("N"))
$openssl = "C:\Program Files\Git\usr\bin\openssl.exe"
.\backend\.venv\Scripts\python.exe .\backend\app\remote_collection.py certificate --bind $hostIP --directory $certDir --openssl $openssl
```

Transfer **relay-cert.pem only** to Kali via a trusted local transfer or
copy/paste the PEM text. The printed SHA-256 certificate fingerprint is
public; compare it separately with the one supplied to the Linux collector.
Do not transfer relay-key.pem; do not install a CA in system trust stores.
The Linux script itself can be copied from the ZIP via VMware shared folder
or downloaded in the VM from the same chat. No server-side code is needed
in the VM.

## 5. Start the restricted relay

```powershell
$assetId = [int](Read-Host "New Linux asset ID")
$collectorId = [int](Read-Host "New Linux collector ID")
.\backend\.venv\Scripts\python.exe .\backend\app\remote_collection.py run --bind $hostIP --peer $vmIP --port 8443 --hostname nirvana --asset-id $assetId --collector-id $collectorId --cert "$certDir\relay-cert.pem" --key "$certDir\relay-key.pem"
```

Use the new Linux key at the private prompt. The relay verifies the backend's
collector/asset IDs before listening. If Windows requests firewall access,
do not approve broad network access. If the verified private adapter is
blocked, review and explicitly authorize only a temporary TCP 8443 rule
scoped to its exact interface, local IP and VM source IP; remove it after
testing. Do not turn off the firewall or open any existing application ports.
The installer never creates firewall rules.

## 6. Linux collection

On the VM, put collector.py and the public relay-cert.pem in a private
working directory. Use the actual host address, both IDs, and the printed
certificate fingerprint. Run as your usual user (not sudo).

```bash
python3 collector.py --host HOST_VMWARE_IPV4 --port 8443 \
  --cert relay-cert.pem --sha256 CERT_SHA256 \
  --collector-id LINUX_COLLECTOR_ID --asset-id LINUX_ASSET_ID --once
```

Expected output: heartbeat online and accepted/duplicates counts (zero
events is possible if journal empty or checkpoint is current). Use no
`--once` for the foreground polling loop. Ctrl+C stops it. On an error,
inspect the exact status on the local dashboard and your journal permissions.
Do not manually delete the cursor to retry: if the backend committed a batch
but the receipt was lost, re-running safely replays it for deduplication.

For a benign, explicitly controlled local journal observation:
```bash
logger -t CYBERNEX-LAB "Authorized multi-endpoint validation marker"
```
This creates a real journal entry, not a fabricated injection into the SOC
API. The message is not collected; check the observed SyslogIdentifier
CYBERNEX-LAB if the journal is visible. It is not an attack alert.

## 7. Live verification

- Existing Windows collector and new Linux collector both online.
- Existing Windows events remain associated with its own asset/collector.
- Linux events have channel Linux/Journal, provider systemd-journald, event
  ID 1 (local convention), computer nirvana, and the new collector's asset.
- Use Threat hunting with exact collector ID, Linux channel and provider,
  and the proper recent time window. Review metadata without raw messages.
- Confirm raw event count equals sum of event_second_counts.n and check
  existing alerts are unaffected by this collection. In MySQL Workbench:

```sql
SELECT c.id AS collector_id, c.asset_id, a.hostname, a.os_family, c.last_seen_at,
       COUNT(e.id) AS stored_events
FROM collectors c JOIN assets a ON a.id = c.asset_id
LEFT JOIN security_events e ON e.collector_id = c.id
GROUP BY c.id, c.asset_id, a.hostname, a.os_family, c.last_seen_at
ORDER BY c.id;
SELECT (SELECT COUNT(*) FROM security_events) AS raw_events,
       (SELECT COALESCE(SUM(n),0) FROM event_second_counts) AS aggregated_events;
SELECT version_num FROM alembic_version;
```

Stop Linux collection, stop the relay (Ctrl+C), check no listener remains on
8443; allow up to 120 seconds for last-seen status to become stale (or revoke
the temporary Linux collector locally). Keep existing data; do not drop the
asset or delete logs. Remove any temporary scoped firewall rule. Preserve
private credentials only as needed, outside the repo. The Windows stack and
collector remain independent. No production availability, endpoint attestation,
Linux-specific detection or real attack simulation is claimed.
