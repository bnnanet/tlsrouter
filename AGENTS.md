# AGENTS.md — tlsrouter

TLS reverse proxy for SNI and ALPN routing with static and dynamic backends.

## Build & Deploy

- MUST: Build from `./cmd/tlsrouter/`, not root (root is `package tlsrouter` library)
- MUST: Use `CGO_ENABLED=0` for cross-compilation

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v2 ./bin/build.sh ./agents/tmp/tlsrouter
```

`bin/build.sh` injects version info via ldflags (`-X main.version`, `-X main.commit`, `-X main.date`).
Uses commit date when worktree is clean, current time when dirty. Verify with:

```sh
./agents/tmp/tlsrouter --version
```

Deploy to a host. The binary is named by its own version (`~/bin/tlsrouter-<version>`) and the canonical `~/bin/tlsrouter` is a symlink to it. The listeners set `SO_REUSEPORT`, so a new instance can bind `:443` and the plain-HTTP port alongside the running one (kernel splits connections). Use that for a zero-downtime swap: start the new version ad-hoc, stop the old service, start the service, stop the ad-hoc instance.

```sh
g_version=$(git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
scp ./agents/tmp/tlsrouter vms.example.com:~/bin/tlsrouter-${g_version}
# Start the new version ad-hoc alongside the running service, matching
# its cwd/flags (systemctl cat tlsrouter).
ssh vms.example.com <<EOF
set -eu
chmod +x ~/bin/tlsrouter-${g_version}
~/bin/tlsrouter-${g_version} --version 2>/dev/null || true
cd ~ && nohup ~/bin/tlsrouter-${g_version} <service-flags> \
  >> /var/log/tlsrouter-adhoc 2>&1 &
echo "adhoc pid=\$!"
EOF
# Stop the old service: SIGTERM usually wedges with active connections, so
# kill the PID and poll until the unit goes inactive.
ssh vms.example.com <<'EOF'
set -eu
pid=$(systemctl show tlsrouter -p MainPID --value)
test "$pid" != 0 && kill "$pid" || true
for i in $(seq 1 15); do
  systemctl is-active tlsrouter >/dev/null 2>&1 || break
  sleep 1
done
systemctl is-active tlsrouter 2>/dev/null || true
EOF
# Repoint, clear any failed state, and start the service.
ssh vms.example.com <<EOF
set -eu
ln -sf ~/bin/tlsrouter-${g_version} ~/bin/tlsrouter
systemctl reset-failed tlsrouter 2>/dev/null || true
systemctl start tlsrouter
EOF
# Stop the ad-hoc instance. It ignores SIGTERM (same wedge as the service);
# use SIGKILL. Kill by pidfile/log if you did not capture the pid.
ssh vms.example.com <<'EOF'
set -eu
pgrep -f 'tlsrouter-v[0-9]' | while read -r pid; do kill -9 "$pid" 2>/dev/null || true; done
rm -f /var/log/tlsrouter-adhoc
EOF
```

- MUST: keep the previous binary as `~/bin/tlsrouter-<old-version>` for rollback; do not delete it.
- Stop the old service by killing the PID (`kill $(systemctl show tlsrouter -p MainPID --value)`), not `systemctl stop`: SIGTERM may not be honored with many active connections, and a wedged stop leaves the unit `deactivating`/`failed`. After killing, poll until `is-active` reports not-active before repointing.
- MUST: `systemctl reset-failed tlsrouter` before `start` — after a manual kill the unit can be left in `failed`, where `start` alone fails.
- Use `<<'EOF'` (quoted) for heredocs containing `!` or `$` that must reach the remote shell literally; unquoted heredocs let the local shell expand/mangle them.
- Verify: `ssh vms.example.com "sudo systemctl is-active tlsrouter"` → `active`, then `curl --http2 https://vms.example.com/version` → JSON with the new version.
- Startup binds :443 promptly: the blocklist is warmed from the on-disk cache and refreshed in the background (v0.11.6+). Still poll `/version` rather than trusting `is-active` alone.

Install with serviceman (first time):

```sh
serviceman add --name tlsrouter -- ~/bin/tlsrouter daemon
```

### OpenRC / supervise-daemon hosts

Some fleet hosts run OpenRC with `supervise-daemon` (Alpine), which
auto-respawns the process. Read the service file first (`/etc/init.d/<name>`)
for the exact cwd, flags, user, and pidfile — do not guess them.

Use this for a near-zero-downtime swap:

1. Copy the new binary to `<binpath>-<version>`; keep the current binary
   under its version name for rollback.
2. Start the new version ad-hoc, matching the service's cwd/flags.
3. Stop the service (`rc-service <name> stop`) — this halts supervision, so
   it will not respawn the old binary.
4. Repoint the symlink to the new version, then `rc-service <name> start`.
5. Stop the ad-hoc instance. It ignores SIGTERM (same wedge as the service);
   use SIGKILL.

- MUST: stop the service via `rc-service`, not by killing the PID — the
  supervisor respawns whatever the symlink points at within ~5s.
- There is no `reset-failed` equivalent; OpenRC does not track failed state.
- Verify with `rc-service <name> status`, the process list, and the service
  log (`/var/log/<name>`): expect `loaded persistent cache` then `listening`.
- The sequence matches the systemd procedure above (ad-hoc overlap → stop
  service → repoint → start → kill ad-hoc); the differences are only
  `rc-service` vs `systemctl` and the absence of `reset-failed`.
- See issue #99 for the fd-handoff design that would remove the ad-hoc step.

## Release

Releases are published to GitHub Releases with goreleaser (`.goreleaser.yaml`).
There is no CI — run it manually from a clean checkout.

- MUST: tag the commit BEFORE `goreleaser release --clean`. goreleaser
  matches the release against the tag on the current commit; without one it
  publishes a draft with a provisional `untagged-<sha>` slug and broken
  asset URLs.
- A full release is ~150 assets across the platform matrix and takes
  minutes (~6). If a run seems long, check state before re-running — it may
  have finished and left a draft (`gh release view`, `dist/`).
- `--clean` rebuilds every artifact from source; local builds under
  `agents/tmp/` are never part of a release.
- Release ≠ deploy. Cutting a GitHub Release does not touch the fleet;
  deploying the tagged binary is a separate, explicit decision (canary
  first).

## Directory Layout

| Path | Purpose |
| ---- | ------- |
| `cmd/tlsrouter/` | Main entry point |
| `cmd/tabvault/` | Vault CLI (new, add, append, verify) |
| `tools/alpn-get/` | IANA ALPN registry fetcher (internal dev tool) |
| `ianaalpn/` | Embedded ALPN registry data |
| `tlsrouter.go` | Core proxy logic, PlainConn, wrappedConn |
| `api.go` | Admin API handlers, connection reporting |
| `configfile.go` | CSV config parser |
| `dynamic-config.go` | CNAME/SRV-based dynamic routing |

Server paths:

| Path | Purpose |
| ---- | ------- |
| `~/.config/tlsrouter/backends.csv` | Static backend config |
| `~/.config/tlsrouter/secrets.tsv` | Vault secrets (auth tokens) |
| `~/bin/tlsrouter` | Symlink to the running `~/bin/tlsrouter-<version>` |

## Static Config (backends.csv)

Headers: `app_slug,domain,alpn,backend_address,backend_port,terminate_tls,connect_tls,rewrite_host,skip_tls_verify,auth,allowed_client_hostnames`

```csv
_admin,vms.example.com,admin,vault://5d7d83f3...,,,,,,,
myapp,site.example.com,ssh,127.0.0.1,22,false,false,false,,,
myapp,site.example.com,http/1.1,172.16.0.1,443,true,true,,true,vault://a1b2c3...,
```

- `_admin` app_slug with `alpn=admin` → admin API backend (still HTTP on the wire; `admin` is a config shim, not a real ALPN)
- `terminate_tls=true` → tlsrouter terminates TLS
- `connect_tls=true` → re-encrypts to backend
- `auth` → vault entry reference, MUST fail closed if missing
- Multiple rows per domain for different ALPNs (ssh, http/1.1)

## Dynamic DNS Config

IP domain pattern: `<layer4>-<ipv4-octets>.<ip-domain>`

| Layer4 | Behavior |
| ------ | -------- |
| `tls` | TLS terminated, decrypted traffic to backend |
| `tcp` | Raw TCP passthrough, traffic stays encrypted |

### CNAME routing

```text
# TLS terminated (decrypted to backend port 3080)
CNAME   site.example.com   tls-10-11-2-21.vms.example.com   300

# OR raw TCP passthrough (stays encrypted, backend port 443)
CNAME   site.example.com   tcp-10-11-2-21.vms.example.com   300
```

Only one CNAME can be active per domain — choose `tls-` or `tcp-`, not both.

### SRV routing (for apex domains or additional protocols)

```text
A                  example.com                              123.1.2.3  300
SRV     _http._tcp.example.com   10 3080 tls-10-11-2-21.vms.example.com  300
SRV      _ssh._tcp.example.com   10   22 tls-10-11-2-21.vms.example.com  300
```

CLI flags: `--ip-domains` (which domains are IP-pattern domains), `--networks` (allowed CIDRs)

## Key Architecture

### HTTPTunnel

- `backend.HTTPTunnel.Inject(wconn.PlainConn)` — feeds connection to http.Server
- MUST inject PlainConn (not raw `*tls.Conn`) to preserve byte counters
- See PlainConn comments in `tlsrouter.go` for h2/connectionStater constraints

### Backend Port Matching

For non-HTTP ALPNs (mysql, postgresql, tds/8.0, etc.), the terminated port
(e.g. 13306, 15432, 11433) is not the service's native port. The ideal setup
is to configure the service to listen on the terminated port directly.
Alternatively, `tcpfwd` or `socat` can forward from the terminated port to
the service's native port when changing the service port is less desirable:

```sh
# MySQL: tcpfwd 13306:<backend-ip>:3306  (or configure MariaDB on :13306)
# SQL Server: tcpfwd 11433:<backend-ip>:1433  (or configure SQL Server on :11433)
```

Without one of these, the TLS router terminates TLS and dials the terminated
port, but nothing is listening there.

### Client Access (`sclient`)

Non-HTTP services behind the TLS router are accessed via `sclient`, which
wraps a plain TCP connection in TLS with a specified ALPN:

```sh
# MySQL through the TLS router
sclient --alpn mysql tls-10-11-10-22.example.net:443 localhost:23306

# SSH through the TLS router
ssh -o ProxyCommand='sclient --alpn ssh %h' user@tls-10-11-2-21.example.net
```

HTTP services are accessed directly via `curl` or a browser — no `sclient`
needed since the TLS router terminates TLS and forwards plain HTTP to port
3080.

## Updating ALPN Registry Data

```sh
go run ./tools/alpn-get/ > ./agents/tmp/alpn-new.json 2>./agents/tmp/alpn-warnings.txt
cp ./agents/tmp/alpn-new.json ./ianaalpn/alpn.json
```

Check warnings in `./agents/tmp/alpn-warnings.txt` for byte/name mismatches.
Direct human to report registry errors via https://www.iana.org/form/complaint.

## Testing

```sh
# h2 (admin path)
curl --http2 https://vms.example.com/version

# h1.1
curl --http1.1 https://app.example.com/

# Auth-gated (expect 401)
curl https://app.example.com/

# Logs
ssh vms.example.com "sudo journalctl -u tlsrouter --no-pager -n 20"
```

## Port Table (key entries)

| ALPN | Raw Port | Decrypted Port |
| ---- | -------: | -------------: |
| http/1.1 | 443 | 3080 |
| ssh | 44322 | 22 |
| h2 | 443 | - |
| postgresql | 5432 | 15432 |
| tds/8.0 | 1433 | 11433 |
| mysql | 3306 | 13306 |

## Troubleshooting

### SRV Record Caching — Stale IPs After DNS Updates

The TLS Router caches SRV and CNAME lookups with a TTL of 30 seconds to 10 minutes (min/max bounds from DNS TTL). **When you update an SRV record to point to a new IP, the old record may still be served from cache.**

**Symptoms:** TLS Router logs show `dial tcp <old-ip>:3080: i/o timeout` for a domain whose SRV record has been updated.

**Fix:** Restart the tlsrouter service to clear the DNS cache:

```sh
ssh vms.example.com "sudo systemctl restart tlsrouter"
```

A reload (`SIGUSR1` / `systemctl reload`) does **not** clear the cache — only a full stop/start does.

### ALPN Name Translation — Multiple SRV Records for Same Service

The TLS Router translates ALPN names to SRV service names in two ways:
1. Replace all `.` with `-`, replace `/` with `_` → `http/1.1` becomes `_http_1-1`
2. Drop anything after `/`, replace `.` with `-` → `http/1.1` becomes `_http`

This means **both** `_http._tcp.example.com` and `_http_1-1._tcp.example.com` can exist for the same domain. If you change your SRV record from the verbose form (`_http_1-1`) to the shorthand (`_http`), the old `_http_1-1` record may still be cached and matched first.

**Example:**

```text
# Old record (verbose form) — may still be cached
SRV     _http_1-1._tcp.example.com   10 3080 tls-10-11-2-21.vms.example.com  300

# New record (shorthand form)
SRV     _http._tcp.example.com       10 3080 tls-10-11-2-30.vms.example.com  300
```

If the old record is still cached, the TLS Router will route to `10.11.2.21` instead of `10.11.2.30`. **Restart tlsrouter after any SRV record change** to avoid stale routing.

### Debugging Steps

1. Check the TLS Router logs for the backend IP it's trying to reach:
   ```sh
   ssh vms.example.com "sudo journalctl -xeu tlsrouter --no-pager -n 100" | grep -i "error\|dial\|reverse"
   ```

2. Verify the SRV record resolves to the correct IP:
   ```sh
   dig +short SRV _http._tcp.example.com
   dig +short tls-10-11-2-30.vms.example.com
   ```

3. Test the backend directly from the vms host:
   ```sh
   ssh app@vms.example.com "curl -s http://10.11.2.30:3080/"
   ```

4. If the backend is reachable but the TLS Router still fails, **restart** (not reload) the tlsrouter service.

5. Check for stale static backends.csv entries that may conflict with dynamic DNS:
   ```sh
   ssh app@vms.example.com "grep '<domain>' ~/.config/tlsrouter/backends.csv"
   ```

### Common Pitfalls

- **Reload ≠ restart**: `systemctl reload tlsrouter` sends SIGUSR1 which reloads config but does NOT clear the DNS cache. Use `systemctl restart` to clear caches.
- **CNAME vs SRV**: Only one CNAME can be active per domain. If you switch from CNAME to SRV (or vice versa), the old record may linger in cache.
- **Multiple SRV records**: If you have both `_http._tcp` and `_http_1-1._tcp` for the same domain, the TLS Router may match whichever it encounters first. Clean up old records.
- **Port mismatches**: The SRV port must match the expected port for the ALPN. For `http/1.1`, the SRV port must be `3080`. For `ssh`, it must be `22`. Arbitrary ports are rejected for security.
