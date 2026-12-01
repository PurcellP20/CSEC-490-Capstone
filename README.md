# CSEC-490 Capstone

`orchestrate.py` runs the 2-VM PKI setups (classical, hybrid, and post-quantum) from one client machine over SSH.

## Usage

```
python orchestrate.py <command> [-v VARIANT]
```

| Command | Description |
|---|---|
| `check` | Check SSH, python3 and sudo on both VMs |
| `install-openssl` | Build the latest OpenSSL 3.5.x from source on both VMs and install it as `/usr/local/bin/openssl35` (needed by the hybrid and pq scripts). Run before `run`. |
| `deploy -v pq` | Copy the scripts to both VMs |
| `run -v pq` | Deploy, then run the full CA / TLS setup |
| `start-server -v pq` | Start the TLS test listener (ports: classical 4423, hybrid 4433, pq 4443) |
| `stop-server -v pq` | Stop the TLS test listener |
| `collect -v pq` | Record key / CSR / certificate sizes and certificate metadata (also done at the end of `run`) |
| `benchmark -n 50` | Run N TLS 1.3 handshakes per variant against the running test servers, taking turns between variants |
| `benchmark --profile all -n 200` | Same, unshaped and then under every network profile |
| `netem-apply --profile lte` / `netem-status` / `netem-clear` | Shape the test traffic by hand, inspect it, remove it |
| `scan` | Connect to the public sites in `sites.tsv` and record PQ key exchange and PQ certificate use. Runs on this machine only. |
| `teardown -v pq` | Stop the server and delete the CA / TLS / staging directories on both VMs, so `run` starts fresh |

## Options

| Option | Description |
|---|---|
| `-v`, `--variant` | `classical`, `hybrid`, `pq` or `all` (default: `all`) |
| `--profile` | `none` (default), `all`, or a name from `profiles.tsv` |
| `--sites` | Site list for `scan` (default: `sites.tsv`) |
| `--user` | SSH user on both VMs (default: `owen`) |
| `--pki-host` | PKI VM address |
| `--tls-host` | TLS VM address |

## Environment variables

| Variable | Description |
|---|---|
| `OPENSSL_SERIES` | OpenSSL series `install-openssl` builds (default: `3.5`) |
| `OPENSSL_PREFIX` | Install prefix on the VMs (default: `/opt/openssl35`) |
| `OPENSSL_WRAPPER` | Path of the `openssl35` wrapper (default: `/usr/local/bin/openssl35`) |
| `INSTALL_DIR` | Where scripts are installed on the VMs (default: `/usr/local/sbin`) |
| `STAGE_DIR` | Transfer directory on the VMs (default: `/tmp/pki-orch`) |
| `CA_BUNDLE` | Trusted roots used by `scan` (default: `/etc/ssl/certs/ca-certificates.crt`) |

`install-openssl` needs outbound internet access from the VMs (openssl.org). It verifies the tarball's SHA-256, leaves the system OpenSSL untouched, and does nothing if `openssl35` is already at the latest release.

## Collected data

Measurements are appended to tab-separated files in `results/` (override with `RESULTS_DIR`). Every row has a `run_id` and `variant`, so repeated runs accumulate and open directly in Excel or pandas.

| File | Written by | Columns |
|---|---|---|
| `steps.tsv` | `run` | step name, host, seconds, ok. Timed from the client, so it includes SSH and sudo overhead. |
| `artifacts.tsv` | `run`, `collect` | file, bytes, signature algorithm, public-key algorithm, validity dates |
| `handshakes.tsv` | `benchmark` | iteration, group, TLS version, cipher, signature type, verified, latency_ms, ok, bytes read and written during the handshake, network profile |
| `scan.tsv` | `scan` | category, host, IP, TLS version, cipher, group, `pq_key_exchange`, certificate key and signature algorithm, `pq_cert_key`, `pq_cert_signature`, chain, issuer, verification, error, `cert_count`, `cert_bytes` (DER size of each certificate sent, leaf first), `chain_bytes` (their total) |

`benchmark` runs `openssl s_client` on this machine, so it needs OpenSSL 3.5+ locally (set `CLIENT_OPENSSL` to its path). Start the listener first with `start-server`.

The classical test server (TLS 1.3, X25519, RSA-4096 certificates) is the baseline. Run `deploy -v classical` once to update the script on an existing setup. It uses `openssl35` on the TLS VM if installed, otherwise the system `openssl`.

When a new column is added, existing result files are rewritten with the new header and old rows are left blank in it.

## Network emulation

`benchmark --profile` uses `tc netem` (`netem/pq-netem.sh`) with the settings in `profiles.tsv`. **Those values are placeholders; replace them with cited figures before drawing conclusions.** Start the test servers first. It needs `sudo` on this machine and the TLS VM, plus `ethtool` and `systemd-run` on both, and asks for passwords as it goes.

- Only traffic between this machine and the TLS VM on the test ports is shaped. SSH is not.
- Both directions are shaped: server-to-client at `down_kbit`, client-to-server at `up_kbit`, each with half the round-trip time and the full loss rate.
- While shaping is active, TCP/generic segmentation and receive offloads are off and TCP metrics are not cached. Both are restored on clear.
- Shaping is removed when the benchmark ends, and by a systemd timer if the run is interrupted (after at least 15 minutes; 1 hour for `netem-apply`). A reboot also removes it.
- There is no jitter, reordering or burst loss, so this approximates each link type rather than reproducing it.
- `latency_ms` includes starting the `openssl` process, so compare variants and profiles by their differences.

## Scanning public sites

`scan` needs OpenSSL 3.5+ locally (`install-openssl-local`). It makes one TLS handshake per site on port 443 (retried once on failure), sending SNI, ALPN `h2,http/1.1` and the browser key exchange groups (X25519MLKEM768, X25519, P-256, P-384).

- `pq_key_exchange`: the negotiated group is post-quantum or hybrid.
- `pq_cert_signature`: the CA signed the site's certificate with a PQ algorithm.
- `pq_cert_key`: the site's own key, which it uses to prove its identity, is PQ.
- Failed connections leave the PQ columns blank, so they are not counted as "no".

How this differs from a real browser:

- The ClientHello is OpenSSL's, not a copy of Chrome's or Firefox's (different cipher and extension order, no GREASE).
- ML-DSA signature algorithms are also offered, so a site with a PQ certificate can present it. A browser that does not offer them could be sent a classical certificate instead.
- TCP only (no HTTP/3), no HTTP request, and redirects are not followed.
- Missing intermediate certificates are not downloaded, so a site can fail verification here and still load in a browser.
- Results describe the server that answered this machine, often a CDN edge, and can vary by location.

