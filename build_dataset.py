#!/usr/bin/env python3
"""Turn the raw files in results/ into one tidy, report-ready data set in dataset/.

  python3 build_dataset.py                 use the latest complete run of each kind
  python3 build_dataset.py --benchmark-run 20261203-153631 --scan-run 20261203-113922

Raw results/ files are never modified. Everything in dataset/ is regenerated each time.
Standard library only; the CSV files open directly in Excel, Sheets or pandas.
"""
import argparse
import csv
import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent
RESULTS = REPO / "results"
OUT = REPO / "dataset"
VARIANT_ORDER = ["classical", "hybrid", "pq"]
PROFILE_ORDER = ["none", "broadband", "lte", "satellite", "tactical"]

# Where each profile's numbers come from (profiles.tsv has the same, with links).
PROFILE_BASIS = {
    "none": ("No shaping: the VM-to-client link as it is (local virtual network)", "n/a"),
    "broadband": ("Ookla US fixed median Q1 2026 (down/up); FCC MBA 13th report cable latency 13-22 ms",
                  "down/up/rtt sourced; loss assumed"),
    "lte": ("T-Mobile published 4G typical ranges, midpoints (carrier ranges, not measured medians)",
            "down/up/rtt weakly sourced; loss assumed"),
    "satellite": ("Ookla Q1 2025 GEO medians (HughesNet/Viasat averaged); not Starlink",
                  "down/up/rtt sourced; loss assumed"),
    "tactical": ("One AN/ARC-210 test scenario in a patent (nominal, not a standard)",
                 "rate/rtt weakly sourced; loss assumed"),
}


def read_tsv(name):
    with open(RESULTS / name, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def write_csv(name, rows, columns):
    OUT.mkdir(exist_ok=True)
    with open(OUT / name, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"  {name}: {len(rows)} rows")


def num(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def pct(sorted_values, p):
    """Percentile by linear interpolation on a sorted list."""
    if not sorted_values:
        return None
    k = (len(sorted_values) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


def r(value, digits=1):
    return "" if value is None else round(value, digits)


def pick_run(rows, requested, what, need=None):
    """The requested run, else the latest one for which need(rows_of_run) is true."""
    by_run = defaultdict(list)
    for row in rows:
        by_run[row["run_id"]].append(row)
    if requested:
        if requested not in by_run:
            raise SystemExit(f"{what}: run {requested} not found")
        return requested, by_run[requested]
    for run in sorted(by_run, reverse=True):
        if need is None or need(by_run[run]):
            return run, by_run[run]
    raise SystemExit(f"{what}: no complete run found")


def read_profiles():
    profiles = {}
    for line in (REPO / "profiles.tsv").read_text(encoding="utf-8").splitlines():
        fields = line.split("#")[0].split()
        if len(fields) == 5:
            name, down, up, rtt, loss = fields
            profiles[name] = (int(down), int(up), float(rtt), float(loss))
    return profiles


# --- tables -----------------------------------------------------------------
def network_profiles():
    shaped = read_profiles()
    rows = [{"profile": "none", "down_mbps": "", "up_mbps": "", "rtt_ms": "", "loss_pct": "",
             "basis": PROFILE_BASIS["none"][0], "evidence_quality": PROFILE_BASIS["none"][1]}]
    for name in PROFILE_ORDER[1:]:
        down, up, rtt, loss = shaped[name]
        rows.append({"profile": name, "down_mbps": down / 1000, "up_mbps": up / 1000,
                     "rtt_ms": rtt, "loss_pct": loss, "basis": PROFILE_BASIS[name][0],
                     "evidence_quality": PROFILE_BASIS[name][1]})
    write_csv("network_profiles.csv", rows, list(rows[0]))


def benchmark(run_id, rows):
    raw_cols = ["profile", "variant", "iteration", "ok", "latency_ms", "tls_version", "group",
                "cipher", "signature_type", "verified", "bytes_read", "bytes_written"]
    raw = sorted(rows, key=lambda x: (PROFILE_ORDER.index(x["profile"]),
                                      VARIANT_ORDER.index(x["variant"]), int(x["iteration"])))
    write_csv("handshake_benchmark.csv", raw, raw_cols)

    groups = defaultdict(list)
    for row in rows:
        groups[(row["profile"], row["variant"])].append(row)
    summary, median_of = [], {}
    for profile in PROFILE_ORDER:
        for variant in VARIANT_ORDER:
            g = groups[(profile, variant)]
            lat = sorted(v for v in (num(x["latency_ms"]) for x in g if x["ok"] == "1") if v is not None)
            median_of[(profile, variant)] = pct(lat, 50)
            first = g[0]
            summary.append({
                "profile": profile, "variant": variant, "key_exchange_group": first["group"],
                "signature_type": first["signature_type"], "handshakes": len(g),
                "succeeded": len(lat), "success_pct": r(100 * len(lat) / len(g), 1),
                "median_ms": r(pct(lat, 50)), "mean_ms": r(statistics.fmean(lat)),
                "stdev_ms": r(statistics.stdev(lat) if len(lat) > 1 else None),
                "p5_ms": r(pct(lat, 5)), "p95_ms": r(pct(lat, 95)),
                "min_ms": r(lat[0]), "max_ms": r(lat[-1]),
                "bytes_server_to_client": first["bytes_read"],
                "bytes_client_to_server": first["bytes_written"]})
    for row in summary:  # comparison against the classical baseline in the same profile
        base = median_of[(row["profile"], "classical")]
        mine = median_of[(row["profile"], row["variant"])]
        row["median_vs_classical_ms"] = r(mine - base)
        row["median_vs_classical_ratio"] = r(mine / base, 2)
    cols = list(summary[0])
    write_csv("handshake_summary.csv", summary, cols)
    return summary


def site_scan(run_id, rows):
    cols = ["category", "host", "ip", "connected", "tls_version", "key_exchange_group",
            "pq_key_exchange", "cert_public_key", "cert_signature_algorithm", "pq_cert_signature",
            "pq_cert_key", "handshake_signature_type", "issuer", "cert_verified", "cert_count",
            "chain_bytes", "error"]
    out = []
    for row in rows:
        out.append({**row, "connected": "yes" if row["ok"] == "1" else "no",
                    "key_exchange_group": row["group"], "cert_verified": row["verified"]})
    out.sort(key=lambda x: (x["category"], x["host"]))
    write_csv("site_scan.csv", out, cols)

    by_cat = defaultdict(list)
    for row in out:
        by_cat[row["category"]].append(row)
    by_cat["ALL"] = out
    summary = []
    for cat, g in sorted(by_cat.items(), key=lambda kv: (kv[0] == "ALL", kv[0])):
        ok = [x for x in g if x["connected"] == "yes"]
        chain = sorted(v for v in (num(x["chain_bytes"]) for x in ok) if v is not None)
        kex = sum(x["pq_key_exchange"] == "yes" for x in ok)
        summary.append({
            "category": cat, "sites": len(g), "connected": len(ok),
            "tls13": sum(x["tls_version"] == "TLSv1.3" for x in ok),
            "pq_key_exchange": kex, "pq_key_exchange_pct": r(100 * kex / len(ok)) if ok else "",
            "pq_cert_signature": sum(x["pq_cert_signature"] == "yes" for x in ok),
            "pq_cert_key": sum(x["pq_cert_key"] == "yes" for x in ok),
            "cert_verified_ok": sum(x["cert_verified"] == "OK" for x in ok),
            "median_chain_bytes": r(pct(chain, 50), 0)})
    write_csv("site_scan_summary.csv", summary, list(summary[0]))
    return summary


def certificates(run_id, rows):
    """Sizes as seen on the TLS VM, where the server's own files are."""
    keep = {"server.key", "server.csr", "server.crt", "server-fullchain.crt",
            "intermediate-ca.crt", "root-ca.crt"}
    tls_hosts = {x["host"] for x in rows if x["file"] == "server.key"}
    out = [{"variant": x["variant"], "file": x["file"], "bytes": x["bytes"],
            "signature_algorithm": x["signature_algorithm"],
            "valid_from": x["not_before"], "valid_to": x["not_after"]}
           for x in rows if x["host"] in tls_hosts and x["file"] in keep]
    out.sort(key=lambda x: (VARIANT_ORDER.index(x["variant"]), x["file"]))
    write_csv("certificate_sizes.csv", out, list(out[0]))


def setup_timings(run_id, rows):
    out = [{"variant": x["variant"], "step": x["step"], "seconds": x["seconds"], "ok": x["ok"]}
           for x in rows]
    out.sort(key=lambda x: VARIANT_ORDER.index(x["variant"]))
    write_csv("setup_timings.csv", out, list(out[0]))


def readme(runs, bench_summary, scan_summary):
    text = f"""# Data set for the final report

Generated by `build_dataset.py` from the raw files in `results/`. Do not edit by hand; rerun the script.

## Which data is in here

| Table | What it is | Source run |
|---|---|---|
| `handshake_summary.csv` | **Headline table.** One row per network profile x variant: latency statistics, bytes on the wire, and the difference from classical | `{runs['benchmark']}` |
| `handshake_benchmark.csv` | Every individual handshake behind the summary | `{runs['benchmark']}` |
| `network_profiles.csv` | The tc netem settings of each profile, with where the numbers came from | profiles.tsv |
| `site_scan_summary.csv` | PQ adoption by site category | `{runs['scan']}` |
| `site_scan.csv` | One row per public site scanned | `{runs['scan']}` |
| `certificate_sizes.csv` | Key, CSR and certificate file sizes per variant | `{runs['artifacts']}` |
| `setup_timings.csv` | Time of each PKI setup step per variant (includes SSH and sudo overhead) | `{runs['artifacts']}` |

Earlier pilot runs stay in `results/` but are deliberately left out so each table comes from a single run.

## Terms

- **Variants:** `classical` = X25519 key exchange + RSA certificates (baseline, port 4423). `hybrid` = X25519MLKEM768 key exchange + RSA certificates (port 4433), so only the key exchange is post-quantum. `pq` = ML-KEM-768 key exchange + ML-DSA-65 certificates (port 4443), so key exchange and authentication are both post-quantum.
- **Profiles:** `none` = no shaping. `broadband`, `lte`, `satellite`, `tactical` = traffic between the test client and the TLS VM shaped with `tc netem` in both directions.
- **latency_ms:** wall-clock time of one `openssl s_client` TLS 1.3 handshake, **including starting the openssl process**. Compare variants and profiles by their differences, not the absolute figures.
- **median_vs_classical_ms / _ratio:** the variant's median minus (or divided by) classical's median in the same profile.
- **bytes_server_to_client / client_to_server:** bytes read and written by the client during the handshake.
- **pq_key_exchange / pq_cert_signature / pq_cert_key** (scan): yes when the negotiated group, the CA signature on the site's certificate, or the site's own key is post-quantum or hybrid.
- **chain_bytes** (scan): total DER size of the certificates the site sent.

## Assumptions and limitations (state these in the report)

1. **Packet loss is assumed, not sourced.** Loss rates (0.1 %, 0.5 %, 1 %, 3 %) are placeholders; no source was found. Treat shaped results as bandwidth + latency effects, with loss as an assumption.
2. **Profile bandwidth and RTT come from published figures of uneven quality.** See `network_profiles.csv`. LTE uses carrier-published ranges (midpoints), not measured medians; `satellite` is GEO (HughesNet/Viasat), not Starlink; `tactical` is nominal figures from one test scenario in a patent. The sources were read as search-result excerpts, not the original pages, so verify them before citing.
3. **Netem applies only to the VM benchmark.** The public-site scan is unshaped.
4. **The site scan is not a browser visit.** It uses OpenSSL 3.5's ClientHello (offering X25519MLKEM768 first), TCP only, no HTTP, no redirects. Results describe the server that answered this machine, often a CDN edge, and vary by location.
5. **Netem has no jitter, reordering or burst loss**, so it approximates each link type rather than reproducing it.
6. **The VM test servers are on a local virtual network.** The `none` profile is therefore a best case, and the test certificates are issued by a private CA (the client trusts it explicitly).
7. Medians are the headline statistic: lossy profiles (lte, satellite, tactical) have retransmission outliers that inflate means and standard deviations.
8. Each profile was run once (200 handshakes per variant, variants interleaved round by round). No repeat runs on different days.

## Headline numbers

Median handshake latency in ms ({sum(1 for r_ in bench_summary if r_['success_pct'] == 100.0)} of {len(bench_summary)} profile x variant cells had a 100 % success rate):

| profile | classical | hybrid | pq |
|---|---|---|---|
"""
    med = {(x["profile"], x["variant"]): x["median_ms"] for x in bench_summary}
    for p in PROFILE_ORDER:
        text += f"| {p} | " + " | ".join(str(med[(p, v)]) for v in VARIANT_ORDER) + " |\n"
    total = scan_summary[-1]
    text += (f"\nPublic scan: {total['connected']} of {total['sites']} sites connected; "
             f"{total['pq_key_exchange']} negotiated a PQ/hybrid key exchange "
             f"({total['pq_key_exchange_pct']} %); {total['pq_cert_signature']} used a PQ certificate signature.\n")
    (OUT / "README.md").write_text(text, encoding="utf-8")
    print("  README.md")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--benchmark-run")
    p.add_argument("--scan-run")
    p.add_argument("--setup-run")
    args = p.parse_args()

    profiles = set(PROFILE_ORDER)
    bench_id, bench = pick_run(
        read_tsv("handshakes.tsv"), args.benchmark_run, "benchmark",
        lambda g: {x["profile"] for x in g} >= profiles)
    scan_id, scan = pick_run(read_tsv("scan.tsv"), args.scan_run, "scan")
    art_id, art = pick_run(read_tsv("artifacts.tsv"), args.setup_run, "setup",
                           lambda g: {x["variant"] for x in g} >= set(VARIANT_ORDER))
    steps = [x for x in read_tsv("steps.tsv") if x["run_id"] == art_id]
    print(f"building dataset/  (benchmark {bench_id}, scan {scan_id}, setup {art_id})")
    network_profiles()
    bench_summary = benchmark(bench_id, bench)
    scan_summary = site_scan(scan_id, scan)
    certificates(art_id, art)
    setup_timings(art_id, steps)
    readme({"benchmark": bench_id, "scan": scan_id, "artifacts": art_id}, bench_summary, scan_summary)


if __name__ == "__main__":
    main()
