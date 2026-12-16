# Read-only network diagnostics

`scripts/diagnose_host_network.py` compares DNS and HTTP observations from the machine where it is run. It is intended for authorized checks from the production VPS and the Android/Termux device that can access a hotspot hostname.

The script does not edit DNS, firewall, service or application settings. It prints proxy environment-variable names only, never their values. It makes bounded DNS, HTTP, HTTPS and TLS diagnostic requests to the hostnames supplied on the command line.

## Usage

Run from the repository root:

```bash
python3 scripts/diagnose_host_network.py knet.spot email.spot
```

For machine-readable output:

```bash
python3 scripts/diagnose_host_network.py --json knet.spot email.spot > host-network-diagnostics.json
```

Run the same command on the Android/Termux device and on the VPS, ideally while both are connected to the networks being compared. Keep each output labelled with its source machine and network. A result is evidence only for that machine's network vantage; it is not proof of global host availability.

The command exits with code 2 when an input hostname is rejected as invalid. Invalid names are reported in the output. The script accepts hostnames and URLs; it rejects names with whitespace, over 253 characters, or characters outside letters, digits, `.`, `_`, `:` and `-`.

## What the report includes

- **Runtime information:** OS, Python version, httpx/dnspython versions when installed, `curl --version` result, proxy environment-variable **names** only, and selected `/etc/resolv.conf` directives (`nameserver`, `search`, `domain`, `options`). Comments and unrelated file lines are omitted.
- **DNS:**
  - Python `socket.getaddrinfo` results or the error;
  - when `dnspython` is installed, A, AAAA and CNAME lookups through the configured resolver, Google Public DNS (`8.8.8.8`) and Cloudflare (`1.1.1.1`). Per-resolver errors include the exception type and a short detail.
- **curl checks:** HTTPS and HTTP probes over IPv4 and IPv6, one HTTPS probe that follows redirects over IPv4, and an OpenSSL SNI/certificate check when `openssl` is installed. Missing tools are reported as unavailable.
- **Optional httpx check:** HTTPS and HTTP GET with `follow_redirects=True` and `trust_env=False`, or a not-installed message. Proxy environment variables are not used for this check.
- **TLS/SNI:** an `openssl s_client -servername <host>` summary when OpenSSL is installed.

Each external command has a bounded timeout and its output is truncated.

## How to compare results

1. Run the command on the VPS and save the output.
2. Run the same command on the Android/Termux device on the hotspot network and save the output separately.
3. Compare:
   - `getaddrinfo` and resolver results for NXDOMAIN, timeout, SERVFAIL or different answers;
   - redirect targets, final URLs and status codes;
   - IPv4 versus IPv6 results;
   - TLS certificate/SNI errors.
4. Treat a missing local-resolution answer as a vantage-specific observation, not proof that the name does not exist everywhere.

## Validation status

- The script compiles under `python -m compileall` (exit 0).
- `python scripts/diagnose_host_network.py --help` runs successfully (exit 0).
- It was **not** run against live VPS or Android hosts in this workspace. No production or handset output was available.

## Limits

- The script makes no changes to resolvers, routes, VPNs, proxies or firewall rules.
- It does not load `.env` files or application configuration.
- Do not attach `.env` files, bot tokens, passwords, proxy values or other credentials to diagnostic reports.
- Results are observations for one machine and one network at one time. They do not prove global reachability, registrar state or application health.
