# LaLigaGate Reachability Monitor

Monitors TCP connectivity to specific Cloudflare IPv4 addresses on ports `8880` and `8443` during football matches to document reported connectivity disruptions via timestamped measurements.

## Prerequisites

* **`ooniprobe` CLI binary** (`ooniprobe.exe` on Windows) must be located in one of the following:
  * The same directory as this executable
  * The current working directory (with `--unsafe`)
  * Your system `PATH`

## Workflow

1. **Continuous Monitoring:** Monitors the first nine addresses of `188.114.96.0/24` and `188.114.97.0/24`.
2. **Sequential Reachability Checks:** Tests TCP reachability sequentially (Port `8880`, then `8443`) and logs round-trip time (RTT) and timestamps to the console.
3. **Fallback Scan & OONI Probe:** After three consecutive timeouts, scans configured IPv4 prefixes and runs OONI Probe website tests (`http://<IP>`) for any non-blacklisted, unreachable hosts.

## Interpretation & Limitations

* **Collateral Damage:** Due to the nature of shared Anycast infrastructure (CDNs), blocking a single IP can cause mass collateral damage, affecting thousands of unrelated legitimate services.
* **Network Specifics:** Results are vantage-point specific (ISP, routing, location). A failure proves that a specific path to a shared IP was blocked, not that a specific website was targeted.
* **Methodology:** OONI tests are distinct from TCP checks and follow OONI's specific measurement methodology.
* **Protocol:** OONI inputs use `http://<IP>`; these are not HTTPS checks.
* **Trigger:** Three consecutive timeouts initiate the fallback scan by design to capture sustained match-time blocking; it is not evidence of a total outage.

## Compliance

Intended for non-exploitative reachability measurement in line with Cloudflare's Scans and penetration testing policy.

## Changelog

### Performance & Stability
* **Temporary Directory Handling:** The fallback scan creates one OONI directory and reuses it across all prefixes, removing it on exit.
* **Command-Line Chunking:** OONI inputs are sent in batches of 80 to prevent `"Argument list too long"` errors.
* **Concurrency Tuning:** Fallback probes run with two parallel workers.

### Logic & Features
* **Intelligent Sorting:** Targets are sorted with IPv4 addresses first (numerically), followed by hostnames (lexicographically).
* **Input Sanitization:** Hostnames are filtered to safe characters before being passed to the OONI CLI.
* **Robust Cleanup:** Temporary directories are removed on normal exit and on interrupt (`Ctrl+C` or `SIGTERM`).

## License

Copyright 2026 Jorge "NewEraCracker" Oliveira

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at:

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
