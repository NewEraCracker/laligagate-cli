/*
 * LaLigaGate Reachability Monitor
 *
 * Copyright 2026 Jorge "NewEraCracker" Oliveira
 * SPDX-License-Identifier: Apache-2.0
 *
 * Purpose: Monitors TCP connectivity to specific Cloudflare IPv4 addresses on
 * ports 8880/8443 during football matches to document reported connectivity
 * disruptions via timestamped measurements.
 *
 * Prerequisite: Requires the `ooniprobe` CLI binary (`ooniprobe.exe` on Windows)
 * to be located in the same directory as this executable, in the current
 * working directory (with `--unsafe`), or available in the system PATH.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Workflow:
 * 1. Monitors the first nine addresses of 188.114.96.0/24 and 188.114.97.0/24.
 * 2. Tests reachability sequentially (Port 8880, then 8443) and logs RTT and
 *    timestamps to the console.
 * 3. After three consecutive timeouts, it scans configured IPv4 prefixes and
 *    runs OONI Probe website tests (http://<IP>) for any non-blacklisted,
 *    unreachable hosts.
 *
 * Interpretation & Limitations:
 * - Collateral Damage: Due to the nature of shared Anycast infrastructure
 *   (CDNs), blocking a single IP can cause mass collateral damage, affecting
 *   thousands of unrelated legitimate services.
 * - Network Specifics: Results are vantage-point specific (ISP, routing,
 *   location). A failure proves that a specific path to a shared IP was
 *   blocked, not that a specific website was targeted.
 * - Methodology: OONI tests are distinct from TCP checks and follow OONI's
 *   specific measurement methodology.
 * - Protocol: OONI inputs use http://<IP>; these are not HTTPS checks.
 * - Trigger: Three consecutive timeouts initiate the fallback scan by design to
 *   capture sustained match-time blocking; it is not evidence of a total outage.
 *
 * Compliance:
 * Intended for non-exploitative reachability measurement in line with
 * Cloudflare's Scans and penetration testing policy.
 *
 * CHANGELOG
 *
 * Performance & Stability
 * - Temporary Directory Handling: The fallback scan creates one OONI
 *   directory and reuses it across all prefixes, removing it on exit.
 * - Command-Line Chunking: OONI inputs are sent in batches of 80 to prevent
 *   "Argument list too long" errors.
 * - Concurrency Tuning: Fallback probes run with two parallel workers.
 *
 * Logic & Features
 * - Credential Persistence: Optional `--state-file` flag preserves OONI's
 *   `engine/userauth.state` across runs via atomic file replacement.
 * - Intelligent Sorting: Targets are sorted with IPv4 addresses first,
 *   numerically, followed by hostnames, lexicographically.
 * - Input Sanitization: Hostnames are filtered to safe characters before
 *   being passed to the OONI CLI.
 * - Robust Cleanup: Temporary directories are removed on normal exit and on
 *   interrupt (Ctrl+C or SIGTERM).
 */

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Global variable to hold the resolved path to the OONI binary
var probePath string

/*
 * resolveProbePath finds the ooniprobe binary once at startup.
 * It prioritizes the bundled binary alongside the executable, falling back to the system PATH.
 * If unsafe is true, it also checks the current working directory.
 *
 * @param unsafe Whether to allow searching for the ooniprobe binary in the current working directory.
 * @returns An error if the binary cannot be located, otherwise nil.
 */
func resolveProbePath(unsafe bool) error {
	// On Windows the binary is called ooniprobe.exe, while on all other platforms it's simply ooniprobe
	ooniBin := "ooniprobe"
	if runtime.GOOS == "windows" {
		ooniBin = "ooniprobe.exe"
	}

	// 1. Priority: Binary bundled alongside the executable
	if exePath, err := os.Executable(); err == nil {
		if realExePath, err := filepath.EvalSymlinks(exePath); err == nil {
			exePath = realExePath
		}
		bundledPath := filepath.Join(filepath.Dir(exePath), ooniBin)
		if path, err := exec.LookPath(bundledPath); err == nil {
			probePath = path
			return nil
		}
	}

	// 2. Unsafe Option: Check CWD (useful for 'go run' or local dev)
	if unsafe {
		if absPath, err := filepath.Abs(ooniBin); err == nil {
			if path, err := exec.LookPath(absPath); err == nil {
				probePath = path
				return nil
			}
		}
	}

	// 3. Fallback: Use LookPath to find the binary in the system PATH
	path, err := exec.LookPath(ooniBin)
	if err != nil {
		return err
	}
	probePath = path
	return nil
}

/*
 * delay waits for the given duration or returns early if the context is canceled.
 *
 * @param ctx Context that can cancel the wait.
 * @param d Duration to wait.
 * @returns true if the full duration elapsed, false if the context was canceled.
 */
func delay(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

/*
 * isCloudflareReachableImpl attempts a TCP connection to a host and port.
 * IPv6 brackets are stripped and re-added by net.JoinHostPort, so both
 * bracketed and bare IPv6 addresses are handled.
 *
 * Returns the error to allow the caller to distinguish failure types.
 *
 * @param ctx Context used to cancel the connection attempt.
 * @param hostname IP address or hostname (IPv6 brackets are stripped).
 * @param port TCP port to connect to.
 * @param timeout Timeout for the connection attempt.
 * @returns Round-trip time in ms and true if reachable, otherwise 0 and false.
 */
func isCloudflareReachableImpl(ctx context.Context, hostname string, port int, timeout time.Duration) (int64, bool, error) {
	host := strings.Trim(hostname, "[]") // IPv6 Fix
	address := net.JoinHostPort(host, strconv.Itoa(port))

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dialer net.Dialer
	startedAt := time.Now()

	conn, err := dialer.DialContext(dialCtx, "tcp", address)
	if err != nil {
		return 0, false, err
	}

	// The dial succeeded, so the host is reachable. A close error on a
	// connection we no longer need does not change that result.
	_ = conn.Close()

	rtt := max(1, time.Since(startedAt).Milliseconds())
	return rtt, true, nil
}

/*
 * isCloudflareReachable checks if Cloudflare is reachable by attempting sequential
 * TCP connections to ports 8880 and 8443.
 *
 * Connections are attempted sequentially; if the first port times out, total
 * execution time can reach up to 2x the timeout value.
 *
 * Joins errors from both port attempts when both fail.
 *
 * @param ctx Context used to cancel the probe.
 * @param hostname IP address or hostname.
 * @param timeout Timeout per port attempt.
 * @returns Round-trip time in ms of the first reachable port and true, otherwise 0 and false.
 */
func isCloudflareReachable(ctx context.Context, hostname string, timeout time.Duration) (int64, bool, error) {
	ms, ok, err8880 := isCloudflareReachableImpl(ctx, hostname, 8880, timeout)
	if ok {
		return ms, true, nil
	}
	if ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	ms, ok, err8443 := isCloudflareReachableImpl(ctx, hostname, 8443, timeout)
	if ok {
		return ms, true, nil
	}
	return 0, false, errors.Join(err8880, err8443)
}

/*
 * extractHost pulls the host component out of a URL or host:port string.
 *
 * @param raw URL or host:port string.
 * @returns The host component of the input.
 */
func extractHost(raw string) string {
	s := raw
	if _, after, found := strings.Cut(s, "://"); found {
		s = after
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return addr.String()
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	if before, _, found := strings.Cut(s, ":"); found {
		return before
	}
	return s
}

/*
 * sortFunction orders IPv4 addresses first (numerically) followed by domains/URLs
 * (lexicographically by host, then by full string).
 *
 * @param a First URL or IP address to compare.
 * @param b Second URL or IP address to compare.
 * @returns A negative value if a comes before b, positive if after, or 0 if equal.
 */
func sortFunction(a, b string) int {
	siteA := extractHost(a)
	siteB := extractHost(b)

	ipA, errA := netip.ParseAddr(siteA)
	ipB, errB := netip.ParseAddr(siteB)

	isIPv4A := errA == nil && ipA.Is4()
	isIPv4B := errB == nil && ipB.Is4()

	if isIPv4A && !isIPv4B {
		return -1
	}
	if !isIPv4A && isIPv4B {
		return 1
	}
	if isIPv4A && isIPv4B {
		if cmp := ipA.Compare(ipB); cmp != 0 {
			return cmp
		}
	}
	if cmp := strings.Compare(siteA, siteB); cmp != 0 {
		return cmp
	}
	return strings.Compare(a, b)
}

/*
 * Windows Sockets (Winsock) error codes defined explicitly so classifyNetError
 * can match Windows network failures on any build target without OS-specific
 * build tags.
 */
const (
	wsaEACCES       = syscall.Errno(10013)
	wsaENETUNREACH  = syscall.Errno(10051)
	wsaECONNABORTED = syscall.Errno(10053)
	wsaECONNRESET   = syscall.Errno(10054)
	wsaECONNREFUSED = syscall.Errno(10061)
	wsaEHOSTUNREACH = syscall.Errno(10065)
)

/*
 * classifyNetError maps verbose Go dial errors into concise OONI-style failure
 * strings (df-007-errors) without external dependencies.
 *
 * @param err The error returned by a network dial operation.
 * @returns A short failure string (e.g., "network_unreachable") or empty string if nil.
 */
func classifyNetError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return "interrupted"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "generic_timeout_error"
	}

	switch {
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, wsaECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, wsaECONNRESET):
		return "connection_reset"
	case errors.Is(err, syscall.ECONNABORTED), errors.Is(err, wsaECONNABORTED):
		return "connection_aborted"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, wsaENETUNREACH):
		return "network_unreachable"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, wsaEHOSTUNREACH):
		return "host_unreachable"
	case errors.Is(err, os.ErrPermission), errors.Is(err, wsaEACCES): // Covers EACCES, EPERM, ERROR_ACCESS_DENIED, and WSAEACCES
		return "permission_denied"
	}

	var sysErr *os.SyscallError
	if errors.As(err, &sysErr) {
		return "unknown_failure: " + sysErr.Err.Error()
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return "unknown_failure: " + opErr.Err.Error()
	}

	return "unknown_failure: " + err.Error()
}

/*
 * copyFileAtomic copies src to dst via a temporary file and atomic rename,
 * creating parent directories if needed.
 *
 * @param src Path to the source file.
 * @param dst Path to the destination file.
 * @returns An error if reading, writing, or renaming fails, otherwise nil.
 */
func copyFileAtomic(src, dst string) (err error) {
	// #nosec G304 -- src is operator-supplied via -state-file or derived from it, never remote input
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	// CreateTemp makes a unique file (0600) in the same directory, so the
	// rename stays on one filesystem and concurrent writers don't collide.
	tmp, err := os.CreateTemp(dir, filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName) // best-effort cleanup on any failure
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

/*
 * removeDir removes a directory and all its contents, issuing a follow-up os.Remove
 * to work around a legacy Windows quirk where the empty root directory can remain.
 *
 * @param dir Directory to remove.
 * @returns An error if removal failed, otherwise nil.
 */
func removeDir(dir string) error {
	err := os.RemoveAll(dir)
	if remErr := os.Remove(dir); remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return remErr
	}
	return nil
}

// unsafeHostChars matches any character not allowed in a hostname passed to the OONI CLI.
var unsafeHostChars = regexp.MustCompile(`[^a-zA-Z0-9.:_-]`)

/*
 * runOoniBatch runs OONI Probe website tests against a set of hosts over HTTP.
 * Uses a temporary OONI home directory that is deleted afterwards, unless
 * dirParam is provided by the caller.
 *
 * Uses the globally resolved probePath.
 *
 * @param ctx Context used to cancel the OONI runs.
 * @param hosts Hosts to test; unsafe characters are removed.
 * @param dirParam The OONI home directory, or empty to create a temporary one.
 * @param useCreds Whether to omit `--no-creds` so OONI uses persisted credentials.
 * @returns An error if an OONI run or directory operation failed, otherwise nil.
 */
func runOoniBatch(ctx context.Context, hosts []string, dirParam string, useCreds bool) error {
	if len(hosts) == 0 {
		return nil
	}

	// Use provided directory or create a unique temporary one to isolate OONI configuration and data
	dir := dirParam
	if dir == "" {
		tmpDir, err := os.MkdirTemp("", "ooni-")
		if err != nil {
			return err
		}
		dir = tmpDir
		defer removeDir(dir)
	}

	env := append(os.Environ(),
		"TMP="+dir,
		"TMPDIR="+dir,
		"OONI_HOME="+dir,
	)

	run := func(args ...string) error {
		// #nosec G204 -- probePath is resolved at startup from a trusted location.
		// Arguments are passed as argv entries without a shell, and host values are
		// sanitized and prefixed with "--input=" so they cannot be parsed as flags.
		cmd := exec.CommandContext(ctx, probePath, args...)
		cmd.Env = env
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		return nil
	}

	// Onboard only if config.json does not exist in OONI_HOME
	if _, err := os.Stat(filepath.Join(dir, "config.json")); errors.Is(err, os.ErrNotExist) {
		if err := run("--batch", "onboard", "--yes"); err != nil {
			return err
		}
	}

	baseArgs := []string{"--batch", "run", "websites"}
	if !useCreds {
		baseArgs = append(baseArgs, "--no-creds")
	}

	var currentBatch []string
	for _, host := range hosts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Filter for valid hostname characters (IPv6 not supported) before appending to the input flag
		sanitized := unsafeHostChars.ReplaceAllString(host, "")
		currentBatch = append(currentBatch, "--input=http://"+sanitized)

		// Process in chunks of 80 to prevent exceeding the maximum command-line argument length
		if len(currentBatch) >= 80 {
			args := append(slices.Clone(baseArgs), currentBatch...)
			if err := run(args...); err != nil {
				return err
			}
			currentBatch = currentBatch[:0]
		}
	}

	if len(currentBatch) > 0 {
		args := append(slices.Clone(baseArgs), currentBatch...)
		if err := run(args...); err != nil {
			return err
		}
	}

	return nil
}

/*
 * parallel runs a function over a slice of items using a fixed number of workers.
 * Errors returned by fn are logged and do not stop the other workers.
 *
 * @param ctx Context that stops the workers when canceled.
 * @param num Number of concurrent workers.
 * @param items Items to process.
 * @param fn Function applied to each item.
 */
func parallel[T any](ctx context.Context, num int, items []T, fn func(T) error) {
	if len(items) == 0 || num <= 0 {
		return
	}

	workers := min(num, len(items))
	jobs := make(chan T, len(items))
	for _, item := range items {
		jobs <- item
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)

	for range workers {
		go func() {
			defer wg.Done()
			for item := range jobs {
				if ctx.Err() != nil {
					return
				}
				if err := fn(item); err != nil {
					log.Printf("Error in parallel, should be handled in worker function: %v\n", err)
				}
			}
		}()
	}

	wg.Wait()
}

// prefixPattern matches a /24 base with an optional last-octet range, such as 104.16.93-97.
var prefixPattern = regexp.MustCompile(`^(\d+\.\d+)\.(\d+)(?:-(\d+))?$`)

/*
 * expandPrefixes expands compact IPv4 prefix definitions into individual /24 prefixes.
 * Example: '104.16.93-95' becomes ['104.16.93', '104.16.94', '104.16.95'].
 *
 * @param definitions Prefix strings with an optional range.
 * @returns Expanded list of prefixes and nil, or nil and an error if a definition is invalid.
 */
func expandPrefixes(definitions []string) ([]string, error) {
	var result []string
	for _, def := range definitions {
		matches := prefixPattern.FindStringSubmatch(def)
		if matches == nil {
			return nil, fmt.Errorf("invalid prefix definition: %s", def)
		}

		base := matches[1]
		first, err := strconv.Atoi(matches[2])
		if err != nil {
			return nil, fmt.Errorf("invalid start octet in %s: %w", def, err)
		}

		last := first
		if matches[3] != "" {
			last, err = strconv.Atoi(matches[3])
			if err != nil {
				return nil, fmt.Errorf("invalid end octet in %s: %w", def, err)
			}
		}

		if first > last || first < 0 || last > 255 {
			return nil, fmt.Errorf("invalid range: %s", def)
		}

		for octet := first; octet <= last; octet++ {
			result = append(result, fmt.Sprintf("%s.%d", base, octet))
		}
	}
	return result, nil
}

/*
 * timestamp returns the current local time formatted as YYYY-MM-DD HH:mm:ss.
 *
 * @returns The formatted timestamp string.
 */
func timestamp() string {
	return time.Now().Format("2006-01-02 15:04:05")
}

/*
 * runFallbackScan probes every host in the given prefixes and runs OONI probes
 * on unreachable hosts, skipping blacklisted addresses. Each prefix is processed
 * in turn, and a temporary OONI directory is shared across all prefixes.
 *
 * Preserves and returns the first batch error encountered.
 *
 * @param ctx Context used to cancel the scan.
 * @param prefixes List of /24 prefixes to scan.
 * @param blacklist Addresses to skip.
 * @param timeout Timeout per port attempt.
 * @param stateFile Optional path to persist OONI's `userauth.state` file across runs.
 * @returns An error if the scan was canceled or failed, otherwise nil.
 */
func runFallbackScan(ctx context.Context, prefixes []string, blacklist map[string]struct{}, timeout time.Duration, stateFile string) error {
	dir, err := os.MkdirTemp("", "ooni-")
	if err != nil {
		return err
	}
	// Guaranteed cleanup even if Ctrl+C interrupts execution
	defer removeDir(dir)

	// LIFO defer order: save updated userauth.state first, then remove temp dir
	useCreds := stateFile != ""

	if useCreds {
		tempState := filepath.Join(dir, "engine", "userauth.state")

		// Discard any leftover from a previous crashed run so it can't be
		// saved back over the real state.
		if err := os.Remove(tempState); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to clear stale userauth state: %w", err)
		}

		if _, err := os.Stat(stateFile); err == nil {
			if err := copyFileAtomic(stateFile, tempState); err != nil {
				return fmt.Errorf("failed to restore userauth state: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to inspect userauth state file: %w", err)
		}

		// Only save back once the restore step has succeeded.
		defer func() {
			if _, err := os.Stat(tempState); err == nil {
				if saveErr := copyFileAtomic(tempState, stateFile); saveErr != nil {
					fmt.Fprintf(os.Stderr, "[%s] Warning: failed to save userauth state: %v\n", timestamp(), saveErr)
				}
			}
		}()
	}

	octets := make([]int, 256)
	for i := range 256 {
		octets[i] = i
	}

	var firstBatchErr error

	for _, prefix := range prefixes {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		fmt.Fprintf(os.Stderr, "[%s] Scan: %s.0/24\n", timestamp(), prefix)

		var mu sync.Mutex
		var addresses []string

		// Process all 256 hosts in this /24, two at a time
		parallel(ctx, 2, octets, func(lastOctet int) error {
			ip := fmt.Sprintf("%s.%d", prefix, lastOctet)
			if _, blocked := blacklist[ip]; blocked {
				return nil
			}
			if _, ok, err := isCloudflareReachable(ctx, ip, timeout); !ok && ctx.Err() == nil {
				if errors.Is(err, context.DeadlineExceeded) {
					mu.Lock()
					addresses = append(addresses, ip)
					mu.Unlock()
				} else if err != nil {
					// Treat only timeouts as blocks; record non-timeout socket errors (e.g., local
					// network drops) without queuing OONI probes to avoid false positives.
					// Note: Revisit if ISP middleboxes shift from silent drops to active RSTs/ICMPs.
					fmt.Fprintf(os.Stderr, "[%s] Error probing %s: %s\n", timestamp(), ip, classifyNetError(err))
				}
			}
			return nil
		})

		if ctx.Err() != nil {
			return ctx.Err()
		}

		if len(addresses) > 0 {
			slices.SortFunc(addresses, sortFunction)
			if err := runOoniBatch(ctx, addresses, dir, useCreds); err != nil && !errors.Is(err, context.Canceled) {
				if firstBatchErr == nil {
					firstBatchErr = err
				}
				fmt.Fprintf(os.Stderr, "Caught: %v\n", err)
			}
		} else {
			// Pause briefly before the next prefix to minimize network noise
			if !delay(ctx, 300*time.Millisecond) {
				return ctx.Err()
			}
		}
	}

	return firstBatchErr
}

/*
 * run executes the primary monitoring workflow. It probes nine addresses in
 * each of the two base /24 blocks (18 total). When an address times out three
 * consecutive times, it scans every prefix in ips3 and runs OONI probes on
 * unreachable hosts. Otherwise, it repeats the loop indefinitely until interrupted.
 *
 * @param unsafe Whether to allow searching for the ooniprobe binary in the current working directory.
 * @param stateFile Optional path to persist OONI's `userauth.state` file across runs.
 * @returns An error if initialization or the fallback scan fails, otherwise nil.
 */
func run(unsafe bool, stateFile string) error {
	// Resolve OONI binary once at the start
	if err := resolveProbePath(unsafe); err != nil {
		return fmt.Errorf("failed to resolve ooniprobe binary (try --unsafe if it is in your current directory): %w", err)
	}

	// Intercept SIGINT (Ctrl+C) and SIGTERM for clean shutdown and temp directory removal
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	/*
	 * Ensure 1 ms timer resolution is active on Windows for accurate TCP RTT probes.
	 *
	 * On Windows, the Go runtime (os_windows.go) uses a mechanism called "osRelax".
	 * When all Ps (processors) are idle for osRelaxMinNS (60 ms), the runtime can
	 * call timeEndPeriod(1) to save power, dropping the system timer resolution
	 * back to the default ~15.6 ms.
	 *
	 * On virtualized/hypervisor environments, where Windows guests often lack
	 * paravirtualized high-res timer enlightenments or fall back to coarse virtual
	 * ticks, letting the vCPU go idle between 3-second probes introduces severe
	 * wakeup and scheduling jitter as socket completion events and timers snap to
	 * these coarse tick boundaries. (Linux guests are unaffected because they use
	 * paravirtualized clocks/hrtimers without osRelax.)
	 *
	 * To prevent this portably without OS-specific build tags or syscalls, we start
	 * a lightweight keep-alive goroutine that performs a tiny periodic sleep every
	 * 15 ms (4x per 60 ms window). This prevents the Go scheduler from transitioning
	 * to a fully idle state and keeps the Windows vCPU active enough to avoid
	 * hypervisor idle-wakeup latency and maintain 1 ms timer resolution.
	 */
	isTesting := flag.Lookup("test.v") != nil
	if runtime.GOOS == "windows" && !isTesting {
		go func() {
			// A sleep interval shorter than the runtime's osRelaxMinNS (60ms)
			// keeps the process active enough to prevent the resolution drop.
			ticker := time.NewTicker(15 * time.Millisecond)
			defer ticker.Stop()

			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}

	// IPv4 Cloudflare /24 prefixes from hayahora.futbol
	ips3, err := expandPrefixes([]string{
		"104.16.93-97",
		"104.16.174-175",
		"104.17.24",
		"104.17.74",
		"104.18.1-42",
		"104.18.50",
		"104.18.54",
		"104.18.111",
		"104.20.16-47",
		"104.21.0-96",
		"104.26.0-15",
		"141.101.90",
		"162.159.138",
		"162.159.140",
		"172.64.66",
		"172.64.145-151",
		"172.64.190",
		"172.66.0-1",
		"172.66.40-47",
		"172.66.132",
		"172.66.140",
		"172.66.144-175",
		"172.67.68-75",
		"172.67.128-223",
		"188.114.96-97",
	})
	if err != nil {
		return fmt.Errorf("configuration error: %w", err)
	}
	// Reverse to prioritize frequently observed IP ranges
	slices.Reverse(ips3)

	// Cloudflare IPs in anti-malware definitions
	blacklist := map[string]struct{}{
		"104.21.10.142":  {},
		"104.21.36.104":  {},
		"104.21.44.151":  {},
		"104.21.79.197":  {},
		"172.66.157.253": {},
		"172.67.130.131": {},
		"172.67.155.15":  {},
		"172.67.192.145": {},
		"172.67.200.230": {},
	}

	const maxConfirmAttempts = 3
	const probeTimeout = 650 * time.Millisecond
	basePrefixes := []string{"188.114.96.", "188.114.97."}

	for {
		for _, baseIP := range basePrefixes {
			for i := 0; i <= 8; i++ {
				if ctx.Err() != nil {
					fmt.Fprintln(os.Stderr, "\nShutdown requested, exiting cleanly.")
					return nil
				}
				targetIP := baseIP + strconv.Itoa(i)

				for attempt := 1; attempt <= maxConfirmAttempts && ctx.Err() == nil; attempt++ {
					ms, ok, err := isCloudflareReachable(ctx, targetIP, probeTimeout)

					// If Ctrl+C was pressed during the probe, exit immediately instead of logging a false timeout
					if ctx.Err() != nil {
						fmt.Fprintln(os.Stderr, "\nShutdown requested, exiting cleanly.")
						return nil
					}
					if ok {
						fmt.Fprintf(os.Stderr, "[%s] Reply from: %s in %d ms\n", timestamp(), targetIP, ms)
						break
					} else {
						// Granular Error Reporting: Distinguish timeout from other failures
						if err != nil && !errors.Is(err, context.DeadlineExceeded) {
							// Unlike the original Node.js implementation, which treated any connection
							// failure as a block, non-timeout socket errors (such as local network drops
							// or unreachable routes) are logged without triggering a fallback scan to
							// avoid false positives.
							//
							// Note: Because isCloudflareReachable joins errors from both ports, this
							// branch is only entered when neither port times out. If ISP middleboxes ever
							// shift from silent packet drops to active TCP RSTs or ICMP unreachables on
							// both ports simultaneously, this condition will need to be reviewed.
							fmt.Fprintf(os.Stderr, "[%s] Error from %s: %s\n", timestamp(), targetIP, classifyNetError(err))
							break
						} else {
							fmt.Fprintf(os.Stderr, "[%s] Reply from: %s timed out (%d/%d)\n", timestamp(), targetIP, attempt, maxConfirmAttempts)

							if attempt >= maxConfirmAttempts {
								// No reply: scan every prefix in ips3 and run OONI probes on each unreachable host
								if err := runFallbackScan(ctx, ips3, blacklist, probeTimeout, stateFile); err != nil {
									if errors.Is(err, context.Canceled) {
										fmt.Fprintln(os.Stderr, "\nFallback scan interrupted, temporary files cleaned up.")
										return nil
									}
									return fmt.Errorf("fatal error during fallback scan: %w", err)
								}
								// Exit the monitoring loop after the fallback scan completes
								return nil
							}
							if !delay(ctx, 3*time.Second) {
								fmt.Fprintln(os.Stderr, "\nShutdown requested, exiting cleanly.")
								return nil
							}
						}
					}
				}

				// Maintain a steady monitoring interval to ensure stable reachability measurements
				if !delay(ctx, 3*time.Second) {
					fmt.Fprintln(os.Stderr, "\nShutdown requested, exiting cleanly.")
					return nil
				}
			}
		}
	}
}

/*
 * main is the entry point. It invokes run and exits with a non-zero status code
 * if an unrecoverable error occurs after deferred cleanup completes.
 */
func main() {
	// Enable CWD search to support local development and 'go run' scenarios
	var unsafe = flag.Bool("unsafe", false, "allow searching for ooniprobe in the current working directory")
	var stateFile = flag.String("state-file", "", "path to persist OONI userauth.state across runs (enables anonymous credentials)")
	flag.Parse()

	if err := run(*unsafe, *stateFile); err != nil {
		fmt.Fprintf(os.Stderr, "Fatal error: %v\n", err)
		os.Exit(1)
	}
}
