# Windows and Linux performance audit

## October 10, 2026

Baseline: `b1312cb`. This audit measured the deployed Windows workstation and
native Ubuntu 26.04/kernel 7.0 Linux host, then tested and deployed two scoped
control-plane optimizations. Payload forwarding, DNS attribution, health-check
intervals, profiles and executable inclusion policy are unchanged.

### Paired measurements

| Operation | Before | After | CPU reduction |
| --- | ---: | ---: | ---: |
| Windows complete active-state check | 14.77 ms CPU / 17.37 ms elapsed | 4.53 ms CPU / 6.70 ms elapsed | 69% |
| Linux nftables mark/zone inventory scan | 5.17 ms CPU | 2.11 ms CPU | 59% |

Windows used ten alternating rounds of twenty checks per version, in one
PowerShell process against the same running stack. The table reports mean
per-check CPU and elapsed time. Process CPU accounting has finite timer
resolution; these are aggregate estimates, not individual-call precision.

Linux used twenty alternating rounds of twenty scans per version, on the
native host against one captured 315-entry live nftables snapshot. The table
reports median round CPU per scan. Old and new implementations produced the
same mark/zone inventory. The production health check scans before and after
its DNS readiness probe; both observations remain fresh.

### Changes

Windows previously enumerated process modules to obtain each DNS/WFP host's
executable path on every two-second supervision pass. The controller now uses
`QueryFullProcessImageName` with a short-lived, pinned process handle. It still
checks the actual executable path each time, rejects inaccessible/exited
processes, and never caches ownership by PID. The small interop helper is
compiled once per controller process, on its first identity check.

Linux previously allocated temporary dictionaries, sets and return pairs at
every level of its recursive firewall JSON traversal. It now accumulates into
one mask and set per scan. Every expression is still visited; a fully occupied
mark mask does not bypass rejection of a later unknown expression. There is
no cross-check cache of firewall or ownership state.

### Live resource samples

CPU percentages below refer to **one core**, not the whole machine. Samples
cover 90 seconds of the existing desktop/server workload, without an artificial
saturation workload. They are indicative operational readings, not matched
whole-host A/B experiments.

| Sample scope | CPU before | CPU after | Memory before | Memory after |
| --- | ---: | ---: | ---: | ---: |
| Windows persistent processes | 1.74% | 1.15% | 230.4 MiB private | 227.6 MiB private |
| Linux controller cgroup | 3.63% | 3.44% | 21.7 MiB | 17.6 MiB |

Services restarted between samples. Memory differences can reflect restart and
warm-up effects and are not attributed to the code changes.

The Windows sample includes the persistent controller host, PowerShell
controller and tray, DNS dispatcher, WFP host and tunnel host. It excludes
short-lived validation children, Windows service/provider work, and kernel or
driver CPU. Linux service-cgroup accounting includes the controller's child
processes but excludes kernel packet processing. The two scopes are therefore
not directly comparable.

Separately, 30 seconds of kernel BPF accounting on the busy Linux host measured
4.31% of one core across the project's hooks. The most active were file-open
(57,709 calls/s), receive (70,012/s), send (31,069/s), and file-permission
(18,677/s) hooks. Socket classification averaged 2.68 microseconds inside the
hook, once per new socket. These figures include accounting instrumentation
and concurrent host work; they exclude hook-entry overhead, nftables,
conntrack, routing and WireGuard encryption. Accounting was enabled with a
scoped BPF statistics descriptor and verified stopped after closing it.

### DNS and packet path

All timings are milliseconds. Percentiles describe successful responses; the
Linux after column is the completed recheck described below.

| Resolver path | p50 before | p50 after | Tail before | Tail after |
| --- | ---: | ---: | ---: | ---: |
| Windows physical, raw UDP | 6.41 | 7.53 | p99 8.27 | p99 8.98 |
| Windows system DNS | 10.43 | 11.33 | p99 14.84 | p99 14.95 |
| Windows tunnel, raw UDP | 146.49 | 146.82 | p95 151.31 | p95 147.98 |
| Linux host resolver | 0.28 | 0.37 | p95 6.99 | p95 2.62 |
| Linux tunnel resolver | 145.83 | 146.14 | p95 147.59 | p95 148.77 |

The median paired Windows system-minus-raw difference was 4.15 ms before and
3.78 ms after. This is an operational observation, not an attributed DNS-path
improvement: neither optimization changes DNS forwarding.

All recorded Windows requests and the eighty baseline Linux requests succeeded.
The first post-deployment Linux attempt hit one three-second timeout before the
harness wrote its buffered results; the failing lane was not recorded. The
harness was changed to retain each result immediately, and the next eighty
requests completed without errors. Linux remained ready, with protection
verified and no automatic service restarts. The timeout's cause is unresolved;
the successful recheck does not erase it.

Windows alternated 200 ordinary Windows DNS Client requests with 200 raw UDP
requests to the physical resolver, using four common names. Timings come from
the existing native probe functions in one process, excluding process launch.
Windows cache bypass was requested; upstream resolvers could still be warm.
The tunnel row uses twenty raw UDP requests to the profile resolver.

Linux alternated forty unmarked host-resolver requests with forty temporarily
marked UDP sockets through the existing tunnel. No executable enrollment or
routing changes were needed. This measures the resolver path, not an additional
proof of executable classification. The host resolver can cache answers.

The approximately 146 ms tunnel DNS round trip dominates these paths; the
control-plane optimizations do not remove provider/WAN distance. A different
provider endpoint may reduce application latency, but changing the user's
profile was outside this optimization. DNS cache isolation and attribution
waits were retained.

Both implementations leave payload forwarding in the kernel. The Windows WFP
host slept without measurable process CPU in the baseline window. No new
throughput-saturation or full packet-path A/B experiment was performed on the
production machines. Earlier controlled Linux packet and stream results remain
in [Linux overhead measurements](linux-performance.md); they are historical,
not new results from this audit.

### Verification and boundaries

- 297 Linux unit tests and the native parsing, policy, boot and preemption
  checks passed.
- Windows optimized native self-tests and all nine PowerShell test scripts
  passed, including live/foreign/exited process identity cases. The WSL-backed
  installer ACL fixture was rerun using Windows-native temporary storage.
- Firewall tests cover combined masks/zones, changed live input, large rulesets,
  invalid zones and unknown expressions after all mark bits are already used.
- Deployment verified source/artifact hashes, preserved configuration and
  permissions, Windows service/DNS health, and Linux readiness with unchanged
  pinned enforcement, allocation, generation and inclusion policy.
- Public-tree and whitespace checks passed. Private measurements and rollback
  artifacts stay outside the published tree.

This establishes lower measured overhead for the changed operations. It does
not prove a theoretical minimum, worst-case latency, maximum throughput or
long-term stability. Further broad reductions would require changing the
PowerShell/Python supervision architecture or verification cadence; neither
was weakened to improve a benchmark. Existing [platform limitations](limitations.md)
and [Linux operating limits](linux.md) still apply.

Raw samples, benchmark sources and deployment checks are retained locally under
`local/performance/20261010/`. The local evidence manifest has SHA-256
`9ed831effab89742d09e74496f7e99f6011e1489e2d7942cd3aea338d46084e3`.

## October 11, 2026: broader audit and implementation

Baseline: `0259e76`. The follow-up examined supervision, native helpers, kernel
hooks and maps, network inventory, DNS allocation/framing/logging/attribution,
UI memory, build options and host tuning. The changes below preserve the same
health intervals and routing policy.

### Implemented changes and measurements

- Windows reuses a private PowerShell validation worker for periodic NRPT and
  dispatcher checks. Each request invokes the existing script in a fresh script
  scope, reloads configuration and observes live state. Anonymous pipes allow
  only the two validators. The 45-second deadline remains; failure discards the
  worker, and a kill-on-close job contains its probe descendants. Stack stop
  and controller shutdown dispose the worker. Startup/recovery mutations still
  use separate component processes. Owned validation/component process handles
  are now disposed explicitly.
- Linux daemon observations reuse a native helper over private anonymous pipes.
  Only twelve immutable kernel BTF function IDs survive between requests; the
  parsed BTF is freed. Every request opens a fresh pin-directory lock and repeats
  map, link, program, configuration and policy checks. The helper keeps no live
  object descriptors while idle. Artifact replacement invalidates the worker;
  timeout, crash, malformed or excessive output fails the check and discards it.
  CLI operations remain single-use. The kernel programs, map layouts and ABI
  are unchanged.
- Linux hashes the owned nft table once per fresh network snapshot. The two
  independent network observations around DNS probing remain intact.
- Linux command capture enforces 32 MiB stdout and 1 MiB stderr limits while
  reading. It multiplexes input/output, rejects incomplete results, redacts
  command diagnostics and kills/reaps its fixed helper on timeout or overflow.
  This bounds peak buffering; it is not presented as a normal-load CPU saving.
- Windows UDP ingress uses one 65,535-byte receive buffer and copies only the
  received bytes into each request. A 128-byte query therefore no longer retains
  a 65,535-byte vector while waiting for attribution/upstream. At 256 outstanding
  queries of that size, request-buffer capacity falls by approximately 15.9 MiB,
  less the single shared receive buffer. This excludes response buffers, socket
  storage and thread stacks. Maximum-sized UDP/TCP exchanges remain supported.
- TCP DNS sends prefix and body together using scatter/gather in both directions,
  retaining partial-write handling and absolute deadlines. An ordinary complete
  write needs one send call instead of two. A 600-request loopback comparison
  passed; observed latency differences were small/noisy, so no WAN latency
  improvement is claimed. Tray text changes only when its displayed value changes.

Five alternating Windows rounds, after warmup, measured the two validators at
1,715.625 ms CPU/pass in fresh processes versus 106.25 ms in the contained worker
(93.8% lower); elapsed time was 2,596.7 versus 882.3 ms. All validations passed.
These figures cover validator process CPU, excluding the parent's small pipe
handling cost, native probe grandchildren and Windows providers. A previous
paired run gave 1,884.375 versus 112.5 ms. The warm worker used about **162 MiB
private memory** in the isolated benchmark: this deliberately trades persistent
memory for far less repeated startup CPU. It is not a minimum-memory design.

Ten alternating Linux rounds of snapshot, DNS probe, snapshot measured combined
caller/helper CPU at 43.60 versus 2.60 ms (94.0% lower), and elapsed time at
189.2 versus 148.5 ms. All forty snapshots matched the installed enforcement
identities and policy. The helper used about 5.1 MiB RSS. CPU combines caller
process time with reaped-child accounting for the baseline and scheduler runtime
for the resident helper; RSS is process memory, not kernel map memory.

Eight complete healthy checks per version measured 140.21 versus 101.39 ms CPU
(27.7% lower), including children and the resident helper. Elapsed time was
283.8 versus 244.4 ms. These full-check batches were sequential, not alternating,
and include concurrent host work. They support the direction of the more tightly
paired helper result, not a precise whole-host CPU prediction.

### Disposition of the remaining opportunities

| Area | Decision and evidence needed before another implementation |
| --- | --- |
| Native Windows tray | Promising: the PowerShell tray previously used 83 MiB private memory. Requires equivalent menus, profile import/rollback, permissions and UI validation. No measured native replacement yet. |
| Native Windows controller | Could eliminate interpreter memory, including the new worker tradeoff. Recovery/ownership/hold behavior makes this a separate substantial port. |
| Batched native Linux network inventory | 33 commands per baseline check; the worker removes three launches. Replacing the remaining command parsers with netlink/nft/WireGuard APIs needs fresh-state and foreign-rule parity tests. Parallel launches alone do not establish lower CPU. |
| Sparse long-path BPF map | About 4.13 MiB reserved while empty. `BPF_F_NO_PREALLOC` needs map migration, allocation-failure/rollback and disposable-kernel testing. Keep the existing map ABI. |
| Negative-role BPF cache | About 6 MiB; file-open hooks consumed about 3% of one core under the sampled workload. Need hit/miss and contention measurements before trading memory for extra lookup work. |
| Guard epoch lookups and nft chain traversal | Potential per-operation savings, but concurrent updates, hook priorities, conntrack zones and foreign rules are correctness boundaries. Require controlled packet/kernel tests. |
| Socket classifier representation | Only about 0.019% of one core in the sample. Existing short-path tier and once-per-new-socket classification make this lower priority than file guards. |
| Upstream UDP response buffers | Still reserve up to 65,535 bytes after a reply becomes readable. Sizing from queued bytes introduces another socket query; no measured net gain yet. |
| DNS logging and ETW event-ID/metadata filtering | Potential burst-load improvements. Need event-loss, schema-version and diagnostic-retention tests; do not remove failure evidence or narrow attribution coverage speculatively. |
| IOCP/async DNS instead of threads | Requires bounded queues, fairness, cancellation and saturation/tail-latency comparison. Current low query volume does not justify claiming an improvement from a rewrite. |
| Upstream socket/connection pooling | Must retain source binding and isolate transaction IDs, peers, questions, late replies, resets and configuration generations. No verified workload benefit yet. |
| Private route-partitioned DNS cache/coalescing | Could save WAN work, but changes behavior. Requires attribution before cache lookup, TTL/EDNS/DNSSEC handling and strict direct/tunnel isolation. Never enable a shared cross-route cache. |
| Attribution wakeups and process-cache eviction | Per-key wakeups and incremental eviction could help bursts/churn. Current sampled classification p99 was 2 ms; benchmark contention before adding structures. Preserve PID creation-time identity. |
| Notifications replacing supervisor polling | Could reduce idle wakeups. Must preserve detection intervals and recover from lost notifications; only redundant tray updates were removed now. |
| Incremental Windows application-list updates | Reduces management disruption, not idle CPU. Needs coordinated WFP/DNS policy generations and rollback. |
| LTO/PGO/toolchain settings | Already optimized builds. Require representative A/B CPU and size measurements; no blanket compiler upgrade or `-O3` change. |
| MTU, offloads, NIC queues/IRQ affinity | Hardware/workload-dependent throughput/latency tradeoffs. No blind production tuning. |
| Provider endpoint and application connection reuse | Could dominate end-user latency (prior tunnel DNS around 146 ms), but changes the profile/application rather than split overhead. No changes made. |

The resource-bound tests cover output overflow before a newline, stderr floods,
large simultaneous input/output, hangs, crashes, malformed output and child
reaping. Worker tests cover fresh inputs, failed checks, artifact replacement,
process reuse and shutdown. Native ownership tests inject replaced maps, links
and programs after metadata reuse and require rejection. Windows tests include
maximum UDP/TCP frames and real socket deadlines; disposable Windows CI also
checks nested worker cleanup under SCM and the DNS Client/ETW path.

The WSL-backed installer ACL fixture still cannot set Windows ACLs on the Linux
filesystem. The equivalent PowerShell suites run with Windows-native temporary
storage, and the throwaway real-SCM recovery test runs from NTFS. The disposable
native-kernel suite is not run on production: no BPF policy, map or nft rule
changes are included here. These checks do not establish maximum DNS QPS,
line-rate throughput or a weeks-long soak.

Private measurements and scripts are retained under `local/performance/20261011/`.

### Deployment verification

The implementation and console-encoding fix were published as `5a5a2e3` and
`c317d49`. [CI for the deployed source](https://github.com/kylejduan/Wireguard-DNS-Program-Split/actions/runs/38138767821)
passed Linux unit/native checks and Windows native, PowerShell, real SCM and
DNS Client/ETW checks. Locally, 313 Linux unit tests, the native Linux checks,
ten Windows PowerShell suites, native Windows self-tests and the throwaway
real-SCM recovery test passed. The first Windows CI attempt exposed a UTF-8
stdin-preamble difference; it was reproduced locally, fixed in the pipe
protocol, and retained as a regression test alongside Unicode output coverage.

Both live installations were updated with rollback copies retained. Linux
artifact hashes were verified, and configuration, BPF object, pinned map/link
identities, policy, allocation and generation were preserved. A 60-second sample
of the deployed controller cgroup, including its children, averaged 2.79% of one
core and about 20.3 MiB of cgroup memory. It stayed ready with protection verified,
stable processes and zero automatic restarts. The temporary candidate staging
was removed; the root-private rollback copy remains.

Windows installed hashes match the verified sources/build. Only the four
expected existing files changed and the validation worker was added; existing
ACLs, configuration, profiles, drivers and other binaries were preserved.
System and tunnel DNS passed after deployment. During a 90-second sample the
controller, worker, tray and native processes kept the same PIDs, and two
periodic dispatcher validation passes completed. The worker used 136.8 MiB
private memory in this live sample. The sum of the seven persistent process CPU
rates was about 2.14% of one core; this excludes transient probes and external
Windows providers and is not a whole-system measurement. The tray task was
running, the stack was active, the installation remained under Program Files,
and the legacy ProgramData directory was absent.

These are short deployment checks, not a long-term stability or saturation proof.

## October 14, 2026: fail-closed release deployment

The fail-closed changes were published as `c5c84ba`.
[CI for the deployed source](https://github.com/kylejduan/Wireguard-DNS-Program-Split/actions/runs/38596681911)
passed the Linux unit and native checks and the Windows native, PowerShell,
real SCM, DNS Client/ETW, persistent WFP and dispatcher supervision checks.
Locally, 336 Linux unit tests, the native Linux checks, 112 privileged checks in
a disposable VM, the Windows native self-tests and the PowerShell suites passed.

The Windows workstation was upgraded in place without stopping enforcement:
the earlier release's controller was ended without teardown, the files were
replaced with hash and ACL checks, and the persistent filter set was committed
before the earlier filter host ended. The first attempt stopped on an
over-strict identity check in the deployment script (WMI reports a renamed
running image under its original path) and rolled itself back, verified, in
13 seconds; the corrected attempt succeeded. After deployment:

- `wfp-probe.exe status` reported 20 filters (10 per listed application,
  8 boot-time), and every component validation passed. The dispatcher reported
  `etw-filter=query-event`.
- A listed browser's 14 external connections all used the tunnel address and
  none the physical address; unlisted egress kept the ISP address. A listed
  application's DNS went through the tunnel and an unlisted lookup went direct.
- With the tunnel stopped for 45 seconds, the listed browser was active but had
  no external connection, while unlisted egress worked; the tunnel recovered
  33.5 seconds after it was released.
- A killed dispatcher was replaced and answering in 0.26 seconds. With the
  controller killed, all 20 filters stayed in place, and the service recovered
  in 10.8 seconds.
- Configuration, profiles, drivers, the WireGuard runtime and service settings
  were unchanged. BFE restart, reboot and uninstall were not exercised on the
  live host, and CI does not exercise them end to end either; see
  [reliability](reliability.md) for what remains to be observed.

On the Linux reference host the CLI, loader and BPF object were replaced with
the running guard adopted unchanged. A 60-second sample of the controller
cgroup averaged 2.43% of one core and 17.0 MiB, ready with protection verified
and no restarts. The new guard programs, 1,024-entry maps and the settle drain
take effect at the host's next boot. A rehearsal of the same swap in the
disposable VM marked every one of about 8.3 million sockets created during it.

These are short deployment checks, not a long-term stability or saturation proof.

## October 14, 2026: supervision hardening release deployment

A whole-codebase performance and reliability review of 0.3.0 led to the
changes published as `394a145`.
[CI for the deployed source](https://github.com/kylejduan/Wireguard-DNS-Program-Split/actions/runs/38679614288)
passed. Locally, 344 Linux unit tests, the native Linux checks, 118 privileged
checks in a disposable VM, the Windows native self-tests and the PowerShell
suites passed.

On the Linux reference host the controller, loader, BPF object and controller
unit were replaced in place with the running guard kept, and the installation
record was rewritten to match. A 60-second sample of the controller cgroup
averaged 0.99% of one core and 16.6 MiB, down from 2.43% and 17.0 MiB for 0.3.0,
mainly because unchanged ruleset listings are no longer re-read and re-analysed
on every check.

The Windows workstation was upgraded in place with the persistent filters,
NRPT rule and tunnel kept. The first attempt stopped on a wrong expectation in
the deployment script: the supervisor started a fresh dispatcher from the new
image instead of adopting the renamed running one. The script rolled back, and
the corrected attempt succeeded. After deployment:

- The supervisor's new dispatcher answered 1.28 seconds after the controller
  started. All component validations passed, including with the component and
  probe logs held open for reading only.
- The fail-closed checks of the 0.3.0 deployment passed again: a listed
  browser used only the tunnel address, had no external connection while the
  tunnel was stopped, and kept all 20 filters through a controller kill.
- Unlisted lookups through the dispatcher took 16.7 ms at the median, against
  16.6 ms before, and the dispatcher's own classification 0.09 ms against
  0.07 ms. Only the configured router resolver is present on this host, so the
  resolver failover was exercised in CI rather than live.
- Settled over 180 seconds, the controller service, controller, validation
  worker, dispatcher and tunnel host used 1.28% of one core, against 1.16% for
  the same processes on 0.3.0, excluding the short-lived bounded runs. The
  validation worker's handle count cycled between about 760 and 1,020 with
  garbage collection over five minutes, without growth.
- Earlier backups inside the installation directory, a migration backup and a
  42 MB log from before rotation existed were removed.

These are short deployment checks, not a long-term stability or saturation proof.

## October 15, 2026: final review release, uninstall and fresh install

A final whole-codebase review of 0.3.1 led to the changes published as
`666cdfc`.
[CI for the deployed source](https://github.com/kylejduan/Wireguard-DNS-Program-Split/actions/runs/38708068780)
passed. Locally, 372 Linux unit tests, the native Linux checks, 125 privileged
checks in a disposable VM, the Windows native self-tests and the PowerShell
suites passed.

On the Linux reference host only the controller package changed, replaced in
place with the running guard and network kept. The post-NAT DNS guard and the
other firewall rule changes take effect when the owned table is next created,
at the next boot or activation. The host had no foreign NAT, header rewrite,
packet copy or unmodelled mark target, so its rules are accepted with the same
reservation as before.

The Windows workstation was taken through a full uninstall and fresh install
instead of an in-place swap, preserving the profile and inputs in a directory
restricted to SYSTEM and Administrators. The first attempt stopped on two
faults in the deployment script itself after a verified clean uninstall, and
fell back to a fresh 0.3.1 installation, which was verified healthy. A second
run from the preserved inputs then uninstalled that and installed 0.3.2.

- Uninstall removed both services, the persistent filter set, the NRPT rule,
  the adapter, the tray task, the ETW sessions, the endpoint route and the
  installation directory, and restored the DNS cache and browser policy values.
  System DNS then worked directly and a listed application left from the ISP
  address. The PIA driver package is kept by design. Two empty browser policy
  keys present before the original installation were absent afterwards; the
  product's restore keeps such keys, and they disappeared outside it.
- The fresh 0.3.2 installation used the same inputs and passed every component
  validation. A listed browser's connections used only the tunnel address,
  never the physical address or IPv6, and its DNS took the tunnel lane while an
  unlisted lookup went direct. Validation passed with the logs held open for
  reading only.
- With the tunnel stopped for 45 seconds the listed browser had no external
  connection while unlisted egress worked; the tunnel recovered in 33.7
  seconds. A killed dispatcher was replaced in 0.14 seconds. With the
  controller host killed, the filter set stayed present and the service
  recovered in 3.2 seconds.
- Over 180 seconds the stack used 1.52% of one core including its short-lived
  probes, against 1.51% for 0.3.1, and unlisted lookups took 15.9 ms at the
  median against 15.5 ms.
- A BFE restart could not be exercised: this host's service descriptors deny
  Administrators the right to stop BFE and the firewall service. Enforcement
  at boot and traffic across a dispatcher or controller kill were not observed
  live either.

The preserved inputs, including the private key, were deleted after the
installation was independently verified.

These are short deployment checks, not a long-term stability or saturation proof.

## October 15, 2026: first workstation reboot and boot adoption release

The Windows workstation was rebooted on 0.3.2, the first reboot observed live
since the filters became persistent. The stack recovered without intervention.

- The persistent set was present from boot: 20 filters including 8 boot-time.
  The controller started 26 seconds after boot and the tunnel 4.6 seconds after
  the controller. The NRPT rule and dispatcher had survived the reboot.
- A listed browser's connections used only the tunnel address and its DNS took
  the tunnel lane, while unlisted egress and DNS went direct. Over 60 seconds
  the stack used 0.94% of one core.
- The PIA callout driver, which starts on demand, was loaded only by the first
  30-second health check, 32 seconds after the tunnel was up. Until then the
  filters blocked the listed applications: fail-closed, but slower than needed.
  The boot was also logged as a tunnel failure with a health-failure capture.

0.3.3 loads the driver alongside the tunnel start, logs boot adoption as such,
validates the whole stack on the next pass, and no longer holds the tunnel down
while the physical resolver does not answer. Only `Controller.ps1` changed, so
the workstation was updated by replacing that file and killing the controller
host with the tunnel stopped, which reproduces the boot adoption path.

- The restarted controller logged the adoption, saved no capture, started the
  tunnel and ran every validation 2.2 seconds after the tunnel answered,
  instead of after 30 seconds. The dispatcher kept running through the
  controller host's restart, and the filter set stayed present.
- The driver was already running, so loading it during adoption was covered by
  tests rather than this check.

Two further reboots on 0.3.3 showed the whole path live. Each time the
controller logged the adoption, loaded the PIA driver while the tunnel started,
and passed every validation two seconds after the tunnel answered, with no
warning and no capture. The driver and tunnel were both ready 29 seconds after
boot, against 63 seconds on 0.3.2, and the persistent set was present
throughout. A listed browser's traffic was not sampled during these boots;
afterwards the tunnel and direct exits were the VPN and ISP addresses, and the
stack used 0.73% of one core over 30 seconds.

## October 31, 2026: Windows recovery overhead

The installed stack was sampled for 60 seconds after the network-recovery and
listener-check fixes. Its six persistent processes used **1.17% of one CPU core**
and **297.8 MiB of private memory** in total. All six remained alive. This scope
includes the controller host, PowerShell controller, validation worker and tray,
DNS dispatcher and tunnel host. It excludes short-lived probes and kernel/driver
CPU. This is an operational sample, not a matched whole-application A/B test.

A paired microbenchmark found avoidable work on the two-second controller pass:
the recovery watcher re-invoked the native-helper script before discovering that
its thirty-second observation was not due. It now loads the helper only when its
type is absent. Native observations, current policy/budget reads, event checks and
all recovery guards remain fresh at their original cadence.

| Watcher operation | CPU per call | Elapsed per call |
| --- | ---: | ---: |
| Observation not due, before helper reuse | 3.24 ms | 8.10 ms |
| Observation not due, with helper reuse | 0.43 ms | 0.40 ms |
| Complete healthy observation, with helper reuse | 11.56 ms | 41.31 ms |

The idle-path comparison alternated six paired rounds of 500 calls per version
in one warmed PowerShell process against the same live installation. Complete
observations used four rounds of 25 calls and include enrollment/budget parsing,
Ethernet and Wi-Fi native reads, and eligibility checks. Hardware-changing actions
were replaced with a rejecting stub in the benchmark. No recovery action occurred.
The roughly 87% CPU reduction applies to the watcher's idle check, not the entire
application. Aggregate process CPU accounting has finite timer resolution.

The earlier 3.43 ms measurement covered only native interface/WLAN queries; it
excluded the complete watcher and must not be used as its total cost. The resource
sample above preceded helper reuse and does not establish a whole-stack speedup.
No new throughput-saturation, gaming-latency or worst-case packet-path A/B test was
performed. Persistent payload filtering, kernel forwarding and DNS attribution
behavior are unchanged by this helper-reuse optimization.

## November 1, 2026: native supervision and attribution work

Two changes remove work without changing observation intervals or routing rules:

- The dispatcher supervisor computes its state-file paths once and opens the
  mutation mutex only when its pinned child is absent or has exited. A healthy
  child still has its process, state files and readiness observed every 250 ms;
  local heartbeats remain one second apart. The ten-second failure grace,
  startup grace and fifteen-second NRPT fallback are unchanged.
- Hint insertion, overflow and event-loss updates no longer wake every query
  waiting for an attribution barrier. Those updates cannot satisfy the barrier
  predicate. Sentinel processing and flush/loss-check progress retain their
  notifications, and both progress markers are still required before a direct
  decision. A regression check injects hints, loss and overflow while a barrier
  is pending, then verifies that a sentinel alone still cannot finish it.

Six alternating baseline/candidate pairs were measured in isolated Windows
fixtures, using the production code and the same compiler options. These are
measurements of the specified operations, not whole-program speedups:

| Fixture | Baseline | Candidate |
| --- | ---: | ---: |
| Healthy supervision, total CPU for 6 x 2,000 passes | 2,781 ms | 2,031 ms |
| Healthy supervision, median elapsed per 2,000 passes | 591 ms | 504 ms |
| Attribution contention, total CPU for 6 x 10,000 events | 1,359 ms | 16 ms |
| Attribution contention, median elapsed per 10,000 events | 220 ms | 5.75 ms |

The supervisor fixture uses actual loop/file helpers with private temporary
state and a private mutex. A held live child and successful heartbeat are
supplied by the fixture, and its normal sleep is replaced with a fixed pass
count to measure work per pass. No installed service or live network is used.
The attribution fixture holds eight queries at synthetic barriers while feeding
hint/loss events, then releases both barrier progress markers. The public
`tests/native/attribution-benchmark.cpp` harness includes the production
dispatcher translation unit; it opens no DNS sockets or ETW sessions. Compare
the same harness against baseline `d9095f9` and the candidate, alternating order.
Build it with the normal native C++20/static options and `-municode`, linking
`ws2_32` and `tdh`; `BENCH_SOURCE` can select a different checkout's dispatcher.

For one candidate run after the normal native build creates `build/`:

```sh
x86_64-w64-mingw32-g++ -std=c++20 -O2 -static -municode \
  tests/native/attribution-benchmark.cpp -o build/attribution-benchmark.exe \
  -lws2_32 -ltdh
./build/attribution-benchmark.exe 10000 8
```

Process CPU accounting is coarse: the candidate attribution total is one timer
quantum, and a zero per-round reading does not mean zero cost. The contention
fixture deliberately exposes needless wakeups; it does not establish a similar
improvement in DNS latency, game latency, throughput or normal idle CPU. Real
ETW and service-lifecycle tests remain necessary alongside these fixtures.


## November 6, 2026: DNS isolation and reboot verification

The Windows dispatcher now bounds slow tunnel DNS exchanges, executable-image
resolution and diagnostic logging. The normal payload path, WFP rules, DNS
privacy policy and health-check cadence are preserved. Details and failure
bounds are in [DNS outage isolation](dns-isolation.md).

### Failure-isolation evidence

[CI 42190721000](https://github.com/kylejduan/Wireguard-DNS-Program-Split/actions/runs/42190721000)
passed Windows native/PowerShell checks, service/supervisor lifecycle tests,
real DNS Client/ETW integration and Linux unit/native checks at `878ec5f`.
Privileged Linux VM acceptance was not run; Linux runtime code is unchanged
from 0.3.3.

The disposable Windows fixture offered 1,200 selected and 240 distinct-name
direct lookups over twelve seconds while the tunnel resolver was silent:

| Dispatcher | Direct successes | Successful direct DNS p99 |
|---|---:|---:|
| Pre-hardening baseline `dd5ddfa8` | 105 / 240 | 2.12 ms |
| Hardened dispatcher | 240 / 240 | 2.01 ms |

Latency among successful requests alone hides the baseline's 135 failures.
Receiver-side checks confirmed selected names never reached the direct
resolver. Selected DNS recovered under load when the same tunnel responder
resumed. This proves the tested outage scenario, not arbitrary flood immunity.

A separate compile-only fault build delayed twenty executable-image lookups
by five seconds each. Warmed direct-process DNS succeeded 240/240, with
67.32 ms p99, no incomplete ordering barriers and no stalled selected name at
the direct resolver. Thus faults can still add DNS latency. Four stuck image
resolutions can refuse new uncached identities; cached identities remain
available, subject to the existing same-name quarantine. The fault build is
never used as the normal dispatcher.

Native tests also cover process-lifetime cache keys, late completion and
reloads, queue contention, final log-drop notices, cancellation and bounded
worker ownership. Identical counterfactual tests held the original consumer
for 3,113 ms across twenty slow identities versus 164 ms with the shared wait
budget. This budget uses fixed windows and is not a hard real-time guarantee.

### Cost and scope

In the same CI fixture, warm dispatcher private memory changed from 1.64 to
1.80 MiB and its thread count from eight to thirteen. During the outage the
old/new samples were 25.63/15.03 MiB and 243/140 threads. These are dispatcher
samples, not total operating-system costs.

A sixty-second reference-workstation sample after activation measured 0.0317%
of the 32-logical-processor machine's CPU (about 1.02% of one core) and
483.3 MiB private memory across ten persistent product processes and console
children. The dispatcher itself used 4.58 MiB and 0.104% of one core (about
0.0033% of machine CPU). Most private memory remains in PowerShell; no
controller/tray rewrite or reduction in that cost is claimed. The October 31
sample counted six processes and excluded console children; it used a different
installation and process set, so the 297.8/483.3 MiB figures are not a controlled
memory regression comparison. These samples exclude transient helpers and
system-wide driver, DPC and interrupt work.

No bulk-download gain is claimed. Receive segment coalescing was configured
on but operationally restricted by WFP compatibility on the reference host.
That observation does not identify a responsible driver or measure its
throughput impact. No offload flags or kernel drivers were changed.

### Live reboot observation

After activation, a normal workstation reboot independently verified the
installed binary hash, service command paths, current process ownership,
Automatic controller/Manual tunnel startup, preserved profile/settings/app
hashes, logs/profile permissions, owned NRPT policy, WFP identities and PIA
callout registration. System DNS, tunnel DNS and HTTPS succeeded. The tray
started at logon and no product file replacements remained pending.

The controller started about 27 seconds after OS boot, the tunnel about
33 seconds after boot, and the first full filter/dispatcher/tunnel validation
completed about 37 seconds after boot. The physical interface was correctly
rediscovered after its numeric index changed. Subsequent health checks passed.
An early Wi-Fi observation was deferred
while its interface was unavailable; it triggered no adapter reset. A later
four-second HTTPS connection probe timed out, while five immediate follow-up
Windows requests and WSL HTTPS succeeded without intervention. Its cause was
not isolated. These are observations of this reboot, not a startup-time or
long-term
availability guarantee. Private host identifiers, keys, logs and rollback
files are not part of this source release.

## November 6, 2026: native tray and optimization closeout

Release 0.5.0 replaces the resident Windows PowerShell/Windows Forms tray with a
small native notification icon. File pickers run in short-lived native children;
application-list and profile mutations use the existing bounded process runner
and a short-lived PowerShell helper. Neither remains resident after the action.
One additional small native parent remains blocked on the UI process handle;
it provides bounded UI crash recovery, without polling, and exits when the UI
exits cleanly. Both native processes are included in the deployment measurement.
The tray is outside the packet and DNS query paths. This release changes no
forwarding code, filter policy, resolver selection, health interval, offload
setting or driver.

### Scope and stopping point

The independent architecture review and adversarial follow-up agreed to retain
the isolated validation worker. Moving validation into a controller runspace
could avoid a PowerShell process, but cancellation becomes cooperative. The
current worker can be terminated with its descendants after its 45-second
budget, with up to five seconds allowed for exit. In-process validation cannot
preserve that contract while also containing a native crash, `Environment.Exit`
or an uninterruptible call; escalation would restart the controller and widen
the fault domain. No CPU or throughput benefit was demonstrated for that change.

A disposable smaller-GC-generation experiment reduced private memory by about
22.5 MiB at one endpoint, with extra collections and overlapping CPU results.
That unsupported runtime setting was rejected. A native controller rewrite,
new DNS caches or different kernel/network settings need a demonstrated
bottleneck and their own correctness evidence. They are not justified solely
by a desire to minimize a number in Task Manager. This is a reasonable stopping
point for the measured workstation workload, not proof of a theoretical minimum.

### Costs and validation boundaries

One cold, isolated tray Status helper took 766 ms. Starting PowerShell for an
infrequent UI action trades action latency and temporary memory for lower idle
memory; it adds no per-packet or per-query work. A disposable picker experiment
retained about 16 MiB when dialogs lived in the resident process, which motivated
the separate picker processes.

Native and PowerShell regression tests cover Unicode paths, unique include lists,
last-app protection, profile commit and rollback, a controller too busy to stop,
preparation timeouts, process-tree containment, ordinary tray closure during a
mutation, simulated session-end handling, exact maintenance ownership and real
Task Scheduler registration. Windows live SCM and DNS Client/ETW tests and
Linux unit/native tests remain part of CI. Linux runtime is unchanged;
privileged Linux VM acceptance is a separate, unrun gate. Long-sleep, forced
shutdown and power-loss transaction guarantees are not claimed; see
[limitations](limitations.md).

### Deployment measurements

The reference workstation's pre-update sixty-second sample measured 460.5 MiB
of private memory across ten product processes and console children, including
114.35 MiB for the old PowerShell tray. Its aggregate process CPU was 0.0285%
of a 32-logical-processor machine. A disposable native tray/picker fixture
started at 1.48 MiB; that is a fixture result, not the deployed result.

The [0.5.0 release notes](https://github.com/kylejduan/Wireguard-DNS-Program-Split/releases/tag/v0.5.0)
record the corresponding live post-activation sample and desktop checks. The
activation procedure retains an independent local rollback, verifies the
native task and icon, exercises recovery from termination of only the UI, and
checks that the controller, dispatcher and tunnel keep their PIDs. It also
compares saved profile/settings/application-list hashes and permissions, and
performs bounded DNS and HTTPS checks.

These process samples exclude system-wide kernel/driver, interrupt and DPC
costs. PowerShell heap variation can change total memory between samples, and
small CPU differences at this scale do not establish a performance gain.
There is no new bulk-throughput or direct-versus-disabled A/B claim for the
tray update. Ordinary direct traffic still incurs the documented split-DNS
behavior, including the cache tradeoff; selected payload still pays the cost
of encryption and its provider path.

## December 19, 2026

Compared the source at `e834739` (v0.6.4) with the local candidate on a busy
Windows workstation and its WSL environment. The installed software stayed in
place during these isolated tests. The table gives medians across paired
rounds. The order alternated between baseline first and candidate first.

| Operation | Baseline | Candidate | Statistic per round |
| --- | ---: | ---: | --- |
| Windows UDP and TCP ownership plus TCP connect | 268.23 ms | 1.97 ms | Mean elapsed |
| Windows physical default selection | 56.51 ms | 46.76 ms | Mean elapsed |
| Windows active stack check | 2.56 ms | 1.45 ms | Mean elapsed |
| Windows controller file checks | 1.045 ms | 0.465 ms | Mean elapsed |
| Windows serial UDP dispatch | 1.138 ms | 0.579 ms | p50 elapsed |
| Windows serial UDP dispatch | 1.640 ms | 0.954 ms | p99 elapsed |
| Windows private memory added by 32 waiting exchanges | 3,204 KiB | 1,194 KiB | Increase from idle fixture |
| Windows DNS event processing | 9.11 µs | 5.59 µs | Mean elapsed |
| Windows idle listener and reloader polls | 48 | 0 | Timeouts in four seconds |
| Linux health with identical rules | 1.873 ms | 0.295 ms | Mean process CPU |
| Linux health with rules edited every time | 3.640 ms | 3.314 ms | Mean process CPU |
| Linux IPv4 listings | 4.750 ms | 1.748 ms | Mean CPU including children |
| Linux IPv4 listings | 4.595 ms | 1.867 ms | Mean elapsed |

These measurements isolate the operations below. They do not measure live ETW
delivery, production idle CPU, game latency or tunnel throughput.

### Windows checks

`tests/Measure-WindowsChecks.ps1` runs in a fresh Windows PowerShell process
with `-BaselineRoot` pointing to a trusted v0.6.4 source tree. It warms each
check before six pairs of rounds. UDP and TCP sockets use temporary loopback
ports. The file test uses the enabled marker, stopped marker and initial
recovery policy check in a temporary directory. It never invokes recovery.
`-IncludeRunningStack` adds read-only default-route selection and stack checks
with temporary state files and the existing service and NRPT rule. Each round
measures three socket checks, fifty file checks, three route selections and
forty stack checks. All four improved in every pair. Timings exclude startup
compilation, DNS probes and the rest of the health cycle.

### Windows dispatcher

- `tests/native/udp-dispatch-benchmark.cpp` uses temporary loopback ports for
  both the client and the upstream, synthetic direct hints, immediate ordering
  checks and a log sink that discards output. Timing starts at dispatch after
  receipt and ends at the client reply. Each of eight rounds per version had
  20 warm-ups followed by 1,000 checked answers. All 16,000 measured answers
  matched. Total process CPU across the measured batches, including the test
  resolver, fell from 9.69 s to 4.88 s. CPU, p50 and p99 improved in every pair.
- Before the upstream UDP change, worker reuse and buffer changes alone
  brought median dispatch time from 1.384 ms to 1.192 ms. In three separate
  1,000-query profiling runs, the upstream `bind` and UDP `connect` calls
  accounted for about 80% of process cycles. The dispatcher now retains
  the explicit source bind and checks the sender of each datagram itself.
  A separate eight-pair run before the last shutdown change measured
  1.209 to 0.606 ms at p50 and 1.910 to 1.238 ms at p99. All measured
  replies matched. Latency varies under load.
- With `--waiting`, a fresh process starts 32 upstream UDP exchanges against a
  silent loopback socket. It measures private bytes before launching threads
  and again after receiving all 32 requests while all exchanges are still
  waiting. The table shows the median increase over six alternating pairs.
  The buffer now grows only after the socket becomes readable.
  [Winsock FIONREAD](https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ioctls)
  can count multiple queued datagrams, so the dispatcher uses it as an upper
  bound, caps the allocation at 65,535 bytes and takes the reply length from
  `recvfrom`. An unavailable size falls back to the full buffer.
- `tests/native/dns-event-benchmark.cpp` uses the local TDH provider schema
  with synthetic query events and a cached process image. Eight rounds per
  version each timed 16,384 events in batches of 64. Timing includes decoding,
  process identity lookup, hint insertion and log submission. The test
  verifies each log line and checks the selected route between batches.
  Processing time fell in all eight pairs. The fixture starts no ETW session.
- `tests/native/dispatcher-idle-benchmark.cpp` compares the original polling
  behavior through the current fallback with event waits. Four pairs of
  four-second samples recorded 47–48 timeouts with polling and zero with
  events. The fixture includes just the UDP listener, TCP acceptor and
  reload thread. The production ETW flusher retains its loss checks.
  The dispatcher can retain two sleeping workers after handling traffic.

### Linux inventory

- `PYTHONPATH=src/linux python3 tests/linux/benchmark_inventory.py` times
  `Network.health()` against a simulated kernel with 300 additional nftables
  rules and 100 iptables rules. Use the same script and set `PYTHONPATH` to
  the corresponding source tree for each version. Each of six rounds per
  version runs 30 checks per workload and verifies every health result.
  The changing case edits both listings. Command execution and real kernel
  response times are outside this measurement. The controller keeps one
  exact listing key for each nftables analysis and at most four small
  iptables dumps.
- `PYTHONPATH=src/linux python3 tests/linux/benchmark_ip_batch.py` compares
  three separate read-only `ip` calls against a single batch on WSL with
  iproute2 6.19.0. It reads all IPv4 routes and rules and uses loopback for
  the address listing. All 200 timed results per method matched across
  eight pairs. Both elapsed time and CPU improved in every pair. In the
  supported health path, five `ip` launches become three per observation.
  Both observations around the readiness probe still run. The totals
  exclude other commands, the probe and all network mutations.

### Reproduce the Windows dispatcher measurements

Build from WSL with `BASELINE_ROOT` set to the absolute path of the baseline
source tree. Use the same harness for both revisions. The baseline builds
supply the old ingress loop and field decoding where necessary.

```bash
mkdir -p build
flags=(-std=c++20 -Wall -Wextra -Werror -fstack-usage -O2 -static -municode)
baseline="-DBENCH_SOURCE=\"${BASELINE_ROOT:?}/src/native/dns-dispatcher.cpp\""
source_file=tests/native/udp-dispatch-benchmark.cpp
x86_64-w64-mingw32-g++ "${flags[@]}" "$source_file" -o build/udp-candidate.exe -lws2_32 -ltdh -lpsapi
x86_64-w64-mingw32-g++ "${flags[@]}" "$source_file" -DWGPS_BASELINE_064 "$baseline" \
    -o build/udp-baseline.exe -lws2_32 -ltdh -lpsapi
source_file=tests/native/dns-event-benchmark.cpp
x86_64-w64-mingw32-g++ "${flags[@]}" "$source_file" -o build/event-candidate.exe -lws2_32 -ltdh
x86_64-w64-mingw32-g++ "${flags[@]}" "$source_file" -DWGPS_BEFORE_EVENT_OPT "$baseline" \
    -o build/event-baseline.exe -lws2_32 -ltdh
x86_64-w64-mingw32-g++ "${flags[@]}" tests/native/dispatcher-idle-benchmark.cpp \
    -o build/dispatcher-idle.exe -lws2_32 -ltdh
./build/udp-baseline.exe 1000
./build/udp-candidate.exe 1000
./build/udp-baseline.exe --waiting
./build/udp-candidate.exe --waiting
./build/event-baseline.exe
./build/event-candidate.exe
./build/dispatcher-idle.exe
```

The UDP binaries print the query count, process CPU in milliseconds, then p50
and p99 elapsed time in microseconds. With `--waiting`, the columns are the
worker count, starting and waiting private bytes, and the difference in KiB.
The event binaries print event count and mean microseconds per event. The
idle benchmark prints the wait mode, timeout count, process cycles and
elapsed milliseconds from the stop request to joining all three threads.

### Windows supervisor heartbeat

The supervisor sends a local DNS question once per second. To isolate the
cost of socket setup, the following benchmark runs the same code and checks
the same reply in both modes. One mode closes the socket before each query.
The other keeps it open between successful replies. The responder binds an
ephemeral loopback port and starts no system service.

```bash
mkdir -p build
x86_64-w64-mingw32-g++ -std=c++20 -Wall -Wextra -Werror -O2 -static -municode \
    tests/native/heartbeat-benchmark.cpp -o build/heartbeat-benchmark.exe -lws2_32
./build/heartbeat-benchmark.exe
```

Each line gives the round, mode, measured replies, calling thread cycles per
check and elapsed microseconds per check. Eight pairs alternated the order of
the two modes. Every batch had one warm-up and 200 measured replies. All
3,200 measured replies matched. The median of the batch means fell from
3,617,825 to 50,139 cycles and from 880 to 23 µs. This measures back-to-back
probes. It excludes the rest of the supervisor loop and the responder's CPU.

In a separate check, each iteration checked the supervision and suspension
markers, read the status and PID four times and ran one probe. The old probe used
its original code with the port set to the temporary responder's port. Both
versions used the same files on NTFS. Across eight alternating pairs of 120
iterations per mode, the median calling thread cycles per iteration fell
from 6.21 million to 2.68 million. This excludes the normal quarter-second
waits, child lifecycle and repairs.

### Windows deployment checks

The local update replaced the controller host, the DNS dispatcher and four
PowerShell scripts. Before and after the service restart the checks verified
five exact heartbeat replies, the application filters, the NRPT rule, ETW
attribution and both DNS paths. The old and new builds each passed 24 timed
Windows DNS Client lookups after three warm-ups. Each requested an IPv4
record for `example.com` with cache and hosts-file lookup disabled. Requests
were spaced 350 ms apart. Dispatcher logs showed all 27 lookups from each
unlisted client on the direct path.

| Live check | Before | After |
| --- | ---: | ---: |
| Windows DNS Client p50 | 7.52 ms | 7.69 ms |
| Windows DNS Client p95 | 9.01 ms | 9.06 ms |
| Periodic dispatcher validation, median | 452.5 ms | 202.5 ms |
| Five processes, CPU as a share of one core | 0.669% | 0.703% |
| Five processes, private MiB at the end of each sample | 348.6, 360.0 | 363.0, 363.5 |

Each build had two observation windows of about 94.5 seconds, each covering
three periodic validations. Validation time comes from the controller log.
For each window, the service host, PowerShell controller, validation worker,
dispatcher and tunnel host retained their process IDs and creation times.
CPU is the sum of changes in `Win32_Process` user and kernel times divided by
the combined elapsed time. The individual windows measured 0.677% and 0.661%
before activation, then 0.810% and 0.595% afterwards. Short-lived helpers,
drivers and work in other processes are outside the sample. Background load
varied and activation restarted the processes. The measurements show faster
validation, with no demonstrated improvement in overall CPU or memory use.

The DNS Client measurements include the resolver and network. They show no
end-to-end speedup. An unbound 256 KiB HTTPS download used the physical
source and a second download bound to the tunnel used its address. Both returned HTTP 200
and the expected byte count on each build.

After activation, an included Firefox executable with a temporary profile
using Windows DNS loaded a public page. Its IPv4 DNS queries for the page
went to the tunnel, and the sampled HTTPS connections used the tunnel source.
These checks do not measure game latency or maximum throughput.
