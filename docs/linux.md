# Linux executable include mode

This implementation automatically routes selected executable paths through kernel
WireGuard. The native reference host is activated and has passed standalone
application, DNS/IP separation and local failure/recovery acceptance. Supported
kernel/host limits remain explicit; actual bot deadlines need application testing.
The Windows implementation and its installation commands remain separate.

| Traffic from a supported executable | Included path | Unlisted path |
|---|---|---|
| New IPv4 TCP/UDP sockets | WireGuard | Existing host route |
| Ordinary UDP/TCP DNS on port 53 | Profile DNS through WireGuard | Existing resolver path |
| Application-owned DoH/DoT/DoQ | Application's provider, over WireGuard | Application's existing behavior |
| IPv6, raw/packet, ICMP datagram, SCTP, MPTCP and UDP-Lite sockets | Refused | Existing host behavior |
| IPv4 traffic to the host's own addresses (loopback or local) | Delivered locally | Delivered locally |

The program does not configure the router or verify its upstream Cloudflare DoH.
Leaving host DNS unchanged preserves whatever router/resolver configuration is
already effective. There is no exclude mode or automatic LAN/Tailscale exception
for included remote traffic.

## Mechanism and cost

A BPF LSM program resolves the current executable's complete canonical path when
the kernel creates a socket. It sets the selected socket's routing mark before
userspace receives the socket. Exact path matching is synchronous; there is no
process polling window, wrapper, process-name match, UID substitution or cached
classification shared between sockets. Paths of at most 255 filesystem bytes
use a 256-byte exact-key map; longer paths retain full 4096-byte keys. ABI 4
requires both maps, with a combined limit of 1024 entries.
The temporary per-CPU pathname buffer is protected against task preemption
through resolution and lookup; executable references are released afterward.
The [forced-preemption regression](linux-performance.md#correctness-prerequisite)
records the early implementation defect and verifies the correction.

An owned routing table and nftables rules steer selected traffic through
WireGuard. Port-53 DNS uses kernel destination/source translation, preserving the
original peer tuple. A separate conntrack zone prevents included and unlisted
queries with identical tuples from sharing a NAT decision. The implementation
enables `route_localnet` only on its own WireGuard interface and limits incoming
loopback-addressed replies. Established payload forwarding stays in the kernel;
there is no userspace packet queue or DNS forwarder service.

Destination NAT is decided once per connection, so an earlier foreign NAT chain
(for example a priority -110 output chain that sends port 53 to the host's
loopback stub or another resolver) or a `REDIRECT` could otherwise take an
included query. (A `NOTRACK` cannot: the owned raw chain gives included DNS a
conntrack zone template first, which `notrack` leaves alone.) The owned egress chain therefore
enforces the outcome after all NAT: included traffic to port 53, or originally
to port 53 per conntrack, leaves only for the profile resolver and is dropped
otherwise, before the loopback allowance. Included traffic is identified by its
packet mark, which NAT does not change. The readiness probe itself is an
included query to `127.0.0.53`, so such a rule makes it fail: the controller
reports degraded and blocks new included sockets until the rule is removed.
Unlisted DNS follows the foreign rule unchanged. Only original-direction (or
untracked) packets are checked, so an enrolled DNS server still answers unlisted
clients. A foreign stateless header rewrite (an nftables `payload` write of an
address or port, such as `udp dport set 5353`, or a raw payload write) could move
a query past these checks before conntrack sees it, so inventory refuses it by
name at activation and in every health check; iptables has no such target
outside NAT except xtables-addons `RAWDNAT`/`RAWSNAT`, which the target allowlist
refuses. Rewrites of other header fields (DSCP, ECN, TTL) are accepted.

Resolver guards prevent included processes from using supported host resolver
IPC and shared nscd hosts-cache files. These guards also cover inherited/received
file descriptors, Unix stream `splice`, endpoint aliases and late standard
endpoints. A Unix stream is labelled from its peer's audited identity when it
connects; a stream that predates the guard, or whose label a rename, bind or
guard configuration change invalidated, is labelled again on its next use from
its own or its peer's bind address, so a generation change costs one resolution
per socket rather than one per message, and an included process keeps its
unrelated streams. A stream's role and generation are published and read as one
64-bit word, so concurrent relabels of a socket cannot combine a SAFE role with
a newer generation. A SAFE label stamped with a generation is stored only by a relabel that read
that generation before resolving both ends, and only once the stream's peer is
published; an unconnected socket is decided per call, so a send racing a
connect cannot replace the label `guard_connect` stored. Every operation that
can make an end's identity protected advances the generation after its effect
is visible: tracing programs on `unix_bind` (a pathname or enrolled abstract
address) and `vfs_rename` (a socket, a rename into a slot, or a directory inside
`/run`, `/run/systemd` or `/run/user`, whose names the built-in rules read), and
`inode_post_setattr` for an owner change below `/run/user`, all run before the
system call returns. A stream connected to `/run/nscd-stage/socket` is thus
protected once that directory becomes `/run/nscd`. A rename into a slot holds
the destination role for the inode, in a map entry that the rename's
completion removes for every participant of an exchange, so a failed one leaves
nothing protected; an object leaving a slot keeps its role. No
provisional decision is cached. The loader attaches these invalidating programs
before any program that caches a label or a "no role" answer and removes them
last, so an interrupted load never leaves a cache without its invalidation.
A completion program only sees calls that enter after it attaches, so a new
guard caches nothing and holds no role until it is settled. The loader walks
every task's kernel stack with a BPF task iterator: each task present at its
first scan must have exited or shown one proven walk with no frame inside
`unix_bind` or `vfs_rename`: the task was off CPU at reads before and after
the walk and its context-switch count did not change (so it did not run in
between), the trace is nonempty and shorter than the buffer and
`kernel.perf_event_max_stack`, and its outermost frame is a real stack bottom
(the entry text, or the fork return path that ends every kernel thread's
stack), so an unwind that stopped early does not count. Only then does it set a settled bit in the guard configuration,
which also invalidates every stamp. Until then each call is decided afresh,
which is correct but slower. Rescans cover only the pending threads (the
iterator's thread filter, first proved on a helper thread; otherwise every task
again), and a thread missing from its rescan, or replaced under the same ID,
has exited. The whole drain shares one three-second monotonic deadline across
scans and waits, checked between bounded iterator reads, so a slow scan or a
task that stays unproved (a call blocked there, a task that never leaves its
CPU, a very low depth limit) cannot hold the load near the controller's
30-second command timeout: the load publishes the guard unsettled, and each
health check retries (`bpf-loader drain`).
`tests/linux/test_label_model.py` checks this exhaustively over bounded
interleavings, including interrupted-load prefixes, and reproduces each earlier
design's failure. Each such bind or rename adds tens of nanoseconds; message
sends are unchanged.

| Operation that changes what a stream end resolves to | Handling |
|---|---|
| `bind` to a pathname or enrolled abstract name | Generation advanced after the address is visible |
| `connect` (stream, seqpacket) and `accept` | Labelled from the real peer before publication; SAFE cached only with a published peer; a child is unreachable until accepted |
| `socketpair` | Labelled after both ends exist |
| `rename` or exchange of the socket, or of a parent directory in `/run`, `/run/systemd`, `/run/user` | Destination role held during the rename and released for both participants; generation advanced afterwards, on failure too |
| Owner change of a `/run/user` directory | Generation advanced afterwards |
| `unlink` of a bound name, peer close, `shutdown` | Identity unchanged: a bound socket keeps its dentry and name, a stream never changes peer |
| Descriptor passing, `setns` or `unshare` | Identity belongs to the socket and its network namespace, not the process |
| Guard-slot enrollment | Configuration epoch advanced before and after |
| Hard link of a socket into a slot | Not covered: the socket resolves through the name it was bound with; slot directories are root-owned |
| A mount over a socket's name or directory | Not covered: a bound socket keeps its own dentry; only root can mount |

Ordinary IP sends and ordinary file operations do not repeat the
guard's executable-path lookup. A regular file proved to have no resolver role is
remembered in a bounded 65,536-entry cache keyed by inode identity, so later opens
and reads of it skip pathname matching. The cache holds only single-link files
whose names no built-in rule inspects, is stamped with the guard configuration
epoch plus the role generation, and is consulted after the role a rename into a
slot holds, so a cached answer is exact; a second link, an enrollment change or
such a rename forces a recheck. The controller checks health every five seconds;
successful health checks do not briefly block new sockets. A failed check (an
ownership mismatch, a lost handshake, or a DNS probe that fails three attempts)
blocks new included sockets until the next passing check, at least five seconds
later; established sockets continue. Foreign nftables mark or conntrack-zone
expressions the inventory cannot classify block activation and degrade a
running guard rather than being assumed disjoint. iptables rules of either
flavour are read through their `-save` dumps, rule by rule, with quoted values
(which may span lines) read as the serializer escapes them. Only unquoted
keywords are structural: a rule's target is its single unquoted `-j` or `-g`,
chain declarations and comments are skipped, a jump to a declared chain (such
as kube-proxy's `KUBE-MARK-MASQ`) is not a target, and other targets' arguments
are not interpreted. Where an unquoted value makes the structure undecidable
(a second unquoted `-j`, or a mark option away from its module or target), the
rule is refused. Every packet-mark bit a rule can read or
change is reserved: the `mark` match's value and mask, the mask and value of
`MARK` and of `TPROXY --tproxy-mark`, and for `CONNMARK --restore-mark` both
`--nfmask` and the `--ctmask` the kernel XORs in after any
`--left-shift-mark`/`--right-shift-mark` (each mask defaults to every bit).
nftables writes of the current mark with a constant are modelled too: `or` and
`xor` change the constant's bits, `and` clears its complement, and
`(mark & mask) | value` or `^ value` changes the complement of the mask and the
value. Targets are handled by allowlist: besides the modelled `MARK`,
`CONNMARK` and `TPROXY`, a rule may jump only to a declared chain or to a target
known never to write the packet mark (verdicts, `REJECT`, logging, NAT, `CT`,
header, checksum and priority mangling, `SECMARK`/`CONNSECMARK`, `AUDIT`,
`TRACE`, `SYNPROXY`, `IDLETIMER`, `LED`, `RATEEST`, `NFQUEUE`/`QUEUE`, and `SET`
without `--map-mark`). Any other target, such as xtables-addons `IPMARK`, `HMARK`,
`TEE` (which sends a clone of the packet, for included traffic its plaintext, to
another gateway) or one the controller does not know, is refused by name as a
conflict. An iptables-nft rule whose target nft shows only as an opaque
extension is read from `iptables-nft-save` the same way. Foreign nftables `dup`
and `fwd` statements, which copy a packet elsewhere or send it out another
device (a netdev egress `fwd` on the tunnel device would emit plaintext), are
refused by name as well. `socket --restore-skmark`, an option
outside these forms, and any other nftables mark write (for example
`meta mark set ct mark` or shifts) are also refused rather than modelled
approximately. Packet queue verdicts are the
one mark writer accepted without modelling; see the administrator residuals
under [Operate](#operate).

The optimized controller shares a coherent guard snapshot and reads the owned
WireGuard interface once per network observation. Ordinary-file and IP resolver
guard paths reject irrelevant objects with fewer helper calls. Path identity,
ownership verification, real DNS probes and the five-second health interval are
retained. The nftables, `iptables-nft-save` and `ip6tables-nft-save` listings
are reused while the kernel's nf_tables ruleset generation (read over netlink,
read again after each listing so a listing raced by a change is never kept) is
unchanged. Any nft or iptables-nft edit, flush or deletion advances it, so the
next check lists again. The kernel removes an owner-bound table (flag `owner`)
when its owning process closes its netlink socket without advancing the
generation, so the controller requests fresh listings while one is present.

When the WireGuard interface is present, a health observation collects IPv4
routes, routing rules and the addresses of `wgps0` with one read-only
[`ip -batch` invocation](https://man7.org/linux/man-pages/man8/ip.8.html).
The commands are fixed. Link details and IPv6 rules are still read separately.
The controller requires exactly three JSON arrays with the expected record
types, a matching interface index and no warnings. Unusable output is
discarded and the observation starts over with fresh individual listings.
A failed or unsupported batch disables batching for that network adapter
instance. A mismatched index triggers a fresh observation without disabling
future batches. A timeout fails the observation immediately. Acquisition
and teardown retain their individual readbacks. No route, rule or address
listing is reused between health observations.

The controller keeps the last successful owned table digest and foreign mark
and zone analysis separately. Each lookup requires the exact nftables text and
table name. Every observation still binds that identity to the current profile
and checks tool availability. One pass over each iptables dump collects marks
and CT zones together. The controller keeps up to four successful results for
exact dump texts of at most 262,144 characters each. Larger dumps are streamed
through the same parser on every check. Legacy `-save` dumps run only when
legacy tables exist (`/proc/net/ip_tables_names`, `/proc/net/ip6_tables_names`).
Named routing tables are read once per observation. Earlier VM measurements
with a ruleset shaped like the reference host's showed that controller changes
including generation-based listing reuse halved steady-state CPU (11.9 to
5.9 ms per second) and cut each check from 24 to 14 spawned commands.

The target is added local p99 overhead below 1 ms where practical, with minimal
CPU cost. See the [performance comparison](linux-performance.md) for the controlled
three-condition experiment, uncertainty and reproduction command. It measures
the running controller alongside concurrent included and unlisted workloads.
The final native measurements on the reference host (September 14, 2026) ran
the serial and stream UDP workloads as separate experiments against plain
WireGuard or the direct path. Added socket-creation p99 was 4–11 us across the
two runs. The largest estimated added p99 was 13 us (serial) and 166 us (stream),
with individual 95% upper endpoints up to 521 us. Whole-host CPU accounting was
valid in both runs; the candidate's controller used about 2.3–2.5% of one core, and
whole-host feature cost was not resolved above unrelated host load. The serial
1,000/s included UDP loop still falls behind, sending up to 0.74 s late, so it
gives no deadline guarantee. A
[September 15 follow-up](linux-performance.md#production-cpu-and-backlog-follow-up--september-15-2026)
measured the running controller at 0.0204 CPU (share of one core; about 110 ms
per health check at a five-second interval) and estimated about 0.052–0.059 CPU
including the guard-hook work charged to other processes. That estimate includes profiler
instrumentation and excludes nftables, routing and WireGuard packet work, so it
is not a total bound. The follow-up also classifies the serial backlog as an
application capacity limit: use independently paced requests with bounded
concurrency instead of a single-outstanding 1,000/s loop. Earlier September
runs, including a native serial run whose whole-host CPU accounting was invalid,
are kept as historical evidence.

These measurements cover new IPv4 sockets on the native host, from executables
whose paths use the common compact exact-key tier. Existing sockets are not
reclassified; they keep the mark and route they were created with. An
application's cached DNS answers are not looked up again when enrollment changes,
but a new socket connecting to a cached address is still classified normally and
routed by its own mark. Application-owned encrypted DNS uses that application's
provider. Operating-system
scheduling, WAN latency and each bot's own deadlines are outside these local
measurements, and CPU attribution on a busy host is approximate. There is no
zero-overhead, worst-case delay or Internet RTT guarantee. Measure each
release-build bot before relying on its particular deadline requirements.
On the reference host the provider path, not the classifier, sets total
included latency: a 147 ms endpoint made a fresh HTTPS connection take about
0.86 s included against 0.19 s unlisted, and every included DNS query bypasses
the host cache. Isolated from WireGuard, the implementation's own rules add
about 0.7 us per packet direction (1.5 us per UDP round trip, p99 +1.3 us), the
send and receive hooks cost about 15 ns per call on IP sockets, and
classification costs about 1.5 us once per new socket. Regular file opens and
reads cost about 50–70 ns in the guard with the no-role cache, down from about
260 ns, and Unix stream messages about 40 ns. See the
[end-to-end check](linux-performance.md#reference-host-end-to-end-check--september-15-2026)
and the [file-path cache measurement](linux-performance.md#resolver-guard-file-path-cache--september-17-2026).

## Supported host and applications

The initial native target is Ubuntu 26.04 with kernel 7.0, unified cgroup v2,
kernel BTF and **active** BPF LSM. A build configuration containing
`CONFIG_BPF_LSM=y` alone is insufficient. The loader verifies the actual helpers,
attachments, initial namespaces and pinned objects. WSL, containers and changed
filesystem roots are outside the supported host enrollment context. A private
mount namespace retaining the host root, such as `PrivateTmp=yes`, is covered,
and so is a private user namespace (`PrivateUsers=`, `DynamicUser=`,
`unshare -U`): user namespaces do not change executable identity. Tasks in
another network namespace or with another filesystem root are outside
classification and stay unmarked. The loader verifies at load time that its own
socket classifies as an ordinary host task; it takes superblock device numbers
from the mount table, so btrfs subvolume roots are identified correctly.

Enroll a native ELF executable, using its absolute path. Symlinks are resolved
when enrolled. Scripts run under their interpreter: enrolling Python includes
other programs using that same interpreter path. A distinct interpreter copy or
native application is needed for finer separation. Helper executables need their
own entries. There is no promise of compatibility with every application, NSS
module, sandbox, privileged networking API or externally supplied socket.

Replacing an executable atomically at the enrolled path preserves inclusion for
new copies. New sockets from the old unlinked image are refused until restart.
Only enrolled paths are refused that way: an unlisted process whose binary a
package upgrade replaced stays unlisted and keeps creating sockets.
Renaming a still-linked image changes the path used for subsequent sockets;
enroll the destination before moving it if inclusion must continue. Existing
socket marks do not change. Unresolvable, synthetic or unlinked executable
identities are refused rather than guessed to be unlisted.

Host resolver IPC restrictions can affect applications that require the system
or user bus for other features. Selected custom endpoints named `bus` at a tmpfs
filesystem root are also restricted. Unsupported NSS arrangements fail host
preflight. Actual `files dns` and `files mdns4_minimal [NOTFOUND=return] dns`
fallbacks have been tested with the distro's nscd and Avahi implementations.
Application-owned encrypted DNS keeps the application's chosen
provider; this implementation does not rewrite encrypted DNS content.

## Build and install

Build on the supported native kernel or a matching disposable VM. Dependencies
include a C/C++ compiler, Clang with the BPF target, `bpftool`, `pkg-config`,
libbpf/libelf development files, Python 3, `wg`, `ip`, `nft`, `conntrack`,
legacy iptables inventory tools and systemd. The x86-64 proof VM used Clang 21 and
libbpf 1.6.3. No third-party binaries or provider credentials are distributed.

```sh
./scripts/build-linux.sh
./tests/run-linux.sh
```

Use a WireGuard profile with one IPv4 `Address`, one numeric IPv4 `DNS`, and one
peer with `AllowedIPs = 0.0.0.0/0` and a numeric IPv4 endpoint. Optional fields are
MTU, preshared key and persistent keepalive. Hooks, commands, multiple peers,
IPv6 routes, duplicate fields and arbitrary wg-quick settings are rejected.
Defaults are MTU 1420 and keepalive 0 (disabled). Activation requires MTU no larger
than the observed underlay/path MTU minus 80 bytes; lower it for smaller links.
Profiles are limited to 65,536 UTF-8 bytes. Policy supports up to 1,024 paths,
each at most 4,095 filesystem bytes; bulk loading uses bounded binary stdin.
Existing foreign full-tunnel routing must first be retired by its owner.

Start with the empty list in `config/linux-settings.example.json`. `validate`
and `plan` read inputs without changing live networking:

```sh
python3 -I build/linux/wg-program-split.pyz validate --profile /path/to/provider.conf --settings config/linux-settings.example.json
python3 -I build/linux/wg-program-split.pyz plan --profile /path/to/provider.conf --settings config/linux-settings.example.json
sudo python3 -I build/linux/wg-program-split.pyz install --artifacts build/linux --profile /path/to/provider.conf --settings config/linux-settings.example.json
```

Installation copies a root-owned isolated Python application, native loader,
BPF object and two service units. Activation requires an existing root-owned
`/etc/wireguard` directory with mode 0700 for its transient private
configuration. Private configuration lives in
`/etc/wg-program-split` with mode 0700 and files with mode 0600. Installation does
not activate the VPN, alter kernel boot options or convert application services.
It refuses to overwrite existing installation files. The current update path is
explicit disable/uninstall followed by installation; retained configuration must
match the supplied input. For an update to a new policy ABI (ABI 3 to ABI 4 adds
the negative-role cache map), use the installed old CLI to disable/uninstall before
replacing artifacts; each ABI deliberately refuses old pins. Stop affected application trees during that explicit maintenance boundary.
Within ABI 4, a loader built with 1,024-entry `guard_slots` and `endpoint_names`
maps also manages a running guard loaded with the earlier 128-entry maps. Its
programs and capacity stay in force until the next guard load, at the next boot
or an explicit disable and activation; that guard refuses guard-slot additions
beyond 128 entries. The loader likewise manages such a guard's twelve links,
which lack the three invalidating links and the held-role map; it recognizes
that generation by its 128-entry maps, never by missing pins, and requires every
pin otherwise.

## Operate

Stop an application and its children before enrolling it for the first time,
then start it normally after activation. The executable is automatically included
regardless of its normal launcher or system/user service.

```sh
sudo wg-program-split include add /absolute/path/to/native-program
sudo wg-program-split include list
sudo wg-program-split activate
sudo wg-program-split status
sudo wg-program-split check
sudo wg-program-split include remove /exact/stored/canonical/path
```

`activate` enables and starts the early guard and controller units. Kernel guards
are attached in blocking state before networking is prepared. A real marked DNS
query and a recent observed WireGuard handshake are required before ready state.
Profile changes require explicit disable/reactivation. Include edits use a
durable pending operation and exact-key readback; deleting an entry still works
after its file disappears or becomes a symlink. There is no bulk live reload.

`include list` reads configured canonical paths without activating protection;
use `check` for actual readiness. Repeating an already-effective inclusion or
removing an absent key checks health without deliberately blocking healthy new
sockets. Healthy controller restart likewise verifies and retains ready state.
New enrollments and uncertain recovery still establish blocking protection first.
See the [bot-agent workflow](linux-agents.md) for common language runtimes,
helper enrollment, concurrent agents and application service dependencies.

Already-open sockets and pre-existing mapped resolver caches cannot be revoked
by enrollment. Status lists up to 1,024 observed processes needing restart (with an 8-MiB
diagnostic bound) and records an
unresolved restart boundary for the boot lifetime: a missed fork can retain old
state after the observed parent exits. An empty later PID list does not prove
that boundary is closed. `enforcement_state=ready` describes new covered traffic;
`protection_verified=false` remains explicit for unresolved application state.
For a clean result, establish the guard before the affected application tree
starts. The program never kills arbitrary matching processes.

Normal controller exit, service stop and controller restart retain pinned guards,
firewall and terminal fallback routing. Tunnel/underlay failure does not authorize
direct fallback. Checks can repair a missing owned preferred route or deleted
WireGuard interface while their exact firewall/fallback/rule/zone anchors remain
intact. Foreign replacements, missing safety anchors and ambiguous interrupted
acquisitions remain blocked/degraded for inspection. Activation journals that
network acquisition started only after the empty receipt is durable and before
the first change, so a controller killed earlier retries on the next activation
instead of reporting a missing receipt. Only an initial acquisition, one whose
receipt never recorded every required resource and under which no socket was
ever marked, is rolled back that way; a repair that was interrupted keeps the
firewall, policy rule and fallback route, removes its own temporary
configuration and is retried. A controller killed during acquisition
leaves a receipt that names what it acquired: the next activation (also from the
health loop) keeps the guard blocked, removes exactly those resources the way
disable does, and prepares again. A changed recorded resource, or a reserved
interface, table, route or rule that is live but unrecorded, still stops for
inspection.

The early unit orders guard loading before ordinary system startup. **Ordering
does not make a failed guard load stop host boot.** Active supported hooks are a
prerequisite. The early unit makes one attempt, so a persistent failure never
stalls boot. The controller unit only wants it: if the early load fails (for
example `/run` briefly out of space), the controller still starts and its
activation loads the blocking guard itself before any networking. A failed
startup exits and systemd retries it, backing off from 5 to 60 seconds; each
retry runs the early guard unit again first, so it too ends active once the
fault clears. (If the fault clears in the moment between the two units of one
retry, the controller loads the guard itself and the early unit stays failed
until the next boot; protection is the same.) `disable` stops the retries. A deployment bot should additionally require and follow the guard
unit so a guard startup failure prevents that bot from starting; after such a
boot, start the bot once the controller reports ready. This service
dependency gates startup; it does not perform executable classification. A root
administrator or another network manager removing/replacing enforcement is
outside the ordinary tunnel/controller-loss guarantee. Likewise, a userspace
program behind an iptables `NFQUEUE` (or `QUEUE`) rule or an nftables `queue`
statement can set the packet mark in its verdict. The controller does not model
or refuse such rules: it accepts them and reserves no mark bits for them. Queue
consumers are root-privileged programs the administrator installs, and the
administrator must not run one that writes the selected mark bits.

```sh
sudo wg-program-split disable
sudo wg-program-split uninstall
```

Explicit disable stops/disables verified owned services and releases owned
networking before removing BPF pins. It also completes after a foreign ruleset
flush removed the whole owned nftables table, flushing the owned conntrack zone
by number, and removes a private configuration directory orphaned by an
interrupted preparation. A disable interrupted while removing pins resumes:
each pin that remains must carry the identity journaled when the guard was
adopted (a map of that ID and name, or a link of that ID running the recorded
program), and only those are removed. A guard load interrupted midway leaves a staging
directory named after the pin directory with a `_new` (or `_next`) suffix. The
next load verifies that it holds only this loader's maps and links on the same
cgroup, sets it to the blocked configuration, and keeps its links attached until
the replacement is attached and published; only then is it removed. A failed
load leaves it attached for the next attempt. Unknown entries, a link set that
is not a prefix of the pin order, or two interrupted loads whose policies
differ are refused. Before publishing, the loader also writes the exact map and
link identities to `guard-birth.json` in the controller's state directory; if
it is killed after publishing, the next activation, guard or disable adopts the
published directory only when its identities match that record, then detaches
any interrupted generation beside it. Removal preserves private profile/settings.
If an installed artifact was changed or replaced, uninstall defers artifact
deletion and retains a runnable command for a later retry. It reports the retained
paths; it does not overwrite or delete the replacement. Unproved runtime ownership
also stops cleanup. Read the error and inspect effective state before retrying.

## Development verification

The [guarded native measurement procedure](linux-native-validation.md) has its
own physical-host admission, private manifest and ownership/recovery contract.
It never bypasses the disposable-VM guards below.

`./tests/run-linux.sh` runs unprivileged configuration, ownership, lifecycle,
installer, native path/JSON and fixture checks. It does not attach BPF or change
host routing. `./tests/run.sh` remains the Windows suite. The Linux CI job uses
the supported Ubuntu 26.04 userspace and kernel UAPI headers.

Privileged tests are intentionally restricted to a separately provisioned native
disposable VM with active BPF LSM, the supported dependencies, root and the marker
`/var/lib/wgps-vm-provisioned`. They refuse TV and WSL. Never create the marker on
a production machine to bypass this boundary. Invoke through `sudo` from a
non-root account with an active systemd user manager and `/run/user/<uid>`; the
suite proves inclusion through that account's real user service. CI runners need
the same account/session setup. These prerequisites are checked before fixtures
change networking.

The resolver acceptance tests additionally require the distribution's `nscd`,
`libnss-mdns`, `avahi-daemon` and `strace`; the DNS comparison requires
`dnsmasq-base`. These are test dependencies, not added runtime services.

```sh
sudo env WG_CLASSIFIER_DISPOSABLE_VM=1 ./tests/run-linux.sh --vm
sudo env WG_CLASSIFIER_DISPOSABLE_VM=1 ./tests/run-linux.sh --performance
```

The combined native suite covers real DNS origins, resolver caches, persistent
TCP/UDP, large EDNS/TCP fallback, tunnel/daemon failure, repair and installed
removal. A separate two-reboot proof verifies first-socket blocking and failure
of a dependent application to start when the guard fails. Reboots are deliberately
excluded from the ordinary CI command. On the same disposable VM, run
`python3 tests/linux/test_boot.py --help` for the staged protocol: an external
host records each checkpoint hash, requests each reboot and verifies the new
boot ID before continuing. The harness never reboots a machine itself.

The manual privileged CI job requires an operator-provisioned disposable runner
labelled `wgps-disposable-vm`; it is not run on untrusted pull requests. Missing
capabilities fail the requested privileged suite. Ignored `local/validation`
contains the local evidence, while test keys/configuration remain private.

### Observation worker and command resource bounds

The daemon reuses a native observation helper over private anonymous pipes. It
retains only immutable kernel BTF function IDs. Every snapshot and DNS probe
reopens the current pin directory and verifies its maps, links, programs and
configuration under a fresh lock. Snapshots read policy under that same lock;
no mutable observation is reused between checks.
Changed helper artifacts, failure or timeout discard the worker. Controller
shutdown kills/reaps it while leaving pinned enforcement intact. CLI mutations
retain their existing single-use helper and ownership checks.

Fixed native commands have a 32 MiB stdout limit and 1 MiB stderr limit enforced
while reading; excessive or incomplete output fails the operation instead of
becoming a partial inventory. Timeout and overflow kill/reap the owned command.
Network commands keep their 15-second timeout and native operations 30 seconds.
The conntrack flow table is the exception to the stdout limit: allocation reads
one listing streamed under the same 15-second deadline, keeping only the set of
zone numbers and one partial line (at most 64 KiB) while discarding flow details.
See the [follow-up measurements and tradeoffs](performance.md#october-11-2026-broader-audit-and-implementation).

## Automatic peer failover

An optional root-owned, mode-0600 `/etc/wg-program-split/failover.json` adds
one to seven trusted backup server public-key/IPv4-endpoint pairs. The primary
remains in `profile.conf`; each backup uses that profile's existing client key,
preshared key, address, DNS resolver, MTU and keepalive. Obtain compatible peers
from your provider and verify their public keys. No provider discovery, account
login or automatic credential renewal is performed. See
[`config/linux-failover.example.json`](../config/linux-failover.example.json).

For a new installation, pass `--failover /path/to/failover.json` to `validate`,
`plan` and `install` alongside the profile and settings. On an existing host,
stop selected applications, explicitly disable the split, install the private
file, and activate again. Editing or removing it during an active lifetime is
rejected like an uncoordinated profile edit.

The controller counts consecutive failures of the actual marked DNS/handshake
probe only while the full owned network inventory still verifies. After three
failures it chooses the next configured peer. Switches are at least 30 seconds
apart, measured with the boot clock so wall-clock corrections cannot cause a
retry storm. Healthy peers are retained; there is no automatic primary
preemption during a boot. A fresh boot begins with the configured primary and
can recover through the same bounded sequence.

Peer changes keep the BPF guard attached and blocked, and preserve the nftables
firewall, marked policy rule, unreachable fallback route and conntrack zone.
Only the recorded WireGuard interface and preferred route are recreated; host
DNS, ordinary routes, Tailscale and unlisted traffic are not modified. Keeping
packet-level protection is necessary because already-queued TCP retransmissions
can outlive a blocked socket call. New selected connections are
allowed after fresh DNS, handshake and ownership verification. Existing VPN
connections can need application reconnection when the peer changes.

The journal records rotation intent before changing the tunnel and retains the
old peer index until the replacement is configured. Missing tunnel objects keep
their recorded ownership fences, and the firewall receipt binds the pending
profile after its exact unchanged kernel identity is verified. Controller
interruption resumes against those old-or-pending identities; it does not
remove the packet-level protection or adopt arbitrary replacement resources.
Partly configured replacements remain provisional and cannot establish
readiness. Their recorded interface identity permits deletion and reconstruction;
fenced route births are likewise removed and recreated. Private temporary
configuration is removed only inside the owned attempt directory with verified
root ownership, private permissions and a single regular-file link. An interface
creation interrupted before its first ownership capture still requires operator
inspection; it is never adopted solely by name. Missing or modified
ownership evidence blocks recovery instead of adopting or deleting foreign
resources. An explicit disable can cancel a pending switch using its recorded
old-or-target binding without first bringing the tunnel online. All peers
unavailable means selected applications remain blocked
and bounded retries continue. Local probe execution failures (for example, an
unavailable native helper) degrade health without cycling through peers. A
provider-wide outage, expired client credential
or every configured server being retired still requires provider/operator
attention. The JSON status includes the zero-based active peer index, pending
index, failure count and boot-clock retry deadline under `failover`.
