# MeshCI — Zero-Server CI/CD Swarm

A peer-to-peer distributed task runner. Idle laptops on the same LAN form a swarm,
steal CI jobs from each other, and execute them inside disposable Docker containers.
No central scheduler, no cloud control plane.

## Status

- [x] **Milestone 1** — Zero-config peer discovery (mDNS)
- [x] **Milestone 2** — Gossip & state engine (memberlist)
- [x] **Milestone 3** — gRPC bidirectional streaming (task payloads + log streams)
- [x] **Milestone 4** — OS-agnostic Docker sandboxing

## Install

```bash
go install github.com/Halcyonic-01/MeshCI/cmd/meshci@latest
```

Or build from a clone with `make build`.

## Layout

```
cmd/meshci/          node binary (M1: runs discovery)
internal/
  node/              node identity, lifecycle, state machine
  discovery/         M1 — mDNS advertise + browse, peer registry
  cluster/           M2 — memberlist delegate, task-release on node death
  ledger/            M2 — gossip-replicated task ledger and merge rules
  transport/         M3 — gRPC client/server, chunked payload streaming
  scheduler/         M3/M4 — work-stealing loop, architecture-aware placement
  sandbox/           M3 local exec; M4 Docker runner, platform resolution, reaper
  bundle/            zip/unzip of the workspace sent to a peer
api/proto/           .proto definitions
api/gen/             generated Go (make proto)
```

## Running Milestone 1

Build once, then open three terminals:

```bash
go build -o bin/meshci ./cmd/meshci
```

```bash
./bin/meshci -name alpha -grpc-port 7801 -gossip-port 7946
```

```bash
./bin/meshci -name beta -grpc-port 7802 -gossip-port 7947
```

```bash
./bin/meshci -name gamma -grpc-port 7803 -gossip-port 7948
```

Each node prints `peer joined` for the other two and dumps a roster every 5s.
Kill one and the survivors log `peer lost` once the TTL expires.

macOS will prompt for local network access on first run — allow it, or mDNS
gets silently dropped.

## Running Milestone 2

Same three terminals, but give one of them work to submit:

```bash
./bin/meshci -name alpha -grpc-port 7801 -gossip-port 7946 -submit 6 -task-duration 20s
```

Tasks gossip to every node and get stolen by whoever has a free slot. To watch
the resiliency path, freeze a busy node so it looks unreachable while still
believing it owns its task, then thaw it:

```bash
kill -STOP $(pgrep -f "meshci -name beta")
```

```bash
kill -CONT $(pgrep -f "meshci -name beta")
```

Survivors log `node dead` within ~2-3s, release beta's task at a bumped epoch,
and another node re-steals it. When beta thaws it rejoins, pulls the swarm's
state, and logs `task was reassigned mid-execution, discarding result` — the
stale-owner guard refusing to let a partitioned node report on work it no
longer owns.

## How state converges

Every node holds a full replica of the task ledger. There is no leader.

- **Version = (Epoch, Seq).** Epoch counts ownership changes; Seq counts
  progress within one owner's tenure.
- **Claiming is optimistic.** Two nodes can claim the same task in one gossip
  round. A deterministic tiebreak picks the winner, and the loser drops the
  task after a settle delay — before doing any real work.
- **Death releases at Epoch+1.** Anything the dead node says afterwards carries
  a stale epoch and loses unconditionally. No wall clocks are compared.
- **Push/pull is the anti-entropy channel.** It runs every 5s and on join,
  which is what merges two divergent ledgers after a partition heals.

Merge rules are covered by tests:

```bash
go test -race ./...
```

## Running the swarm

Regenerate stubs after touching the proto, then start the nodes. Tasks execute
in containers by default and Docker must be running.

```bash
make proto && make build
```

Every node needs the shared swarm key. Generate one once:

```bash
./bin/meshci -gen-key
```

Put it in `~/.meshci/swarm.key` (`chmod 600`) on each machine, or export it —
for a local demo one export covers every terminal in the shell:

```bash
export MESHCI_SWARM_KEY=<the generated key>
```

```bash
./bin/meshci -name alpha -grpc-port 7801 -gossip-port 7946 -submit 4 -workspace ./demo-repo -cmd "sh run.sh"
```

```bash
./bin/meshci -name beta -grpc-port 7802 -gossip-port 7947
```

`-unsafe-local-exec` swaps containers for plain host processes on machines
without a daemon. It is not a sandbox — a command from another machine runs with
your privileges — so it must be asked for by name.

Alpha's workspace is zipped, streamed to whichever peers steal its tasks, and
their output streams back live — `[alpha-task-01 out] case 1 ok` appears on
alpha as the command prints it, not at exit.

## Swarm membership

The threat model is a laptop on the same WiFi that does not know the passphrase.
Without authentication such a machine could join the ring and submit a task,
which means arbitrary code execution on every node — the container sandbox
limits what a task does to *its own* host, but does nothing to stop a stranger
getting a container there in the first place.

One passphrase, stretched with Argon2id, expands into everything:

```
passphrase ──Argon2id──▶ master key
                            ├─HKDF("gossip")──▶ AES-256 key for memberlist
                            └─HKDF("ca")─────▶ Ed25519 swarm CA
```

- **Gossip** is encrypted and authenticated end to end. A node without the key
  cannot join the ring or read the ledger off the wire.
- **gRPC is mutual TLS.** The CA is derived deterministically — Ed25519 signing
  has no randomness, so every node independently computes a byte-identical CA
  and signs its own short-lived leaf. Real mTLS with no PKI to distribute.
  Certificates commit to a fixed name rather than an IP, because laptops move
  between networks.

Both directions are checked: a worker refuses an origin that cannot prove
membership, so a stranger cannot impersonate one and harvest source.

Discovery stays deliberately public — mDNS is a broadcast and cannot be
authenticated. An outsider *will* see your nodes exist; it just cannot join
them. Verified with three processes, one holding a different key:

```
alpha    :  alive=2   (alpha, beta)          both tasks succeeded
intruder :  alive=1   (itself)               0 tasks visible
```

The passphrase is read from `MESHCI_SWARM_KEY` or a `chmod 600` key file, never
from a flag — command lines are visible to every user on the machine.

**Limits, stated plainly.** Membership is symmetric: anyone with the passphrase
is a full member and can mint credentials, so this is not a defence against a
malicious insider, and revoking one node means rotating the key everywhere. The
Argon2id salt is fixed, since two nodes have nothing to coordinate on but the
passphrase itself — so use a generated key, not a memorable one.

## The stream

The **worker dials the origin**, not the other way around. In a work-stealing
swarm nothing is pushed at an idle node; it goes and takes work, and the origin
is the only node holding the source tree.

```
worker -> origin : Claim, then LogLine*, then Result
origin -> worker : Header, Chunk*, then Cancel if ownership is revoked
```

Both directions are live for the whole call, which is what makes this genuinely
bidirectional rather than two simpler RPCs: the origin is still pushing
workspace chunks while the worker is already streaming logs back, and it must be
able to interrupt a running task at any moment.

Three checks guard the transfer:

- **Claim authorization** — the origin validates the worker's epoch against its
  own ledger replica before shipping a single byte. A worker that was declared
  dead and superseded gets `codes.Aborted`.
- **Digest verification** — the header carries the archive's size and SHA-256,
  so a truncated transfer surfaces as a transfer error rather than a baffling
  test failure.
- **Live revocation** — the origin polls its replica and sends `Cancel` down the
  open stream when a task it is serving goes back to the pool.

Unpacking treats the archive as hostile: absolute paths and `../` traversal are
rejected (zip-slip), symlinks are skipped, and the extracted byte count is
capped rather than trusting the declared size (zip bombs).

## The sandbox

Tasks run in a throwaway container. The workspace goes in via `CopyToContainer`
rather than a bind mount, deliberately: bind mounts tie execution to host path
semantics — Docker Desktop on macOS only shares a fixed set of directories, and
a Windows peer would need drive-letter translation on top. Copying the bytes in
behaves identically on every host, which is what "OS-agnostic" has to mean here.

### Cross-architecture

An **unpinned task runs native**. A test suite almost never cares about the
instruction set, and emulation is several times slower, so the scheduler prefers
a peer whose own CPU matches and only falls back to emulation when nothing native
is free.

A task that **pins** a platform (`-submit-platform linux/amd64`) is emulated
where necessary. Verified on this M4:

| Task | Resolved platform | `uname -m` in container |
|---|---|---|
| unpinned | `linux/arm64` | `aarch64` |
| `linux/amd64` | `linux/amd64` | `x86_64` |

Note the asymmetry worth knowing: an M4 emulating `linux/amd64` under Rosetta is
well-behaved, but an Intel host emulating `linux/arm64` under qemu is slow and
breaks on JIT-heavy runtimes. When a host cannot emulate at all, the daemon's
`exec format error` is rewritten into a message that names the actual problem and
the `tonistiigi/binfmt` fix.

### Zombie containers

There are two ways a container gets orphaned, and they need different answers:

- **The node process died** — crash, `kill -9`, power loss. Deferred cleanup
  never ran, and on restart the node has a brand-new random ID so it cannot
  recognise its own leftovers. Every container is labelled with its owner's PID;
  `Reaper.Sweep` runs at startup and destroys any whose owner is no longer alive.
  This is why the containers are labelled at all: cleanup has to be possible by a
  process with no memory of creating them.
- **The node is alive but lost the task** — declared dead by gossip while merely
  partitioned. `Reaper.Watch` compares running containers against the ledger and
  kills anything whose task moved to a new epoch.

`AutoRemove` is deliberately **not** used: it races the daemon into deleting the
container before `ContainerWait` can read the exit code. Cleanup is explicit,
with the reaper as the backstop.

Containers also get `no-new-privileges`, a memory cap, and a PID limit. Network
defaults to `bridge` so dependency fetches work; `-task-network none` isolates
them.
