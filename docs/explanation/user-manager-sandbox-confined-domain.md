<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# User-manager sandbox under a confined domain

## The trap

A user unit — a unit under `/usr/lib/systemd/user/` or `/etc/systemd/user/`, started by the per-user service manager `user@<uid>.service` — ships a systemd sandbox: `PrivateTmp=`, `ProtectSystem=`, `PrivateDevices=`, `ProtectKernel*=`, `PrivateNetwork=`, and similar directives. On a host where the login user is mapped to a confined SELinux user (for example `staff_u`), the unit never starts under enforcing. The user journal reports the start job failing before the executable runs:

```text
<unit>.service: Failed to spawn 'start' task: Permission denied
```

The same unit starts for a user mapped to `unconfined_u`, and it starts on the same host in permissive mode. Nothing in the unit is misconfigured, and the same directives in a system unit work. The trap is the assumption that a sandbox which works for system units, or for unconfined users, works for every unit the distribution ships with it.

Every directive that needs a mount namespace fails. Directives implemented by a syscall filter, a process flag, or a user namespace keep working. A unit therefore fails as a whole as soon as it carries a single mount-namespace directive.

The trap has a second half that appears once the unit starts. A user unit's daemon runs in the login domain unless its executable is labelled for a transition into a dedicated domain. Two assumptions about that dedicated domain are wrong:

- **"A dedicated domain solves the sandbox denials."** It does not. Relabelling the executable and switching off the mount-namespace directives are two independent layers; neither replaces the other.
- **"If the transition is not allowed, the start fails."** Under `NoNewPrivileges=yes` an automatic transition that lacks one rule does not fail. The unit is `active`, the daemon works, and it runs in the login domain with all of that domain's permissions. Only a check of the process domain shows it.

## Why it happens

### Who builds the sandbox

For system units the sandbox is built by PID 1, which runs in `init_t`. That domain holds the policy permissions namespace construction needs: relabelling a private temporary directory, mounting over the mount root, and creating device nodes.

For user units the sandbox is built by the **user's own service manager**. The manager runs with the user's uid and in the user's SELinux domain — `staff_t` for `staff_u`. It has no domain of its own; the manager and every other process of the login session share one domain. A confined user domain is deliberately narrow and lacks the two permissions the sandbox setup starts with:

- `relabelto` on `tmp_t` directories. The manager prepares the private temporary directory for `PrivateTmp=` and relabels it; the denial is logged with `comm="systemd"`.
- `mounton` on the mount root `/run/systemd/mount-rootfs` (type `init_var_run_t`). The forked child sets up the mount namespace before it executes the binary; the denial is logged with `comm="(<executable>)"`.

The `mounton` on the mount root is the first step of every mount-namespace setup. Every directive whose setup inside the user manager starts a mount namespace therefore fails at the same first step, and no subset of them works; which directives those are is decided by measurement, not by the list of directives that imply `PrivateMounts=` for system units. `PrivateNetwork=` belongs to this group inside a user manager, because the manager needs a mount namespace to present a matching `/sys`. Directives without a mount step are unaffected: `PrivateUsers=` builds a user namespace and leaves the process with an empty effective capability set, `ProtectClock=` installs a syscall filter, `NoNewPrivileges=` and `MemoryDenyWriteExecute=` are process flags and filters.

The gap belongs to the SELinux policy, not to the unit: the policy defines no sandbox-setup permissions for a user manager running in a confined user domain.

### Why a file label does not reach the sandbox setup

A file label on the unit's executable takes effect at `execve(2)`: the kernel computes the new domain from the caller's domain and the executable's type at that moment. The sandbox is built **before** that `execve(2)`, by the user manager and its forked child, both still in the login domain. Relabelling the executable into a dedicated domain therefore changes nothing about the sandbox-setup denials. Conversely, switching off the mount-namespace directives changes nothing about the domain the daemon runs in. The two are independent layers:

- without the directive change, the unit does not start, whatever the executable label;
- without the dedicated domain, the unit starts and the daemon holds every permission of the login domain.

### Why the transition silently falls back under NoNewPrivileges

Stock policy may already contain the full automatic transition for a dedicated domain — `type_transition <login>_t <target>_exec_t:process <target>_t`, `allow <login>_t <target>_t:process transition`, and `allow <target>_t <target>_exec_t:file entrypoint` — so that labelling the executable `<target>_exec_t` is enough without `NoNewPrivileges`.

A unit with `NoNewPrivileges=yes` sets the kernel's `no_new_privs` bit on the process before `execve(2)`. Under that bit, a domain change at `execve(2)` additionally requires either `allow <login>_t <target>_t:process2 nnp_transition` or a `typebounds` relation that makes the target domain a subset of the source. When neither exists, the outcome depends on how the new domain was requested:

- **Automatic transition** (the domain comes from a `type_transition` rule, no explicit exec context): the kernel does not fail `execve(2)`. It discards the computed domain and keeps the caller's domain. The binary runs, in the login domain.
- **Explicit exec context** (the launching process requested the target domain for the next `execve(2)`): `execve(2)` fails with `EPERM`.

A user unit's daemon reaches its dedicated domain through the automatic path, so the fallback is silent: no start failure, no restart loop, unit `active`, function intact. The only traces are one denial and one policy error per start.

### What the rule grants

`allow <login>_t <target>_t (process2 (nnp_transition))` gives the login domain no access to any file, socket, device, or process. It permits one thing: entering the narrower target domain while `no_new_privs` is set. The alternative that also restores the transition — removing `NoNewPrivileges=yes` from the unit — gives up one protection layer to obtain another.

## How to detect it

Signals of the sandbox-setup gap:

- The unit is `failed` in `systemctl --user status` with `Failed to spawn 'start' task: Permission denied`, and the start job never reaches the executable.
- The audit log shows denials with the user's domain as source, `relabelto` on `tmp_t` (`tclass=dir`) by `comm="systemd"` and/or `mounton` on `init_var_run_t` (`tclass=dir`, `path="/run/systemd/mount-rootfs"`) by the forked child.
- The user is mapped to a confined SELinux user (`id -Z` shows `staff_u:staff_r:staff_t:...` or similar).

Measure per directive. A transient user unit with exactly one directive enabled shows which directives fail; one measurement per directive suffices, because every failing directive stops at the same first step, and the question is only whether the start succeeds:

```bash
systemd-run --user --wait --quiet --collect /usr/bin/true; echo "control rc=$?"
for p in PrivateTmp=yes PrivateDevices=yes ProtectSystem=full \
         ProtectKernelTunables=yes ProtectKernelModules=yes \
         ProtectControlGroups=yes PrivateNetwork=yes \
         PrivateUsers=yes ProtectClock=yes; do
  systemd-run --user --wait --quiet --collect -p "${p}" /usr/bin/true
  printf '%-28s rc=%s\n' "${p}" "$?"
done
```

The control run without directives must succeed; otherwise the measurement proves nothing. A directive with `rc` other than `0` needs a mount namespace inside the user manager under this domain.

Signals of the silent domain fallback, once the unit starts with a labelled executable:

- The daemon's domain, read from `/proc/<pid>/attr/current` for the unit's `MainPID`, is the login domain instead of the target domain. A running, working service proves nothing.
- The audit log carries one denial and one policy error per start:

```text
avc:  denied  { nnp_transition } ... scontext=staff_u:staff_r:<login>_t:... tcontext=staff_u:staff_r:<target>_t:... tclass=process2
type=SELINUX_ERR ... op=security_bounded_transition seresult=denied oldcontext=...:<login>_t:... newcontext=...:<target>_t:...
```

- The rule is absent from the loaded policy:

```bash
sesearch -A -s <login>_t -t <target>_t -c process2 -p nnp_transition
```

Audit filters for a daemon in a dedicated domain select records by type — the target domain and its file types in source or target context, and `nnp_transition` — not by `comm`. A multi-threaded daemon's denials carry the names of its worker threads, which a filter on the executable's name misses.

## How to mitigate it

Run the grant gate first: name the subject's positive need for the access, decide whether the access attempt is legitimate, and list the alternatives that eliminate the attempt, each with its cost. For an upstream sandbox both the need (the service) and the attempt (the hardening) are legitimate.

### Layer 1: sandbox setup

Two remediations exist:

- **Switch the mount-namespace directives off with a user-unit drop-in.** A drop-in under `/etc/systemd/user/<unit>.d/` sets every failing directive to its off value and leaves the working directives untouched. It eliminates the access attempt and leaves the user domain unchanged. Cost: the unit loses filesystem, device, and network isolation.
- **Grant the sandbox-setup permissions to the user domain.** Because the manager has no domain of its own, the grant applies to **every** process of every login session in that domain, not only to the manager. The full permission set (relabel targets, `mounton` on several kernel interfaces, device-node creation) surfaces one denial at a time, so the grant takes several load-and-retry rounds.

Global permissive mode is not a mitigation.

```ini
# /etc/systemd/user/<unit>.d/50-confined-user-no-mountns.conf
[Service]
PrivateTmp=no
PrivateDevices=no
ProtectSystem=no
ProtectKernelTunables=no
ProtectKernelModules=no
ProtectControlGroups=no
PrivateNetwork=no
```

Keep a **canary** as removal detector: on every verify run, start a transient user unit with the switched-off directives enabled. While it fails, the gap persists and the drop-in is needed. When it starts, the stock policy has closed the gap and the drop-in is a removal candidate. Each canary run produces one or two expected denials (`relabelto`/`mounton`, by `comm="systemd"` or the canary's child); audit reviews must not count them as findings.

### Layer 2: dedicated domain

The drop-in leaves the daemon in the login domain. When stock policy already defines a suitable domain with the automatic transition, entrypoint, and file and socket rules the daemon needs, put the daemon there:

- Add a local file-context entry for the executable, restricted to regular files, with the target's executable type, and relabel the file. A local entry is kept outside the generated policy tables and survives policy and package updates.
- When the unit sets `NoNewPrivileges=yes` and stock policy has neither `nnp_transition` nor `typebounds` for the pair, add the single rule:

```cil
(allow <login>_t <target>_t (process2 (nnp_transition)))
```

Measure the target domain with the rule loaded and only the target domain permissive (the source-side `nnp_transition` check stays enforcing), across a service restart, a fresh login, and the daemon's client operations. Denials that appear only once, on objects the daemon created while it still ran in the login domain, are transition artefacts, not a need; a fresh login removes them. Return the domain to enforcing when the measurement ends.

Verify the domain of the running process on every run. The silent fallback is the failure mode this layer exists to catch, and it is invisible to every check of unit state or function.

### Removal

When stock catches up, only the remediation goes; the assertions stay. Remove layer 1 when the canary reports the gap closed. Remove layer 2 when the distribution policy ships the file context and the `nnp_transition` rule, confirmed at the policy source (`.fc`/`.te`/`.if` or the package changelog), not in the generated `file_contexts` or the loaded policy, which also contain local additions. The checks on the remaining sandbox, the process domain, and the service's function remain in place.

Edge cases the mitigation does not cover:

- A drop-in under `/etc/systemd/user/` applies to every user manager on the host, including unconfined users who would not need it; they lose the same isolation.
- A per-user drop-in under `~/.config/systemd/user/<unit>.d/` overrides the system-wide one. Verify the merged result with `systemctl --user show -p DropInPaths --value <unit>`.
- The drop-in takes effect only after `systemctl --user daemon-reload` in each user session, or at the next start of each user manager. A unit that failed before keeps its failed state until it is reset or restarted.
- A unit whose function depends on one of the switched-off directives (for example a private `/tmp` it relies on) needs a different design; the drop-in removes that protection silently.
- The `nnp_transition` rule names one login domain. A user mapped to a different confined SELinux user has a different login domain and target domain and needs the analogous rule for that pair.
- A running daemon keeps the domain it was started in. Relabelling and loading the rule take effect at the next start; for a daemon whose startup is tied to the login path, that is the next fresh login.

## See also

- [NNP inter-domain transition](nnp-interdomain-transition.md) — the `process2 nnp_transition` permission between two non-`init_t` domains in general.
- [PrivateMounts implicit enable](private-mounts-implicit.md) — the documented family of directives that imply a private mount namespace; the per-directive measurement above decides which of them fail inside a user manager.
- [SELinux denial sequence-masking](selinux-denial-sequence-masking.md) — why a domain grant for the sandbox setup takes several rounds, and why the target-domain measurement runs with that domain permissive.
- [Drop-in files and SELinux context inheritance](dropin-selinux-context-inheritance.md) — relabelling the drop-in directory the mitigation creates.
- Other hardened user units under a confined user hit the same sandbox-setup gap. A unit carrying any mount-namespace directive fails in the shape described in "The trap"; the per-directive measurement and the canary carry over unchanged.
