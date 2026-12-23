<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# NNP and SELinux transition trap

## The trap

A `NoNewPrivileges=yes` directive in a service drop-in (or vendor unit) changes how PID 1 hands a system service its SELinux domain. On hosts where the loaded policy lacks the `init_t → <svc>_t : process2 nnp_transition` allow rule, the service binary does **not** enter `<svc>_t`. `execve(2)` succeeds, and the daemon runs in `init_t`, the domain of PID 1. What follows takes one of two shapes:

- **Silent confinement loss.** The daemon runs in `init_t` and works. Every access it makes is evaluated as `init_t`, a very broad domain. The unit is `active`, the service is functional, and nothing fails. The daemon's own SELinux domain, the confinement the policy was written to provide, is not in effect.
- **Failure through dependence on the own domain.** The daemon runs in `init_t` and fails, because it depends on its own domain: policy rules written for `<svc>_t`, labels it creates through type transitions, or peers that check its context. For a login-critical D-Bus broker this shape is a host without login: the broker never comes up, the unit fails after its restart attempts, and logind, polkit, the display manager, and the other bus clients fail in cascade. The only recovery path is a rescue image.

Which shape a daemon shows is daemon-specific and is not predictable from the policy alone. The boot-failure exposure is real for daemons of the second kind; the confinement loss is certain for all of them.

The trap is not a configuration error. The drop-in is syntactically valid and `systemd-analyze verify` passes silently. The check fires at every `execve(2)` of the service binary, so a `systemctl restart <svc>` after the drop-in deploy hits it immediately: after the restart the daemon runs in `init_t`, or fails in the second shape. The trap is detectable before any reboot by reading the process domain and the audit log after a restart. A reboot adds two cases: daemons that are started only at boot, and failures that cascade into other services.

## Why it happens

### The kernel check under no_new_privs

`NoNewPrivileges=yes` sets the kernel's `no_new_privs` bit on the service process before PID 1 executes the service binary. When a process with `no_new_privs` set calls `execve(2)` and the new SELinux domain differs from the old one, the SELinux exec hook (`selinux_bprm_creds_for_exec()` in `security/selinux/hooks.c`, through `check_nnp_nosuid()`) permits the domain change only if one of two conditions holds:

- the policy allows `process2 nnp_transition` from the old domain to the new domain (evaluated when the policy enables the `nnp_nosuid_transition` policy capability), or
- the new domain is bounded by the old one through a `typebounds` relation, so it holds only a subset of the old domain's permissions.

The same check applies, with the `nosuid_transition` permission, to programs executed from a `nosuid` mount.

What happens when neither condition holds depends on how the new domain was requested:

- **Automatic transition.** The new domain comes from a `type_transition` rule; the caller set no exec context. The kernel discards the computed domain and keeps the caller's. `execve(2)` succeeds, and the new program runs in the **caller's** domain. The kernel source comments this branch as "Fallback to old SID on NNP or nosuid if not an allowed transition."
- **Explicit exec context.** The caller requested the domain with `setexeccon(3)` before `execve(2)`. `execve(2)` fails with `EPERM`. The kernel source comments this branch as "Fail on NNP or nosuid if not an allowed transition."

Both branches log the same two records: an AVC denial `{ nnp_transition }` with `tclass=process2`, and a `SELINUX_ERR` record with `op=security_bounded_transition seresult=denied`.

### systemd takes the automatic path

PID 1 calls `setexeccon()` before executing a service binary only when the unit sets `SELinuxContext=` or `SELinuxContextFromNet=`. Without those directives, the service binary reaches its domain through the policy's `type_transition init_t <svc>_exec_t : process <svc>_t;` rule, which is the automatic path. A `NoNewPrivileges=yes` service whose `init_t → <svc>_t` rule is missing therefore does not fail at `execve(2)`: it runs in `init_t`. Only a unit that sets `SELinuxContext=` takes the explicit-context branch, and its start fails.

### Why the rule is missing

Stock targeted policy on Fedora ships the `nnp_transition` rule for a curated set of daemon domains; the upstream `selinux-policy` repository adds the rule per service through individual pull requests over time. Domains outside the curated set lack the rule by default. There is no single document that enumerates "domains whose NNP transition is allowed" — the truth lives in the policy module shipped with the running `selinux-policy` package and is enumerable only via `sesearch`.

The class is structural rather than incidental. `NoNewPrivileges=yes` is a common hardening recommendation, and the policy rules that make it compatible with domain transitions are added per service. New custom domains (site-local services) and old domains that no upstream change has covered yet sit on the wrong side of the gap until their rule is added.

## How to detect it

Three signals cover the class: one before the deploy, two after the deploy and a restart.

**Pre-deploy: the rule is present.**

```bash
sudo -r sysadm_r -t sysadm_t sesearch -A -s init_t -t <svc>_t \
  -c process2 -p nnp_transition
```

On a covered domain the output is one allow line of the form `allow init_t <svc>_t:process2 { nnp_transition };`. On an affected domain the output is empty. The empty return is the unambiguous signal that an NNP drop-in cannot be deployed without an SELinux extension (or without dropping `NoNewPrivileges=yes`).

A secondary pre-deploy check confirms that the local policy distinguishes the target domain. Some daemons share a domain across several units (for example, multiple filesystem-helper daemons under `fsdaemon_t`); the per-domain check captures the right granularity:

```bash
sudo -r sysadm_r -t sysadm_t seinfo --type | grep -wE '<svc>_t'
```

**After deploy and restart: the process domain.** The daemon's domain must be the target domain. Read it from the unit's `MainPID`:

```bash
pid="$(systemctl show -p MainPID --value <svc>)"
cat "/proc/${pid}/attr/current"
```

`ps -eZ` shows the same field for all processes. A domain of `init_t` on a service process is the fallback. A running, functional service proves nothing: in the silent shape, the unit is `active` and every function check passes.

**After deploy and restart: the audit fingerprint.** The trap logs two records per affected `execve(2)`, the `nnp_transition` denial **and** the bounded-transition error:

```text
type=AVC msg=... avc:  denied  { nnp_transition } for
  scontext=system_u:system_r:init_t:s0
  tcontext=system_u:system_r:<svc>_t:s0
  tclass=process2
type=SELINUX_ERR msg=... op=security_bounded_transition seresult=denied
  oldcontext=system_u:system_r:init_t:s0
  newcontext=system_u:system_r:<svc>_t:s0
```

An `scontext` of `init_t` identifies this boot-time variant. A daemon domain as source identifies the [inter-domain variant](./nnp-interdomain-transition.md); a confined login domain as source identifies the [user-unit variant](./user-manager-sandbox-confined-domain.md).

The audit daemon can itself fall into the trap when it carries a hardening drop-in with `NoNewPrivileges=yes` and shares the gap. If the host failed to boot, the records are reachable only from a rescue-image `ausearch` against the host's `/var/log/audit/audit.log`.

**Verify discipline.** Every topic that relies on a domain transition under `NoNewPrivileges=yes` asserts the process domain in its verify. Liveness and function checks do not detect the fallback.

## How to mitigate it

Two mitigation paths exist.

The **safe path** is to not deploy `NoNewPrivileges=yes`. The directive is one of several hardening directives a drop-in may carry; dropping it leaves the rest of the profile (Protect* family, capability bounding sets, syscall filters, address-family restrictions) in effect, and the daemon keeps its own domain. The trade-off is one fewer process-level restriction.

The **clean path** is a custom CIL module that adds the missing rule:

```cil
(allow init_t <svc>_t (process2 (nnp_transition)))
```

Loaded at priority 400 via `semodule -X 400 -i <svc>_nnp.cil` from a `sysadm_r/sysadm_t` role-switch. Priority 400 places the extension above the stock targeted policy (which ships at priority 100) and below operator-side high-priority overrides. The module survives `selinux-policy` package updates; an operator re-checks via `audit2why` after a major `selinux-policy` bump to confirm the upstream has not added the rule itself, in which case the local module can be removed via `semodule -X 400 -r <svc>_nnp`.

**Grant gate.** The rule gives `init_t` no access to any file, socket, device, or process. It permits one thing: entering the target domain while `no_new_privs` is set. Without it, the daemon runs with the far broader permissions of `init_t`; the rule narrows the daemon's effective permissions rather than widening them.

**Sequencing rule.** The CIL module must be loaded **before** the NNP drop-in is deployed. A deploy that pushes the drop-in first and the CIL module second leaves a window where a service start — manual restart, package-triggered restart, or system reboot — runs the daemon in `init_t` or fails it. Topic roles that ship both an NNP drop-in and the matching CIL extension flush handlers between the CIL install and the drop-in push to enforce the ordering deterministically.

**Scope rule.** The **boot** exposure applies to system-init-time services — services whose `ExecStart=` runs under PID 1's transition from `init_t` into the daemon domain. The mechanism itself is not limited to them: it applies to any process with `no_new_privs` set whose next domain comes from an automatic transition. User units started by the per-user service manager carry the same mechanism with the confined login domain as source; that variant has no boot exposure and is described in [User-manager sandbox under a confined domain](./user-manager-sandbox-confined-domain.md). Helpers that a confined daemon spawns carry it with the daemon's domain as source; see [NNP inter-domain transition](./nnp-interdomain-transition.md). A misconfigured CIL module for a post-login domain can be removed from a working session via `semodule -X 400 -r`.

Edge cases the mitigation does not cover:

- A unit that sets `SELinuxContext=` requests its domain explicitly. Under `NoNewPrivileges=yes` without the rule, its `execve(2)` fails with `EPERM` instead of falling back, and the unit fails to start. This is the only shape in which "the unit fails to start because of the check" is the direct result. The mitigation is the same rule.
- A daemon that spawns helper processes through `execve(2)` (job runners, module loaders, hook scripts) passes its `no_new_privs` bit on to them. Each helper transition into its own domain needs its own rule with the daemon's domain as source. The `init_t` rule does not cover them; see [NNP inter-domain transition](./nnp-interdomain-transition.md).

## See also

- [NNP inter-domain transition](./nnp-interdomain-transition.md) — The same kernel check with a daemon domain as source: helpers run in the daemon's domain instead of their own.
- [User-manager sandbox under a confined domain](./user-manager-sandbox-confined-domain.md) — The same kernel check with the confined login domain as source, for user units started by the per-user service manager.
- [SELinux custom CIL bootstrap](../reference/foundation/selinux-cil-bootstrap.md) — The Foundation layer that provisions the priority-400 publish path under `/usr/local/share/selinux/` and the `semodule -X 400 -i` mechanism this mitigation rides on.
- [PrivateMounts implicit enable](./private-mounts-implicit.md) — A different silent trap in the systemd hardening neighborhood; the symptom is a missing mount in the host namespace rather than a daemon in the wrong domain, but both classes share the property that `systemd-analyze verify` does not surface them and a working service is no proof of the intended state.
- [UMASK and daemon readability](./umask-and-daemon-readability.md) — Another silent boundary trap where a daemon starts but does not run as intended; the diagnostic posture (per-property reads, AVC and journal correlation) is similar.
