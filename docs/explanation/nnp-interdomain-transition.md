<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# NNP inter-domain transition

## The trap

A daemon under `NoNewPrivileges=yes` runs in its own domain and spawns a helper whose executable the policy assigns to a second domain through a type transition. Under `no_new_privs`, entering that second domain requires the `process2 nnp_transition` permission from the daemon's domain to the helper's domain. If the rule is missing, `execve(2)` does **not** fail: the helper starts and runs in the **daemon's** domain instead of its own. A job scheduler's jobs run in the scheduler's domain instead of the job domain; a tuning daemon's module loader runs in the daemon's domain instead of the module-loading domain.

The helper usually works. The daemon's domain may even allow more than the helper's own domain, so the helper is not stopped by anything — it is simply not confined the way the policy intends. That is a confinement leak: unit `active`, function intact, `systemd-analyze verify` silent. The helper fails only where it needs permissions that its own domain has and the daemon's domain lacks; then the dependent code path returns an error or produces no result.

The class is the inter-domain sibling of the boot-time `init_t → <svc>_t` trap. Both are the same kernel check with a different source domain. The inter-domain variant fires the first time the daemon spawns the affected helper after the daemon was started under `NoNewPrivileges=yes`. A helper on a rarely exercised code path — a configuration helper that runs only on a `reload`, a queue-flush helper that runs only when a queue overflows — shows the leak, or the failure, only when that path runs. In the silent case nothing ever surfaces on its own.

## Why it happens

`NoNewPrivileges=yes` sets the kernel's `no_new_privs` bit on the daemon process. The bit is inherited across `fork(2)` and `execve(2)`; every descendant of the daemon carries it. Once set, it cannot be cleared, and it constrains every subsequent `execve(2)` in the process tree.

When a process with `no_new_privs` set calls `execve(2)` and the new SELinux domain differs from the old one, the SELinux exec hook (`selinux_bprm_creds_for_exec()` in `security/selinux/hooks.c`, through `check_nnp_nosuid()`) permits the domain change only if the policy allows `process2 nnp_transition` from the old to the new domain (with the `nnp_nosuid_transition` policy capability enabled), or if the new domain is bounded by the old one through `typebounds`. When neither holds, the outcome depends on how the new domain was requested:

- **Automatic transition** (the domain comes from a `type_transition` rule; the caller set no exec context): the kernel keeps the caller's domain. `execve(2)` succeeds; the program runs in the caller's domain. Kernel comment: "Fallback to old SID on NNP or nosuid if not an allowed transition."
- **Explicit exec context** (the caller requested the domain with `setexeccon(3)` before `execve(2)`): `execve(2)` fails with `EPERM`. Kernel comment: "Fail on NNP or nosuid if not an allowed transition."

Helper spawns declared in policy as `type_transition <svc>_t <helper>_exec_t : process <helper>_t;` take the automatic path. The source domain is what distinguishes the variants of the class:

- **Boot-time variant.** PID 1 (`init_t`) executes the daemon binary (`<svc>_exec_t`). Stock policy carries `type_transition init_t <svc>_exec_t : process <svc>_t;`. Under `no_new_privs`, the kernel checks `allow init_t <svc>_t : process2 nnp_transition`. Missing rule → the daemon runs in `init_t`.
- **Inter-domain variant.** The daemon (in `<svc>_t`, with `no_new_privs` set) executes a helper binary (`<helper>_exec_t`). Stock policy carries `type_transition <svc>_t <helper>_exec_t : process <helper>_t;`. Under the inherited `no_new_privs`, the kernel checks `allow <svc>_t <helper>_t : process2 nnp_transition`. Missing rule → the helper runs in `<svc>_t`.
- **User-unit variant.** The per-user service manager runs in the confined login domain, so a user unit with `NoNewPrivileges=yes` whose binary carries a type with a stock transition from the login domain needs the rule from the login domain to the target domain. Missing rule → the daemon runs in the login domain.

Stock targeted policy on Fedora ships the `process2 nnp_transition` rule per source-target pair through individual upstream changes over time. Coverage is per pair, not blanket: a daemon may have its `init_t → <svc>_t` rule covered while one of its helper pairs `<svc>_t → <helper>_t` lacks the rule. The type transition itself is allowed in such a case — only the `no_new_privs` permission is missing. There is no single document that enumerates the covered pairs; the truth lives in the policy shipped with the running `selinux-policy` package and is enumerable only via `sesearch`.

The class is structural rather than incidental. Daemons that decompose work into helper domains — a protocol helper, a configuration parser, a format-conversion backend, a job runner, a module loader — have one type-transition rule per helper, and each needs its own `process2 nnp_transition` rule when the daemon runs under `NoNewPrivileges=yes`. A helper domain added by an upstream `selinux-policy` revision needs its rule as well; a site-local extension that names only the daemon's main domain does not cover it.

## How to detect it

Four signals, in the order an operator applies them.

**Pre-deploy: enumerate the helper pairs.** Query the policy for every type-transition rule whose source is the daemon's domain:

```bash
sudo -r sysadm_r -t sysadm_t \
  sesearch -T -s <svc>_t -c process
```

Each line names a `(source, executable_type, target)` triple; the target is a candidate helper domain. For each triple, confirm the `process2 nnp_transition` rule:

```bash
sudo -r sysadm_r -t sysadm_t \
  sesearch -A -s <svc>_t -t <target> -c process2 -p nnp_transition
```

A non-empty return is the rule. An empty return is the gap. The enumeration is exhaustive over the policy at the time of the query. Helpers that are not declared as type transitions run in the daemon's domain by design, are not subject to the trap, and do not appear in the list.

```text
$ sudo -r sysadm_r -t sysadm_t sesearch -T -s <svc>_t -c process
type_transition <svc>_t <helper_a>_exec_t : process <helper_a>_t;
type_transition <svc>_t <helper_b>_exec_t : process <helper_b>_t;
type_transition <svc>_t <helper_c>_exec_t : process <helper_c>_t;
$ for h in <helper_a>_t <helper_b>_t <helper_c>_t; do
    sudo -r sysadm_r -t sysadm_t sesearch -A -s <svc>_t -t "$h" \
      -c process2 -p nnp_transition
  done
allow <svc>_t <helper_a>_t : process2 nnp_transition;
(empty)
allow <svc>_t <helper_c>_t : process2 nnp_transition;
```

The empty middle output identifies `<svc>_t → <helper_b>_t` as the gap.

**After deploy and restart: the process domain.** A helper process must run in its own domain. For a helper that lives long enough to be observed, `ps -eZ` shows its domain; a helper in `<svc>_t` instead of `<helper>_t` is the fallback. A running, functional helper proves nothing. Short-lived helpers are easier to catch through the audit fingerprint below.

**After deploy and restart: the audit fingerprint.** Each affected helper spawn logs two records:

```text
type=AVC msg=... avc:  denied  { nnp_transition } for
  scontext=system_u:system_r:<svc>_t:s0
  tcontext=system_u:system_r:<helper>_t:s0
  tclass=process2
type=SELINUX_ERR msg=... op=security_bounded_transition seresult=denied
  oldcontext=system_u:system_r:<svc>_t:s0
  newcontext=system_u:system_r:<helper>_t:s0
```

The `scontext` is the daemon's own domain, not `init_t`; the `tcontext` names the helper domain. The pair of the `nnp_transition` denial and the `security_bounded_transition` error is the fingerprint of the class. The boot-time variant produces the same pair with `scontext=...:init_t:s0`; the user-unit variant with the login domain as source.

**Functional regression, for some helpers only.** A helper that depends on permissions only its own domain holds fails while running in the daemon's domain: a request that needs it returns an error, a queue it serves drains nothing, a conversion it performs produces an empty result. This signal is absent for every helper that works in the daemon's domain, which is the common case. Its absence says nothing about the class; its presence is identified by the audit fingerprint.

## How to mitigate it

The clean mitigation is a custom CIL module that adds an allow rule for every helper pair the daemon's policy declares, regardless of whether the enumeration confirms each pair as missing or already covered. Stock coverage of a pair is harmless: the kernel evaluates the union of all loaded rules, and a duplicate allow is a no-op.

```cil
(allow <svc>_t <helper_a>_t (process2 (nnp_transition)))
(allow <svc>_t <helper_b>_t (process2 (nnp_transition)))
(allow <svc>_t <helper_c>_t (process2 (nnp_transition)))
```

The module is loaded at priority 400 via `semodule -X 400 -i <svc>_nnp.cil` from a `sysadm_r/sysadm_t` role-switch. Priority 400 places the extension above the stock targeted policy (which ships at priority 100) and below operator-side high-priority overrides. The module survives `selinux-policy` package updates; an operator re-checks via `audit2why` after a major `selinux-policy` bump to confirm the upstream has not added the rules itself, in which case the local module can be removed via `semodule -X 400 -r <svc>_nnp`. The alternative is to not deploy `NoNewPrivileges=yes` on the daemon.

**Grant gate.** Each rule gives the daemon's domain no access to any file, socket, device, or process. It permits one thing: entering the helper's domain while `no_new_privs` is set. Without it, the helper runs with the daemon's permissions instead of its own.

**Defensive coverage rule.** A topic role that ships an NNP drop-in for a multi-helper daemon ships allow rules for **every** helper pair declared in the daemon's policy, not only the pairs the pre-test reports as missing. Two reasons. First, an upstream `selinux-policy` revision may add a helper domain that the role's pre-test does not enumerate; the defensive rule covers it without a topic re-deploy. Second, a stock-policy revision that **removes** a covered pair does not silently reintroduce the leak, because the site-local rule already covers it.

**Sequencing rule.** The CIL module must be loaded **before** the NNP drop-in is deployed. The same sequencing applies to the boot-time variant. A deploy that pushes the drop-in first and the CIL module second leaves a window in which helper spawns run in the daemon's domain. Topic roles that ship both an NNP drop-in and the matching CIL extension flush handlers between the CIL install and the drop-in push to enforce the ordering deterministically.

**Verify discipline.** Every topic that relies on a helper transition under `NoNewPrivileges=yes` asserts the helper's domain or the absence of the audit fingerprint in its verify. Liveness and function checks do not detect the fallback.

**Diagnosis-first discipline.** When a helper-dependent code path fails on a host carrying NNP hardening, search the audit log for the fingerprint first, before reaching for any other root cause:

```bash
sudo -r sysadm_r -t sysadm_t ausearch -m AVC,SELINUX_ERR -ts boot \
  | grep -E 'nnp_transition|security_bounded_transition'
```

If the fingerprint is present with the daemon's domain as source, the class is identified and the mitigation is the CIL extension above. If it is absent, the failure is unrelated to the NNP-transition class.

Edge cases the mitigation does not cover:

- A helper that is not declared as a type transition from the daemon's domain runs in the daemon's domain by design. The kernel does not evaluate `process2 nnp_transition` for it, no rule is needed, and the enumeration above does not list it.
- A daemon that requests a helper's domain explicitly with `setexeccon(3)` takes the explicit-context branch: without the rule, the helper's `execve(2)` fails with `EPERM` instead of falling back. The mitigation is the same rule.
- A helper invoked through `bwrap`, `runuser`, `su`, or another wrapper is executed by the wrapper's process. The transition check names the domain of the process that performs the `execve(2)`, so the source domain in the CIL allow names the wrapper's domain rather than the daemon's.
- A user unit started by the per-user service manager has the confined login domain as source. The rule form is the same; the details, including the sandbox interaction, are in [User-manager sandbox under a confined domain](./user-manager-sandbox-confined-domain.md).

## See also

- [NNP and SELinux transition trap](./nnp-selinux-transition-trap.md) — The boot-time sibling class. Same kernel check, same mitigation shape, but the source domain is `init_t` and the daemon itself falls back into `init_t`, with a boot-failure exposure for daemons that depend on their own domain. Topic roles that ship NNP drop-ins for multi-helper daemons typically need both classes' allow rules in the same CIL module.
- [User-manager sandbox under a confined domain](./user-manager-sandbox-confined-domain.md) — The user-unit variant, with the confined login domain as source.
- [SELinux custom CIL bootstrap](../reference/foundation/selinux-cil-bootstrap.md) — The Foundation layer that provisions the priority-400 publish path under `/usr/local/share/selinux/` and the `semodule -X 400 -i` mechanism this mitigation rides on.
- [Audit and logging baseline](../reference/foundation/audit-logging-baseline.md) — The audit pipeline that records the `nnp_transition` and `security_bounded_transition` records described above.
