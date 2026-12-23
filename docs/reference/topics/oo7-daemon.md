<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# oo7-daemon Secret Service under a confined user

> **Prerequisite.** This topic assumes the Foundation layer has been applied. See [Bootstrap](../../tutorials/bootstrap-hardened-host.md).

## Scope

This topic makes the Secret Service provider `oo7-daemon` start under SELinux enforcing for an operator mapped to the confined SELinux user `staff_u`, and runs it in a dedicated SELinux domain instead of the operator's login domain. The end-state has two layers, both required: a system-wide user-unit drop-in that switches off the seven vendor sandbox directives which need a mount namespace inside the per-user service manager, and a dedicated domain `staff_gkeyringd_t` reached through a local file-context entry on the executable and a one-rule CIL module. The topic applies from Fedora 45 on; on Fedora 44 hosts the package is absent and the role's preflight skips.

The topic covers `oo7-daemon` only. Other hardened user units started under a confined user hit the same sandbox-setup gap; the class, its detection, and its mitigation are described in [User-manager sandbox under a confined domain](../../explanation/user-manager-sandbox-confined-domain.md). The dedicated domain covers `staff_u` only, the mapping the Foundation layer applies to the operator. A `user_u` operator would need the analogous rule `user_t → user_gkeyringd_t`, which this topic does not ship; that case is known and not covered. The portal backend `oo7-portal` (a separate unit) is not relabelled and runs in the login domain. The topic does not cover the Secret Service API itself, the contents or encryption of the keyring, the PAM stack beyond the `pam_oo7` unlock step, or the consumers of the Secret Service. It ships no system unit and no system drop-in. The structural fixes belong to the distribution's SELinux policy: sandbox setup by the user manager for confined users, and the file context and `nnp_transition` rule for the daemon.

## End-state configuration

The end-state consists of one drop-in under `/etc/systemd/user/`, the system-wide drop-in location for user units, which applies to every user manager on the host; one local file-context entry for `/usr/libexec/oo7-daemon`; and the CIL module `oo7_gkeyringd_nnp` at priority 400. The drop-in decides which namespaces the user manager builds for the daemon. The file label and the module decide the SELinux domain the daemon runs in. Neither layer replaces the other.

### Service identity

| Property | Value |
|---|---|
| Package | `oo7-daemon` (Fedora 45 or later; replaces `gnome-keyring` as the `org.freedesktop.secrets` provider) |
| Unit | `/usr/lib/systemd/user/oo7-daemon.service` (user unit, `Type=dbus`, `BusName=org.freedesktop.secrets`) |
| Started by | the per-user service manager `user@<uid>.service` |
| Executable | `/usr/libexec/oo7-daemon` |
| User / group | the logged-in operator |
| Executable type | `gkeyringd_exec_t` (local file-context entry; stock policy labels the path `bin_t`) |
| SELinux domain | `staff_gkeyringd_t` for a `staff_u` operator |
| Login unlock | `pam_oo7` in the display manager's PAM stack connects to `$XDG_RUNTIME_DIR/oo7-pam.sock` and starts the helper `/usr/libexec/oo7-daemon-login` (socket `oo7-daemon-login.sock`) when needed |

Consumers are all clients of the Secret Service API, for example git credential helpers that store access tokens there and `pinentry-gnome3`.

### Vendor sandbox

The vendor unit carries eleven sandbox directives:

| Directive | Vendor value | Under a `staff_u` operator |
|---|---|---|
| `NoNewPrivileges` | `true` | works, kept |
| `PrivateUsers` | `yes` | works, kept (own user namespace, effective capability set empty) |
| `ProtectClock` | `yes` | works, kept (syscall filter, no mount) |
| `MemoryDenyWriteExecute` | `yes` | works, kept |
| `PrivateTmp` | `yes` | fails: `relabelto` on `tmp_t` |
| `PrivateDevices` | `yes` | fails: `mounton` on `/run/systemd/mount-rootfs` |
| `ProtectSystem` | `full` | fails: `mounton` on `/run/systemd/mount-rootfs` |
| `ProtectKernelTunables` | `yes` | fails: `mounton` on `/run/systemd/mount-rootfs` |
| `ProtectKernelModules` | `yes` | fails: `mounton` on `/run/systemd/mount-rootfs` |
| `ProtectControlGroups` | `yes` | fails: `mounton` on `/run/systemd/mount-rootfs` |
| `PrivateNetwork` | `yes` | fails: `mounton` on `/run/systemd/mount-rootfs` (inside a user manager it needs a mount namespace for `/sys`) |

Each row was measured with the directive enabled alone under enforcing. The `mounton` on the mount root is the first step of every mount-namespace setup, so no subset of the seven failing directives starts without a policy grant. Switching off any of the four working directives is not needed and is not done.

### Failure shape without the drop-in

For an operator mapped to `staff_u`, under enforcing, the unit never starts:

```text
oo7-daemon.service: Failed to spawn 'start' task: Permission denied
```

The audit log carries two denials, both with the operator's domain as source:

```text
denied { relabelto } ... comm="systemd" ... tcontext=...:tmp_t:s0 tclass=dir
denied { mounton } ... comm="(oo7-daemon)" path="/run/systemd/mount-rootfs" ... tcontext=...:init_var_run_t:s0 tclass=dir
```

Secret Service clients find no provider; stored tokens appear missing or invalid. Operators mapped to `unconfined_u` are not affected.

The root cause: for user units the sandbox is built by the user's own service manager, which runs in the user's SELinux domain (`staff_t` for `staff_u`), not by PID 1 in `init_t`; this happens before `execve(2)` of the daemon, so a file label on the daemon binary cannot change it. The mechanism is described in [User-manager sandbox under a confined domain](../../explanation/user-manager-sandbox-confined-domain.md).

### Grant decision, layer 1

The need is legitimate: the daemon is the Secret Service storage for the session. The access attempt is legitimate too: the sandbox is upstream hardening, not misbehavior. The options:

- A CIL grant to `staff_t` (`relabelto` on `tmp_t` and `device_t`, `mounton` on kernel interfaces, `create` on `device_t`). Rejected: the user manager has no domain of its own, so the grant would apply to **every** `staff_t` process; and it would need several load-and-retry rounds, because the kernel reports one denied permission at a time (see [SELinux denial sequence-masking](../../explanation/selinux-denial-sequence-masking.md)).
- Global permissive mode. Rejected.
- A system-wide user-unit drop-in that switches the seven directives off. Chosen: it eliminates the access attempt and leaves `staff_t` unchanged.

The cost of the drop-in: the daemon loses filesystem, device, and network isolation. It keeps `PrivateUsers`, `ProtectClock`, `NoNewPrivileges`, and `MemoryDenyWriteExecute`, and layer 2 adds SELinux isolation on top.

### systemd user-unit drop-in

Path: `/etc/systemd/user/oo7-daemon.service.d/50-confined-user-no-mountns.conf`

```ini
# Managed by the topic_oo7_daemon hardening role; do not edit by hand.
#
# Under a confined SELinux user the per-user service manager runs in the
# user's own domain and cannot set up a mount namespace for a user unit.
# Without this drop-in the unit does not start under enforcing. Only the
# directives that need a mount namespace are switched off; PrivateUsers,
# ProtectClock, NoNewPrivileges and MemoryDenyWriteExecute stay in effect.
[Service]
PrivateTmp=no
PrivateDevices=no
ProtectSystem=no
ProtectKernelTunables=no
ProtectKernelModules=no
ProtectControlGroups=no
PrivateNetwork=no
```

Notes on directives that warrant attention:

- The seven lines switch off the directives whose setup fails inside the user manager. The documented family of directives that imply a private mount namespace is described in [PrivateMounts implicit enable](../../explanation/private-mounts-implicit.md); which members fail inside a user manager under a confined domain is established by the per-directive measurement above, not by the documented list alone.
- `PrivateUsers`, `ProtectClock`, `NoNewPrivileges`, and `MemoryDenyWriteExecute` are not mentioned in the drop-in and keep their vendor values. The verify asserts them on every run.
- There is no NNP pre-test for `init_t` and no boot-failure exposure: the unit is a user unit started after login, never by PID 1 during boot.

### Dedicated SELinux domain

Stock policy (`selinux-policy-targeted` 45.23, the gnome-keyring role template) already defines the domain and the automatic transition into it:

```text
type_transition staff_t gkeyringd_exec_t:process staff_gkeyringd_t;
allow staff_t staff_gkeyringd_t:process transition;
allow staff_gkeyringd_t gkeyringd_exec_t:file entrypoint;
```

Stock file contexts label only `/usr/bin/gnome-keyring-daemon` `gkeyringd_exec_t`; `/usr/libexec/oo7-daemon` is `bin_t`. Stock policy has no `process2 nnp_transition` from `staff_t` to `staff_gkeyringd_t`, and no `typebounds` between them. The existing rules of the domain cover the daemon's data and sockets:

- `~/.local/share/keyrings` is `gkeyringd_gnome_home_t`; the domain may read and write it.
- A socket the domain creates in a `user_tmp_t` directory such as `$XDG_RUNTIME_DIR` becomes `gkeyringd_tmp_t` by type transition; this is the type of `oo7-pam.sock`.
- The display manager domain `xdm_t` may `connectto` sockets of `gkeyringd_domain`, so the `pam_oo7` unlock path works.

#### Local file-context entry

| Path | File type | Type |
|---|---|---|
| `/usr/libexec/oo7-daemon` | regular files only (`semanage fcontext -f f`; `ftype: f` in `community.general.sefcontext`) | `gkeyringd_exec_t` |

After the entry is added the role runs `restorecon -F -v /usr/libexec/oo7-daemon`. The entry is local (`file_contexts.local`) and survives policy and package updates. The resulting executable context is `system_u:object_r:gkeyringd_exec_t:s0`.

#### SELinux policy module

Module name: `oo7_gkeyringd_nnp` (priority 400), shipped as `files/oo7_gkeyringd_nnp.cil` and installed through the Foundation CIL mechanism with `semodule -X 400 -i` (see [SELinux custom CIL bootstrap](../foundation/selinux-cil-bootstrap.md)). The install is creates-guarded against the module slot, like the other topic modules.

```cil
(allow staff_t staff_gkeyringd_t (process2 (nnp_transition)))
```

The shipped file carries a comment header stating the need. The module contains exactly this one rule.

#### Behavior without the module

The vendor unit sets `NoNewPrivileges=true`. With the file label in place but without the `nnp_transition` rule, `execve(2)` does **not** fail. The transition is an automatic one (type transition, no explicit exec context), and the kernel keeps the caller's domain instead: the unit is `active`, the daemon works, and it runs in `staff_t`. The audit log shows:

```text
avc:  denied  { nnp_transition } ... comm="(oo7-daemon)" scontext=staff_u:staff_r:staff_t:s0-s0:c0.c1023 tcontext=staff_u:staff_r:staff_gkeyringd_t:s0-s0:c0.c1023 tclass=process2
type=SELINUX_ERR ... op=security_bounded_transition seresult=denied oldcontext=staff_u:staff_r:staff_t:s0-s0:c0.c1023 newcontext=staff_u:staff_r:staff_gkeyringd_t:s0-s0:c0.c1023
```

Only a domain check detects this state; a running service proves nothing. The mechanism is described in [User-manager sandbox under a confined domain](../../explanation/user-manager-sandbox-confined-domain.md); the `nnp_transition` permission between two non-`init_t` domains in general is described in [NNP inter-domain transition](../../explanation/nnp-interdomain-transition.md).

#### Grant decision, layer 2

The need is legitimate: the rule moves the daemon out of the login domain into a narrower one. The rule grants `staff_t` no access to any object; it only permits entering `staff_gkeyringd_t` while `NoNewPrivileges` is set. Rejected alternative: `NoNewPrivileges=false` in the drop-in, which gives up one protection layer to obtain another.

The module was measured with the rule loaded and `staff_gkeyringd_t` temporarily permissive (only the target domain; the `nnp_transition` check has `staff_t` as subject and stays enforcing), over a service restart, a fresh login (`pam_oo7`, `oo7-daemon-login`), Secret Service store, lookup, and clear, and a credential-helper lookup. Running the target domain permissive makes every missing permission visible in one pass instead of one per round (see [SELinux denial sequence-masking](../../explanation/selinux-denial-sequence-masking.md)). No further denial appeared except a one-time `unlink` on a stale `oo7-pam.sock` labelled `user_tmp_t`, which the daemon had created while it still ran in `staff_t`:

```text
denied { unlink } comm="tokio-rt-worker" scontext=...:staff_gkeyringd_t:... tcontext=...:user_tmp_t:s0 tclass=sock_file name="oo7-pam.sock"
```

That denial is a transition artefact, not a need, and gets no rule; a fresh login (new `$XDG_RUNTIME_DIR`) removes it. The final module has exactly one rule.

### File modes

| Path | Mode | Owner | SELinux context |
|---|---|---|---|
| `/etc/systemd/user/oo7-daemon.service.d/` | `0755` | `root:root` | `system_u:object_r:systemd_unit_file_t:s0` |
| `/etc/systemd/user/oo7-daemon.service.d/50-confined-user-no-mountns.conf` | `0644` | `root:root` | `system_u:object_r:systemd_unit_file_t:s0` |
| `/root/oo7_gkeyringd_nnp.cil` | `0644` | `root:root` | not asserted (module source, read only by `semodule`) |
| `/usr/libexec/oo7-daemon` | package mode | package owner | `system_u:object_r:gkeyringd_exec_t:s0` |

`systemd_unit_file_t` is the stock mapping for `/etc/systemd/user/`; there is no service-specific type. The explicit modes counter the operator UMASK 0027, which would otherwise produce `0750`/`0640` and leave the drop-in unreadable for the user managers (see [UMASK 0027](../foundation/umask.md)). The role creates the drop-in directory, so it runs `restorecon -F -v -R` on the directory: a newly created directory and file take the type of their parent and the SELinux user of the writer, and `-F` also resets the user field (see [Drop-in files and SELinux context inheritance](../../explanation/dropin-selinux-context-inheritance.md)). The writes, the module install, the file-context entry, and the relabels run in the role-switched `sysadm_t` context documented in [staff_u and sudo role transitions](../foundation/sudo-roles.md).

### Activation

After deploy, one fresh login of the operator activates both layers: all sessions of the operator ended, or a reboot. The login reloads the user units (the drop-in), starts the daemon in `staff_gkeyringd_t`, unlocks the login collection through `pam_oo7`, and replaces a stale `user_tmp_t` `oo7-pam.sock` with a fresh `gkeyringd_tmp_t` one. A running daemon keeps the domain it was started in.

The role's handler attempts `systemctl --user --machine=<operator>@ daemon-reload` and treats a failure as non-fatal; the drop-in applies at the latest at the next login. The handler never restarts the daemon. Restarting the daemon mid-session leaves the login collection locked; this is expected and clears with the next login, it is not a configuration drift.

### Preflight gates

| Gate | Outcome |
|---|---|
| Package `oo7-daemon` present | absent: informational skip, nothing deployed |
| Vendor unit still sets `NoNewPrivileges=true` | absent: informational note that the `nnp_transition` rule is no longer needed; the role still applies |
| Vendor unit carries the other ten expected sandbox lines (values as in the table above) | a missing line: fail-fast, the topic needs a revision |
| `/usr/libexec/oo7-daemon` is a regular file (file type read with `LC_ALL=C stat -c '%F'`; the output is localized otherwise) | anything else: fail-fast |
| Type `staff_gkeyringd_t` exists in the loaded policy (`seinfo -t`) | absent: fail-fast |
| Operator mapped to `staff_u` | other mapping (for example `unconfined_u`): informational note; the gaps are not exercised, the artefacts are still applied and are harmless |

A vendor unit without `NoNewPrivileges=true` passes the preflight with the note; the staff_t verify pass then reports the kept directive `NoNewPrivileges` as drift, because the remaining-sandbox assertion no longer holds.

## Verification

The role's `files/` directory ships a read-only probe and a Soll/Ist verify. The verify split is the reverse of system-unit topics: the meaningful runtime checks need the user manager and the session bus, which are reachable only from the operator's own session (`staff_t`). The role-switched `sysadm_t` pass contributes the file, label, and module checks and the audit read; its user-session checks report `SKIP`. The role-switch surface is documented in [staff_u and sudo role transitions](../foundation/sudo-roles.md).

### Probe

```bash
bash ansible/roles/topic_oo7_daemon/files/probe.sh
```

The probe prints the package and vendor sandbox lines; the drop-in directory and file with mode, owner, context, and the `matchpathcon` expectation; the executable's file type, context, and `matchpathcon` expectation; whether the `nnp_transition` rule is in the loaded policy and whether `staff_gkeyringd_t` is permissive; and the caller context. From the operator session it adds the merged `DropInPaths`, every tracked directive, the unit state, the daemon's context, user namespace, `NoNewPrivs`, `Seccomp`, `CapEff`, the context of `oo7-pam.sock`, and the login collection's `Locked` property. From `sysadm_t` it adds a count of denial records of the domain family since boot. It starts no unit and exits `0` on completion, `2` on missing tooling.

### Verify

```bash
bash ansible/roles/topic_oo7_daemon/files/verify.sh                     # operator session
sudo -r sysadm_r -t sysadm_t bash ansible/roles/topic_oo7_daemon/files/verify.sh
```

Exit codes: `0` clean (with `SKIP` accepted for gated checks), `1` drift (including the canary's removal candidate), `2` invocation error. The option `--defer-collection` reports the daemon-domain, socket, and login-collection checks as `SKIP`, for sessions that did not log in through `pam_oo7`.

| Check | Pass | Expected |
|---|---|---|
| Package and vendor sandbox lines | both | installed; all eleven lines present (package absent: `SKIP`, exit `0`) |
| Drop-in content | both | byte-equal to the shipped file |
| Directory and file mode / owner | both | `755 root:root`, `644 root:root` |
| Directory and file context | both | full context equals `matchpathcon -m dir` / `-m file` |
| Executable label | both | carries `gkeyringd_exec_t` and equals `matchpathcon -m file` |
| `nnp_transition` rule | both | present in the loaded policy: `sesearch -A -s staff_t -t staff_gkeyringd_t -c process2 -p nnp_transition` |
| Target domain enforcing | both | `staff_gkeyringd_t` not listed by `seinfo --permissive` |
| `DropInPaths` | session | contains the drop-in; no entry under `$HOME/` overrides it |
| Seven switched-off directives | session | `systemctl --user show -p <P> --value` is `no`, one property per call |
| Four kept directives | session | `yes` |
| Unit runtime | session | `active`; `MainPID` present under `/proc/<pid>` |
| Daemon domain | session | `staff_gkeyringd_t`; `staff_t` is drift (the silent NNP fallback, or no fresh login since deploy) |
| Own user namespace | session | `/proc/<pid>/uid_map` differs from the caller's (the `ns/user` link is not readable from `staff_t` under stock policy) |
| `NoNewPrivs` / `Seccomp` / `CapEff` | session | `1` / `2` / all zero |
| `oo7-pam.sock` | session | `$XDG_RUNTIME_DIR/oo7-pam.sock` exists and carries `gkeyringd_tmp_t`; `user_tmp_t` means a fresh login is pending |
| Login collection | session | `Locked` is `false` via `busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked` |
| Canary | session | sandboxed transient unit fails to start |
| Denials since the daemon's start | `sysadm_t` | none with `gkeyringd` in a context, none for `nnp_transition`, none by `comm="(oo7-daemon)"` |

Liveness uses `/proc/<pid>`, never `kill -0`. A locked collection is reported as `FAIL` with the mid-session-restart caveat; it is authoritative only on a verify run after a fresh login. For a caller other than `staff_t`, the domain and socket-type checks report `SKIP`, because the dedicated domain covers `staff_u` only.

The audit check selects records by type, **not by `comm`**: the daemon's threads are named `tokio-rt-worker`, and a `comm`-based filter misses their denials. A one-time `unlink` on a `user_tmp_t` `oo7-pam.sock` in this check means the daemon was restarted into the new domain mid-session; the next fresh login clears it.

Expected session-pass output on a correctly applied host:

```text
=== verify: oo7-daemon.service (caller domain staff_t) ===
OK   package                            oo7-daemon-<version>.fc45.x86_64
OK   vendor_unit                        all eleven expected sandbox lines present
OK   dropin_present                     /etc/systemd/user/oo7-daemon.service.d/50-confined-user-no-mountns.conf
OK   dropin_content                     equals expected content
OK   dropin_dir_mode                    755 root:root
OK   dropin_dir_context                 system_u:object_r:systemd_unit_file_t:s0
OK   dropin_file_mode                   644 root:root
OK   dropin_file_context                system_u:object_r:systemd_unit_file_t:s0
OK   binary_label                       system_u:object_r:gkeyringd_exec_t:s0
OK   binary_label_matchpathcon          equals matchpathcon -m file
OK   nnp_transition_rule                staff_t -> staff_gkeyringd_t present in the loaded policy
OK   target_domain_enforcing            staff_gkeyringd_t not permissive
OK   dropin_in_merged_unit              listed in DropInPaths
OK   no_home_override                   no drop-in under /home/<user>/
OK   PrivateTmp                         no
OK   PrivateDevices                     no
OK   ProtectSystem                      no
OK   ProtectKernelTunables              no
OK   ProtectKernelModules               no
OK   ProtectControlGroups               no
OK   PrivateNetwork                     no
OK   PrivateUsers                       yes (kept)
OK   ProtectClock                       yes (kept)
OK   NoNewPrivileges                    yes (kept)
OK   MemoryDenyWriteExecute             yes (kept)
OK   unit_active                        active, MainPID <pid> present in /proc
OK   daemon_domain                      staff_u:staff_r:staff_gkeyringd_t:s0-s0:c0.c1023
OK   own_user_namespace                 uid_map '<uid> <uid> 1' != '0 0 4294967295'
OK   NoNewPrivs                         1
OK   Seccomp                            2 (filter mode)
OK   CapEff                             0000000000000000
OK   pam_socket                         staff_u:object_r:gkeyringd_tmp_t:s0
OK   login_collection_unlocked          Locked=false
OK   canary                             sandboxed unit fails to start; policy gap persists
```

### Canary

On every session pass the verify starts two transient user units with `systemd-run --user --wait --collect` running `/usr/bin/true`: a control unit without sandbox, which must start (otherwise the canary is inconclusive and reported as drift), and a canary unit with the seven directives enabled (`ProtectSystem=full`, the other six `yes`).

- Canary fails to start: the policy gap persists, the drop-in is still needed. `OK`.
- Canary starts: the stock policy now covers user-manager sandbox setup for confined users. The verify reports a removal candidate as drift (exit `1`) so the operator acts.

The canary deliberately produces one to two denials per run, with `comm="(true)"` and/or `comm="systemd"`, permission `relabelto` or `mounton`. They are expected and are not findings in an audit review. The `sysadm_t` audit check does not count them: they carry no `gkeyringd` type and no `nnp_transition`.

### Removal and rollback

Rollback of layer 2, in the role-switched context, then a fresh login; afterwards the daemon runs in `staff_t`:

```bash
sudo -r sysadm_r -t sysadm_t semodule -X 400 -r oo7_gkeyringd_nnp
sudo -r sysadm_r -t sysadm_t semanage fcontext -d -f f /usr/libexec/oo7-daemon
sudo -r sysadm_r -t sysadm_t restorecon -F -v /usr/libexec/oo7-daemon   # back to bin_t
```

Rollback of layer 1, in the role-switched context, then in the operator's session; afterwards the daemon no longer starts under enforcing for a `staff_u` operator, which is the pre-role state:

```bash
sudo -r sysadm_r -t sysadm_t rm -r /etc/systemd/user/oo7-daemon.service.d
systemctl --user daemon-reload
```

Removal when stock policy catches up takes only the remediation; the assertions stay:

- Layer 1 goes when the canary reports the gap closed.
- Layer 2 goes when the distribution policy ships the file context for `/usr/libexec/oo7-daemon` and the `nnp_transition` rule. Confirm this at the policy source (the `.fc`, `.te`, or `.if` source, or the package changelog), not in the generated `file_contexts`, which also contains the local entry.

In both cases the verify assertions on the remaining sandbox, on the domain `staff_gkeyringd_t`, and on the unlocked collection stay in place; they detect a later regression.

> **If a deployment of this topic prevents boot:** see [Recover from boot failure](../../how-to/recover-from-boot-failure.md). Topic Reference articles do not inline recovery steps.

## Related patterns

- [User-manager sandbox under a confined domain](../../explanation/user-manager-sandbox-confined-domain.md) — why the user manager cannot build a mount namespace in the operator's domain, why a file label cannot fix that, why the transition falls back silently under `NoNewPrivileges`, and why the canary is the removal detector.
- [NNP inter-domain transition](../../explanation/nnp-interdomain-transition.md) — the `process2 nnp_transition` permission between two non-`init_t` domains.
- [Drop-in files and SELinux context inheritance](../../explanation/dropin-selinux-context-inheritance.md) — why the role runs `restorecon -F -v -R` on the directory it creates.
- [SELinux denial sequence-masking](../../explanation/selinux-denial-sequence-masking.md) — why a domain grant would take several rounds, why one measurement per directive suffices for the drop-in path, and why the layer-2 measurement ran with the target domain permissive.
- [PrivateMounts implicit enable](../../explanation/private-mounts-implicit.md) — the `Protect*`/`Private*` directives that imply a private mount namespace.
