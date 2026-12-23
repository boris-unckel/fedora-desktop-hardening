<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# topic_oo7_daemon

## Purpose

Topic role for the Secret Service user unit `oo7-daemon.service` (Fedora 45 or later) under an operator mapped to the confined SELinux user `staff_u`. It applies two layers, both required:

1. Layer 1 installs one system-wide user-unit drop-in, `/etc/systemd/user/oo7-daemon.service.d/50-confined-user-no-mountns.conf`, that switches off the seven vendor sandbox directives which need a mount namespace inside the per-user service manager, and relabels the drop-in directory with `restorecon -F -v -R`.
2. Layer 2 moves the daemon into the dedicated domain `staff_gkeyringd_t`: it installs the one-rule CIL module `oo7_gkeyringd_nnp` at priority 400 from `files/oo7_gkeyringd_nnp.cil`, adds a local file-context entry (`gkeyringd_exec_t`, regular files only) for `/usr/libexec/oo7-daemon`, and relabels the executable with `restorecon -F -v`.

The role ships no system unit and no system drop-in, and it never restarts the daemon. Activation needs one fresh login of the operator. The topic end-state, the verify discipline, the canary, and the removal path are documented in `docs/reference/topics/oo7-daemon.md`.

The preflight gates on the OS family (Fedora 44 or later), on package presence (absent `oo7-daemon`: informational skip, the role deploys nothing), on the vendor unit still carrying the eleven expected sandbox lines (a changed upstream sandbox fails fast; a missing `NoNewPrivileges=true` additionally produces an informational note that the `nnp_transition` rule is no longer needed), on the executable being a regular file, and on the target domain existing in the loaded policy (both fail fast). It reports an informational note when the connection login is not mapped to `staff_u`; the artefacts are still applied.

## Variables

| Name | Default | Purpose |
|---|---|---|
| `topic_oo7_daemon_package` | `oo7-daemon` | Package whose presence makes the topic applicable. |
| `topic_oo7_daemon_unit` | `oo7-daemon.service` | User unit the drop-in targets. |
| `topic_oo7_daemon_vendor_unit_path` | `/usr/lib/systemd/user/oo7-daemon.service` | Vendor unit read by the preflight. |
| `topic_oo7_daemon_dropin_dir` | `/etc/systemd/user/oo7-daemon.service.d` | Drop-in directory the role creates. |
| `topic_oo7_daemon_dropin_name` | `50-confined-user-no-mountns.conf` | Drop-in file name (source under `files/`). |
| `topic_oo7_daemon_expected_vendor_lines` | eleven sandbox lines | Exact vendor lines the topic is written against. |
| `topic_oo7_daemon_vendor_nnp_line` | `NoNewPrivileges=true` | Vendor line that makes the `nnp_transition` rule necessary. |
| `topic_oo7_daemon_binary_path` | `/usr/libexec/oo7-daemon` | Executable that receives the local file-context entry. |
| `topic_oo7_daemon_exec_setype` | `gkeyringd_exec_t` | Executable type of the local entry. |
| `topic_oo7_daemon_fcontext_ftype` | `f` | File-type qualifier of the local entry (regular files only). |
| `topic_oo7_daemon_login_domain` | `staff_t` | Source domain of the transition (the operator's login domain). |
| `topic_oo7_daemon_target_domain` | `staff_gkeyringd_t` | Dedicated domain the daemon runs in. |
| `topic_oo7_daemon_cil_module_name` | `oo7_gkeyringd_nnp` | CIL module name (source under `files/`). |
| `topic_oo7_daemon_cil_priority` | `400` | Module priority. |
| `topic_oo7_daemon_cil_source_path` | `/root/oo7_gkeyringd_nnp.cil` | Installed CIL source path. |
| `topic_oo7_daemon_operator_user` | `foundation_sudo_roles_user`, else `ansible_user` | Login whose user manager the handler asks for a daemon-reload. |
| `topic_oo7_daemon_expected_seuser_substring` | `staff_u` | SELinux user that exercises the gaps (informational gate). |

## Dependencies

- `foundation_umask` — the explicit `0755`/`0644` modes counter the operator UMASK 0027.
- `foundation_sudo_roles` — the `staff_u` mapping that makes both gaps reachable, and the `sysadm_r`/`sysadm_t` role switch for the writes, the module install, the file-context entry, and the relabels.
- `foundation_selinux_cil_bootstrap` — the priority-400 module path used by `semodule -X 400 -i`.
- `foundation_audit_logging_baseline` — the audit store the `sysadm_t` verify pass reads.

## Tags

- `topic_oo7_daemon` — all role tasks.
- `preflight` — OS family, package presence, vendor sandbox lines, executable file type, target domain, operator mapping.
- `probe` — read-only probe.
- `apply` — drop-in directory and file, drop-in context drift check, CIL source and module, post-load rule check, file-context entry, executable label drift check, handlers.
- `verify` — Soll/Ist verification (the role runs the `sysadm_t` pass; the session pass runs from the operator's login).

## Idempotence notes

- `ansible.builtin.file` and `ansible.builtin.copy` converge on mode, owner, and byte-for-byte content; on a host in the end-state they report `changed=false` and notify nothing.
- `semodule -X 400 -i` is creates-guarded against the module slot `/var/lib/selinux/targeted/active/modules/400/oo7_gkeyringd_nnp/cil`; it runs once. A changed CIL source is not reloaded automatically; remove the module first to force a reinstall.
- `community.general.sefcontext` reports `changed` only when the local entry is added.
- The two drift checks (drop-in directory and file against `matchpathcon`; executable against the expected type constant and `matchpathcon`) are read-only and report `changed` only on drift; they then notify the relabel handlers, so a drifted label is repaired by a re-run.
- The handler chain fires only on a change. It never restarts the daemon: a mid-session restart would leave the login collection locked.
- The `rescue:` block does not auto-rollback; removal is operator-driven and documented in the topic Reference.
- On a correctly applied host, `--check` reports zero changes. Stated as a claim, not a guarantee.
