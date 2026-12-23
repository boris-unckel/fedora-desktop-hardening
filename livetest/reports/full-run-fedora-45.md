<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Full run, Fedora 45 — findings

Run of the complete cloud-testable suite on Fedora 45, the first one on that release. It
covers the `topic_cron` anacron-path change and the new `topic_oo7_daemon`, both of which
target Fedora 45 behaviour, and it runs the first login scenario of the session tier.

Scope: the 23 component scenarios, the system tier, and the `session` scenario of
`topic_oo7_daemon`. The other session topics (`flatpak_portal_cache`, `keepassxc`,
`mozilla_firefox`, `mozilla_thunderbird`, and the Wayland branch of `staff_wayland_memfd`)
were not run.

The infrastructure was built from an empty provider project; base snapshot image id
`473027449`, baked from the provider's `fedora-45` image. Versions on the nodes: systemd
262.2, selinux-policy 45.34, oo7-daemon 0.7.3-4.

## Outcome

| Scenario | Result |
|---|---|
| component tier | PASS, 23 of 23 (create, foundation prepare, converge, idempotence with zero changed tasks, verify in `staff_t` and `sysadm_t`, destroy) |
| `topic_oo7_daemon`, `session` scenario | PASS (login through `pam_oo7`, full `verify.sh` in `staff_t` and `sysadm_t`, nothing deferred) |
| system tier | PASS (converge, idempotence with zero changed tasks, dnf state-file proof 4 of 4, real reboot to `is-system-running=running`, post-reboot verify of 4 Foundation roles and 21 topics in both contexts) |

The first pass was not green. Three scenarios and the system tier failed or hung, and every
cause was a defect in a probe, a verify script, or a scenario. None was a defect in a
shipped drop-in, SELinux module, or unit setting on Fedora 45. The affected scenarios were
re-run from a fresh node after each fix; the other component results come from the first
pass.

## Defects found and fixed

### D1 — a probe opened a pager and never returned

`topic_dbus_broker`'s `probe.sh` ran `busctl --system list` with its output on a terminal.
The `script` module allocates one, so `busctl` started `less` and waited for a key. The
component scenario and the system tier both stood still for two hours, without an error.

The probe now passes `--no-pager`. The two other probe calls that write `systemctl show`
output straight to the terminal, in `foundation_audit_logging_baseline` and
`topic_plymouth`, got the same option. An operator who runs a probe by hand is no longer
dropped into a pager either.

### D2 — the cron role could not pass its own verify on a fresh apply

`topic_cron`'s `verify.sh` reports drift until crond has logged an hourly run-parts pass.
The role ran the same check seconds after it had restarted crond, when no such pass can
exist, so every first apply failed.

`verify.sh` now takes `--defer-hourly-window`, which reports the missing pass as `SKIP`. Only
the role's own verify step uses it, and SECCOMP records still fail that step. Both test tiers
wait for a real hourly pass and then run `verify.sh` without the option.

### D3 — the namespace check needed a right that stock policy withholds

`topic_oo7_daemon`'s `verify.sh` compared the `/proc/<pid>/ns/user` links. Reading the link
of a process in another user namespace needs `sys_ptrace` in that namespace, and stock
policy does not grant it to `staff_t`. The check failed on the node although the namespace
was there.

It now compares `/proc/<pid>/uid_map`, which `staff_t` can read. No grant was added.

### D4 — an audit log without a single AVC aborted the auditd verify

`ausearch` exits 1 when nothing matches. In `topic_auditd`'s `verify.sh` that status passed
through `pipefail` and ended the script inside `avc_clean`, before the file-context check and
without a `FAIL` line. The exit status, 1, is the one that means drift. It surfaced only in
the system tier, on a boot with no AVC record at all: the cleaner the host, the more likely
the failure.

The script now separates the `<no matches>` answer from a real `ausearch` error, reports the
first as clean and the second as `FAIL`. A scan of all shipped scripts found no second
occurrence.

### D5 — the login scenario assumed D-Bus activation

The new `session` scenario first tried to start the daemon with a D-Bus call. The package
ships no activation file for `org.freedesktop.secrets`; in a desktop session
`gnome-session-services.target` wants the unit. The scenario now starts the unit directly.

## The pam_oo7 login

The node has no display manager. The scenario runs `pamtester` from a private copy labelled
`xdm_exec_t`, so the stock transition starts it in `xdm_t`, the domain a graphical login
hands the password over from. The account is a second `staff_u` user with a random throwaway
password.

After that login the daemon received the password and unlocked the login collection. The
full verify reported, among others:

```text
OK   daemon_domain                      staff_u:staff_r:staff_gkeyringd_t:s0-s0:c0.c1023
OK   own_user_namespace                 uid_map '1001 1001 1' != '0 0 4294967295'
OK   pam_socket                         staff_u:object_r:gkeyringd_tmp_t:s0
OK   login_collection_unlocked          Locked=false
OK   canary                             sandboxed unit fails to start; policy gap persists
```

`avc_clean_since_start` in `sysadm_t` found no denial of the domain family. The canary shows
that stock policy 45.34 still cannot build the vendor sandbox, so the drop-in stays needed.

What this does not show: a graphical login, a password change through `pam_oo7`, and a
desktop client reading secrets.

## The cron anacron path

On a fresh Fedora 45 node with `cronie-anacron`, the anacron job path completed under the
inherited filter, an hourly pass was observed, and there were no SECCOMP records for
`crond_t` or `system_cronjob_t`.

## Harness changes

- `run_suite.sh` runs scenarios side by side (`LIVETEST_JOBS`, default 4). Each scenario has
  its own node and private address. The earlier serial run was a property of the script, not
  of the provider.
- Managed nodes accepted SSH about a minute after creation; a measured boot took 16 s. The
  ten-minute boot time in [the 2026-08 run](full-run-2026-08.md) is not a property of the
  image.
- One system-tier node never answered on the private network within the ten-minute limit,
  while a node created at the same time was reachable at once. The run ended before any role
  was applied and was repeated on a new node. The cause is not established.
- New connections from the workstation to the control node over IPv4 began to time out
  during the run, while IPv6 kept working. The run continued over an IPv6 connection. The
  cause is not established.
- Ansible warns `Module invocation had junk after the JSON data` on every task that uses a
  terminal. The captured output ends in the escape sequence that systemd's
  `80-systemd-osc-context.sh` shell profile emits. The results were not affected.

## Security scores (pre → post hardening)

The baseline is a fresh `fedora-45` image, so the pre-hardening figures are not directly
comparable with the Fedora 44 runs.

| Metric | Pre | Post |
|---|---|---|
| OpenSCAP (`ssg-fedora-ds`) pass count | 184 | 201 |
| OpenSCAP fail count | 219 | 202 |
| Lynis hardening index | 67 | 76 |

`systemd-analyze security` unit exposure, lower is better:

| Unit | Pre | Post |
|---|---|---|
| `auditd.service` | 9.4 | 6.6 |
| `dbus-broker.service` | 8.7 | 7.2 |
| `NetworkManager.service` | 6.8 | 4.9 |
| `chronyd.service` | 3.9 | 3.5 |
| `crond.service` | 9.6 | 3.5 |
| `rngd.service` | 9.6 | 3.3 |
| `tuned.service` | 9.6 | 7.5 |
| `udisks2.service` | 9.6 | 4.7 |
| `avahi-daemon.service` | 9.6 | 2.7 |
| `smartd.service` | 9.6 | 3.0 |
| `thermald.service` | 9.6 | 2.6 |
| `alsa-state.service` | 9.6 | 2.6 |
| `plymouth-start.service` | 9.5 | 1.9 |
| `cups.service` | NA | 7.1 |

`cups.service` has no pre-hardening figure because the baseline capture reports `NA` for it.
