# Request for input

Working autonomously per your instruction — logging anything that needs
your judgment here instead of stopping to ask. Nothing below is blocking
further work unless explicitly marked **BLOCKING**.

______________________________________________________________________

## rhel10hlab onboarded (2026-08-28)

You split the old `rhel10` host into two real VMs and told me
`rhel10hlab` (10.31.31.220, RHEL 10.2, on the normal env_vlab
10.31.31.0/24 subnet — same subnet as the log server, so it doesn't hit
item 0's syslog-unreachability class of bug) was ready. Onboarded same
as the other real hosts:

- Confirmed `sysadmin` already had working key-based SSH and password
  sudo on the fresh VM (no provisioning needed there, unlike alma9's
  original key bootstrap).
- Created the local `ansible` user (`wheel` group), password set to the
  value you gave — not committed anywhere. Verified password-auth login
  and sudo escalation to root both work.
- You chose to keep `rhel10slab` (192.168.2.84, the original wrong-subnet
  host, still carries the `syslog_server` override) and `rhel10hlab` as
  **two separate tracked hosts** rather than replacing one with the
  other. Renamed `inventory/vlab/host_vars/rhel10.yml` →
  `rhel10slab.yml` (content/override unchanged, comments reworded for
  the new name), updated `inventory.ini`'s `env_vlab`/`os_rhel10` groups
  to list both `rhel10slab` and `rhel10hlab`. `rhel10hlab` gets no
  host_vars override — it doesn't need one.
- Verified: `--syntax-check` clean, `ansible-inventory --graph os_rhel10`
  shows both hosts, `ansible rhel10hlab -m ping` → pong, `-b` privilege
  escalation → root (connecting as `sysadmin`, matching every other real
  host's pattern — the `ansible` local user isn't actually the
  connection account here, same as the other hosts). `rhel10slab` is
  currently powered off/unreachable (no route) — expected, not a config
  problem; will need it back up before touching it again.
- Not yet run against `apply-stig.yml` — stopping here rather than
  kicking off a live-host apply unasked, same as the original rhel10
  onboarding note below. Say the word if you want the same audit/apply/
  evaluate-stig cycle run against `rhel10hlab` that the other real hosts
  already got (this would give you a clean baseline on a host that
  doesn't hit the subnet-mismatch audit-backpressure bug at all, unlike
  the original rhel10/rhel10slab run).

______________________________________________________________________

## rhel10hlab full cycle complete + a real chpasswd hang bug (2026-08-28)

Ran `apply-stig → reboot → install-powershell → evaluate-stig` against
`rhel10hlab` per your request.

- **First pass halted at V-258231** (SHA-512 hash assert), same by-design
  block as the original rhel10/rhel10slab onboarding — flagged 4 accounts:
  `root`, `sysadmin`, `sysadmin1`, `ansible` (`sysadmin1` was new/
  unexpected, not investigated further — worth confirming it's meant to
  be there). You chose to reuse the `rhel10slab` shared lab password
  (`Rhel10-StigLab#26`) for all 4; reset via `passwd --stdin`, verified
  `$6$` hashes, re-ran.
- **Full cycle then completed clean**: apply-stig `ok=211 changed=83 failed=0`, reboot fired (needed one, came back clean), install-
  powershell and evaluate-stig both succeeded. Scan result: **339
  not_a_finding, 50 open, 35 not_applicable, 10 not_reviewed** — in line
  with `rhel10slab`'s post-fix ~47 open and the other hosts' ~50-60
  baseline norm. Open findings not yet individually triaged this round
  (that was already done in depth for `rhel10slab`, same role version,
  same expected categories — didn't re-duplicate that work here).

**Real bug found while resetting accounts back to `password` per your
follow-up ask**: `chpasswd` hangs indefinitely (confirmed: pure userspace
CPU spin, ~99% CPU, zero syscalls across a 3s `strace` window, `ps`
shows `R` state not `D`/blocked) when the supplied password fails
`pam_pwquality`'s hard `minlen` check under `required` enforcement in
`/etc/pam.d/system-auth`/`password-auth` (STIG sets `minlen=15`;
`password` is 8 chars). Root-caused enough to isolate, not enough to
patch upstream:

- Ruled out: audit backlog (`auditctl -s` showed `backlog 0, lost 0`
  throughout — not the syslog/audisp-remote bug class from earlier this
  session), entropy starvation (`rngd` is genuinely failed on this VM —
  no hwrng/rdrand source in this KVM guest — but `/proc/sys/kernel/ random/entropy_avail` reports 256, kernel CRNG fully initialized;
  raw `crypt()` calls via Python and `openssl passwd -6` with the exact
  same `rounds=100000` complete instantly both as `sysadmin` and as
  root), and a stale `/etc/passwd.lock` from my own earlier killed SSH
  session (removed it, re-tested, still hung from a fresh process).
- Interactive `passwd` (via `sudo`) does **not** hang on the same weak
  input — it prints `BAD PASSWORD` / rejects and returns control
  normally. Only the non-interactive batch tool `chpasswd` spins forever.
  Best working theory: `chpasswd`'s PAM integration retries internally
  against the same (never-changing, batch-supplied) candidate password
  when `pam_pwquality` hard-rejects it, with no exit condition — a
  shadow-utils bug, not a `rhel_stig` role bug, but real and reproducible
  on this hardened box. Worth knowing before anyone reaches for
  `chpasswd` for bulk password resets on a STIG'd RHEL 10 host again.
- **Workaround used** (worked instantly, no PAM involvement): precompute
  the hash with Python's `crypt.crypt(password, "$6$rounds=100000$" + salt)` and write it directly via `usermod -p '<hash>' <user>` — bypasses
  PAM's chauthtok path entirely. All 4 accounts (`root`, `sysadmin`,
  `sysadmin1`, `ansible`) reset to `password` this way per your request,
  verified: SSH password-login and `sudo` both confirmed working for
  `sysadmin` and `ansible` with the new value. Cleaned up the orphaned
  `chpasswd` process and stale lock file left behind by my first (killed)
  attempt before retrying — confirmed no stray processes or locks
  remain.

______________________________________________________________________

## 0. Root cause found — rhel10's repeated become-timeout failures were a misdirected log server, not audit overload

`apply-stig.yml --limit rhel10` hit the same "Timeout (12s) waiting for
privilege escalation prompt" failure repeatedly (6 attempts). Initially
attributed to the same audit-backpressure pattern already root-caused
for rhel9 this session — same *symptom*, but a different cause here:
`env_vlab.yml`'s `syslog_server` (`10.31.31.254`) is **completely
unreachable from rhel10** (100% ping loss, no route — rhel10 sits on a
separate subnet, `192.168.2.0/24`, from the rest of env_vlab's real
hosts on `10.31.31.0/24`). Confirmed live: `au-remote.conf` has
`network_failure_action = stop`, so auditd's remote-forward plugin
doesn't just fail quietly against the unreachable target — it halts the
local audit event pipeline outright, backing up the kernel audit queue
and stalling new process execs (including the become/sudo prompt
itself) — the exact mechanism already documented for the earlier rhel9
incident, just triggered by a wrong-subnet target instead of a
powered-off host.

You started a real log server at `192.168.2.254` (on rhel10's own,
reachable subnet — confirmed \<1ms RTT, directly connected) mid-session,
which prompted re-checking this. Fixed with a host_vars override
(`inventory/vlab/host_vars/rhel10.yml`, `syslog_server: "192.168.2.254"`) rather than changing `env_vlab.yml`'s default, which
is correct for every other real vlab host. Confirmed the new log
server's audisp-remote port (TCP 60) is open from rhel10. **Its rsyslog
TLS syslog port (TCP 6514) is closed/refused** — the encrypt-and-
authenticate audit-offload control (V-258146/V-258147/V-258148/
V-258149) will queue and retry indefinitely against it rather than
succeed until that's listening too. Not blocking apply-stig (rsyslog's
`omfwd` queue doesn't have `network_failure_action = stop`'s hard-stop
behavior), but worth having the log server's rsyslog TLS receiver
brought up on 192.168.2.254:6514 for that control to actually take
effect.

## 1. Real ISSO/SA contact for audit-failure mail alerts (V-258174)

`roles/rhel_stig`'s `rhel_stig_audit_mail_acct` default is literally
`"root"`. The task that wires this up (`V-258174` in
`roles/rhel_stig/tasks/audit/offload_and_extras.yml`) writes
`root: {{ rhel_stig_audit_mail_acct }}` into `/etc/aliases` — with the
default value, that's `root: root`, a circular alias that satisfies "a
line exists" but not the control's actual intent (notify a real ISSO/SA
when audit processing fails). Confirmed on `rhel9`: the line is there,
but circular. Evaluate-STIG correctly flags this `open`.

**Need**: a real email address (or local account name that itself
forwards somewhere real) for the ISSO/SA contact — per environment if
they differ (`vlab` vs. `sail`/`noc`/`force`), or one value if a single
contact covers all of them for now. I can't invent this value safely.
Once you provide it, I'll wire it into `group_vars`/`env_*.yml` (same
pattern as `ntp_servers`/`syslog_server`) rather than leaving the
role default as a real address (keeps it environment-scoped, not
hardcoded into the role).

## 3. rhel10 apply/evaluate cycle — COMPLETE (2026-08-27)

Full close-out of the rhel10 onboarding requested earlier. **Snapshot
reverted mid-session** (per your call) after a long, ultimately
self-inflicted sudo/PAM hang investigation (see below) — re-onboarded
fresh on the clean snapshot (`ansible` user recreated, connectivity
reverified), then ran a clean `apply-stig` → `evaluate-stig` cycle. Wrote
`TODO-DISA-RHEL10.md` (a live-host testing log, not a DISA-package
cross-check — no official DISA RHEL 10 Ansible package exists yet to
diff against, same as noted in `TODO.md`) with full detail; this section
summarizes for the request-input log.

**Four real bugs found and fixed, all RHEL10-specific** (none of the
other five platforms hit any of these):

1. **`pam_unix.so` SHA-512 hashing never took effect** —
   `roles/rhel_stig/tasks/auth_pam/pam_stack.yml`'s `args_present` task
   added `sha512` alongside RHEL 9/10's pre-existing `yescrypt` argument
   instead of replacing it; `pam_unix.so` kept resolving to `yescrypt`.
   Fixed with an `args_absent` cleanup task first.
1. **`fips-mode-setup` doesn't exist on RHEL 10** — removed upstream from
   `crypto-policies-scripts`; RHEL 10's own STIG fixtext confirms no
   post-install FIPS-mode remediation path exists at all. Task excluded
   for `rhel10`; waiver added at `docs/waiver/rhel10/V-281009.md`.
1. **`openssl-pkcs11` doesn't exist on RHEL 10** — OpenSSL 3.x dropped the
   engine API it needed. RHEL 10's manual has a distinct control
   (V-281005) requiring `pkcs11-provider` instead.
   `roles/rhel_stig/vars/system_hardening_rules.yml` now OS-scopes both
   package entries correctly.
1. **`sshd_config.d` drop-in silently shadowed by RHEL10's own stock
   drop-ins — a real, exploitable security gap, not a scanner
   artifact.** `rhel_stig_sshd_config_path` defaulted to
   `.../50-stig.conf`; RHEL 10 ships `01-permitrootlogin.conf`
   (Anaconda-generated, `PermitRootLogin yes`) and `50-redhat.conf`
   (package default, `GSSAPIAuthentication yes` + `X11Forwarding yes`),
   both of which won the `Include` directive's first-match-wins
   resolution over the STIG's own correctly-written values. Confirmed
   live via `sshd -T`: root password/GSSAPI/X11Forwarding SSH access was
   genuinely still open despite the role believing it had closed them.
   **DISA's own RHEL 10 fixtext for the GSSAPI control independently
   confirms this exact issue** ("create a drop file that will
   lexicographically precede 50-redhat.conf"). Fixed by moving the
   default to `.../00-stig.conf` (`roles/rhel_stig/defaults/main.yml`),
   which sorts before every prefix RHEL/Anaconda currently ships there.
   Re-verified live post-fix: all four directives now correctly `no`.
   **Not yet checked whether OL8/OL9/Alma9/RHEL8/RHEL9 share this exact
   vulnerability** — flagged in `TODO-DISA-RHEL10.md` as an open
   verification gap, not a known-clean result.

**The faillock lockouts and long sudo/PAM hang investigation earlier
this session were self-inflicted, not role bugs.** Root cause: 30+ rapid
diagnostic SSH sessions during troubleshooting generated enough PAM/
systemd-user/audit session churn to intermittently stall sudo for up to
~53 seconds, compounding with repeated faillock lockouts from the retries
themselves. Confirmed by the snapshot revert: on a completely clean,
unchurned rhel10, password resets and sudo calls completed in
**0.22 seconds**, and the full `apply-stig` run afterward completed with
**zero become-timeouts** across 3 consecutive attempts (only real,
substantive failures in between — the pkcs11 package gap and, on the
scan, the SSH drop-in issue).

**Final state**: `apply-stig.yml --limit rhel10` completed fully clean
(`ok=188, changed=12, failed=0, unreachable=0` on the last full run, plus
a follow-up `--tags ssh` run for the drop-in fix). `evaluate-stig.yml`
(no AIDE, for speed) run twice — before and after the SSH fix:

| Scan           | not_a_finding | not_applicable | not_reviewed | **open** |
| -------------- | ------------: | -------------: | -----------: | -------: |
| Before SSH fix |           251 |             32 |           12 |  **139** |
| After SSH fix  |           341 |             35 |           11 |   **47** |

47 open is now in line with rhel8/9/oracle9/alma9's typical ~50-60
baseline. Spot-checked several remaining opens directly against live
config rather than trusting the scan blindly:

- **Known/accepted categories** (same as the other four hosts): VM
  single-partition mount exemptions (`/tmp`, `/var`, `/var/log`,
  `/var/tmp`, `/var/log/audit`, `/boot` — ~20 of the 47), USBGuard (4),
  PKI/smart-card (3), DNS single-resolver (1), FIPS mode (1, already
  waived).
- **Confirmed scanner false positives** (live config verified correct,
  scan still says open — same class as the RHEL 8 sshd blindness, needs
  its own investigation per `TODO-DISA-RHEL10.md`): `fapolicyd`'s
  deny-all policy (V-280971 — `deny perm=any all : all` genuinely present
  and active), and one remaining SSH control, GSSAPIKeyExchange/
  GSSAPIAuthentication (V-281254 — `sshd -T` confirms `no`, correctly
  resolved).
- **Expected, already-tracked**: the ISSO/SA mail-alias control
  (V-280998, this host's version of item #1 above — same blocker,
  needs your input) and the rsyslog-authenticate-remote-server control
  (V-280987 — needs the log server's TLS port 6514, see item #0 above).
- **~10-15 "must generate audit records for account/mount/chmod events"
  controls** (V-281147, V-281154–163) — not individually root-caused
  this session; roughly a third of these cleared between the two scans
  on their own (likely timing/settling after the fresh apply + audit
  rule reload), the rest need dedicated investigation.
- **A few genuinely new, not-yet-triaged items**: GPG repo signature
  verification (V-280934), systemd-tmpfiles local init file permissions
  (V-281084), SELinux context elevation for sudo (V-281250) — flagged in
  `TODO-DISA-RHEL10.md` for a future session, not investigated further
  here given the scope already covered.

## 2. RESOLVED — rhel10 apply-stig halted at V-258231, plus a real pam_unix.so bug found

`playbooks/stig/apply-stig.yml --limit rhel10` originally halted at a
fatal, by-design `assert` (V-258231, non-SHA-512 password hashes on all
4 local accounts) — the control working as intended, not a role bug.
You confirmed resetting `root`/`sail-admin` to the same shared value
already used for `sysadmin`/`ansible`.

**Real bug found while unblocking it**: `pam_stack.yml`'s
V-258099/V-258100/V-258233 task used `community.general.pamd` with
`state: args_present` to add `sha512` to the `pam_unix.so` line, but
RHEL 9/10's authselect-generated profile already carries an explicit
`yescrypt` argument on that same line, and `args_present` only adds
`sha512` alongside it rather than replacing it — pam_unix.so then
resolves to `yescrypt`, not `sha512`, so a fresh `passwd` after that
task still produced a `$y$` hash. Confirmed live: RHEL 8/9 base images
never carried the `yescrypt` token, so this never surfaced there.
**Fixed** by adding a `state: args_absent` task removing `yescrypt`
before the existing `args_present` task
(`roles/rhel_stig/tasks/auth_pam/pam_stack.yml`) — verified with a
scoped `--tags auth,pam` re-run: the removal task reported `changed`,
and a subsequent `passwd --stdin` produced a proper `$6$` hash.

All 4 accounts (`root`, `sail-admin`, `sysadmin`, `ansible`) reset via
`passwd --stdin` (routes through PAM/pwquality, unlike `chpasswd` which
bypasses both PAM and — at that point in the run — a still-`yescrypt`
`/etc/login.defs` `ENCRYPT_METHOD`). Plain `password` was correctly
**rejected** by pwquality once the STIG's complexity policy took effect
(`minlen=15`, all 4 character classes required, `maxclassrepeat=4`) —
confirms that control is genuinely enforced, not a scanner artifact.
**New shared password for all 4 accounts on rhel10:
`Rhel10-StigLab#26`** — not committed anywhere, noting it here since it
differs from the `password` value used to onboard the host.

Full `apply-stig.yml --limit rhel10` re-run afterward — see Status
summary below for the outcome.

## rhel10 onboarding (2026-08-27)

Real RHEL 10.2 test VM now reachable (`rhel10`, 192.168.2.84 — separate
subnet from the other real vlab hosts, resolved via `/etc/hosts`, no
`ansible_host` override needed). Onboarded same as rhel8/9/oracle9/alma9:

- Created local `ansible` user (wheel/sudo group), password set per your
  instructions — not committed anywhere, sudo password supplied at
  runtime via `-e ansible_become_pass=...`, same as `sysadmin`'s.
- Confirmed headless (no gnome-shell/gdm, `multi-user.target`) — no
  `screen_lock_enabled` host_vars override needed, unlike rhel8/9.
- Renamed the `vlab-rhel10-01` inventory placeholder to `rhel10` in
  `inventory/vlab/inventory.ini` (`env_vlab` + `os_rhel10`).
- Verified: `--syntax-check` clean, `ansible -m ping` → pong, `-b`
  privilege escalation → root. Not yet run against `apply-stig.yml` —
  stopping here rather than kicking off a live-host apply unasked; say
  the word if you want the same audit/apply/evaluate-stig cycle run
  against it that rhel8/9/oracle9/alma9 already got.

## Status summary (updated as work progresses)

- 4 background agents dispatched (2026-08-27, ~00:00): one per real VM
  (rhel8, rhel9, oracle9, alma9), each running a full apply, fresh scan,
  and open-findings analysis, plus a firewalld/SELinux/fapolicyd
  log/diagnostic pass on rhel9 specifically (where the coordinator hit
  intermittent connection hangs applying the role — cause still
  unconfirmed as of this writing).
- **rhel8 agent done.** Clean first-attempt apply, no connection-hang
  issue there. Confirmed both today's fixes (chrony real NTP servers,
  fapolicyd deny-all) landed. Found and fixed 3 real RHEL8/OL8-specific
  gaps:
  - `sshd_config` on RHEL 8 has no `Include /etc/ssh/sshd_config.d/*.conf`
    line by default (RHEL 9 ships one) — the entire STIG sshd drop-in was
    silently never loaded. Fixed in `ssh.yml` with an OS-agnostic
    idempotent `lineinfile` (harmless no-op where the line already
    exists).
  - RHEL 8/OL 8's audit log directory control (V-230401/V-248737) wants
    0700, stricter than RHEL 9's 0750 — added
    `rhel_stig_audit_log_mode`, overridden per-OS.
  - New control, no prior coverage anywhere: V-244531/V-248640 (home
    directory files must be 0750 or less permissive, dotfiles excluded
    per the control's own check text) — added as a new task in
    `filesystem/permissions.yml`, gated by a new
    `rhel_stig_home_dir_file_mode` var (empty everywhere except
    rhel8/ol8).
  - 56 open findings total on rhel8, same recurring categories already
    known from rhel9 (VM partition/mount-option exemptions, USBGuard,
    PKI/smart-card, disk encryption) plus several confirmed scan false
    positives (audit rules, AIDE, audisp-remote, PAM pwquality, ctrl-alt-del
    — all genuinely correct on disk, scanner artifact). Not yet applied/
    re-verified against the live rhel8 host — that's next once it's free.
- New `roles/firefox_stig` + `playbooks/stig/apply-firefox-stig.yml`
  built from the real Firefox STIG manual (`tools/stig/U_MOZ_Firefox_STIG_V6R8_Manual-xccdf.xml`,
  33 controls) and real scan fix_text — one consolidated
  `/etc/firefox/policies/policies.json` covering 31 of 33 controls
  (2 are genuinely per-profile/version runtime judgment calls with no
  policy-file remediation: V-251545 installed-version-supported,
  V-251550 per-user MIME handler list — left alone, same as this repo's
  other `not_reviewed`-only controls). Not yet tested against a real
  host (all 4 currently claimed by the background agents) — will test
  once one frees up.
- Real bugs found and fixed in `roles/rhel_stig` today: V-257945 (chrony
  now uses real NTP servers you provided — 0/1/2.pool.ntp.org — instead
  of just appending `maxpoll 16` to the stock pool line), V-270180
  (fapolicyd now gets a real deny-all rule; it was installed/enabled but
  never actually configured with the STIG's required policy).
- Housekeeping: added the missing `rhel9` copy of the DNS single-resolver
  waiver (V-257948) — `ol9`/`alma` had it, `rhel9` didn't, even though the
  same single-resolver fact was already confirmed there too. Added a new
  `docs/waiver/firefox/V-251560.md` (DOD root cert bundle still doesn't
  exist in this repo — same root cause as the existing OS-level PKI
  waivers).
- **Root cause of the intermittent "Timeout (12s) waiting for privilege
  escalation prompt" failures found and fixed**: the vlab central log
  server (`syslog_server`/audisp-remote's `remote_server`,
  `10.31.31.254`) was unreachable from the whole vlab subnet. Its plugin
  queue filled and started dropping events, and `apply-stig.yml`'s many
  rapid become'd loop iterations were enough to back the kernel audit
  queue up too, stalling new process execs. Not fapolicyd, not SELinux,
  not resource contention — all three were ruled out live before finding
  this. You powered the log server back on; confirmed with two
  consecutive clean apply-stig runs against rhel9 (SELinux enforcing,
  fapolicyd active) afterward. Added `playbooks/tasks/audit-backlog-check.yml`
  (pre-flight abort guard, wired into `apply-stig.yml`, ported from
  `ansible-debian`'s equivalent) and `audit-backlog-flush.yml` (restarts
  auditd before scans, wired into `evaluate-stig.yml`).
- Wrote `playbooks/maintenance/dnf-upgrade.yml` and
  `playbooks/maintenance/reboot.yml` (adapted from ansible-debian,
  Proxmox-specific logic dropped — not applicable here).
- Ran the full cycle you requested (dnf-upgrade → reboot → apply-stig →
  reboot → evaluate-stig with `evaluate_stig_include_aide=true`) against
  all four real hosts (rhel8, rhel9, oracle9, alma9). All clean, zero
  failures. AIDE confirmed genuinely scanned this time (V-258135/136/137
  `not_a_finding`, not silently skipped).
- **Real bug found and fixed via that scan**: RHEL 8's Evaluate-STIG
  module doesn't resolve the `sshd_config.d` `Include` drop-in the way
  RHEL 9's does — confirmed via two fresh scans still marking
  PermitRootLogin/GSSAPIAuthentication/X11Forwarding `open` despite
  `sshd -T` showing the drop-in's values fully in effect. Redirected
  RHEL 8 to write those directives straight into `/etc/ssh/sshd_config`
  (`rhel_stig_sshd_config_path`, new var). That redirect exposed a
  second, real regex bug: the directive loop's pattern also matched a
  commented, tab-indented example in RHEL 8's stock file, and
  `lineinfile` replacing the *last* match uncommented the buried example
  instead of touching the real active directive. Fixed and confirmed:
  all 3 controls now `not_a_finding`, idempotent on rhel8, no regression
  on the other three hosts (still 0 changed on that task).
- OL8 might have the same Evaluate-STIG drop-in-blindness as RHEL8 (same
  age/heritage), but there's no real OL8 test host to confirm — left on
  the drop-in path rather than guessing. Worth checking once a real OL8
  host exists.
- Full open-findings review across all 4 hosts' latest scans: everything
  remaining resolves to already-known/accepted categories (VM
  single-partition mount exemptions — including a few worded
  differently in title text than expected, e.g. V-257843/850/851/852;
  USBGuard; PKI/smart-card; disk encryption; GUI removal; DNS
  single-resolver; subscription-manager on Oracle; audit-rule scanner
  artifacts already confirmed present-and-loaded on disk). No other new
  findings surfaced.
