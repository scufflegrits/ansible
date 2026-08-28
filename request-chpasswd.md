# Working around a hanging `chpasswd` on a STIG/pwquality-hardened host

## Symptom

`chpasswd` (or any script driving it) never returns. `ps` shows it pegged
near 100% CPU in `R` state — not `D` (blocked on I/O) — and `strace -p <pid>` shows no syscalls at all: it's spinning in userspace, not waiting
on anything. Killing it and retrying, even after clearing
`/etc/passwd.lock`/`/etc/.pwd.lock`, reproduces the same hang immediately.

Interactive `passwd <user>` on the same account, with the same password,
does **not** hang — it prints `BAD PASSWORD: ...` and either rejects the
change or asks again, but returns control normally.

## When this happens

The account's target password fails a **hard** `pam_pwquality` check
(most commonly `minlen`) while `pam_pwquality.so` is `required` in
`/etc/pam.d/system-auth` / `password-auth` — which is exactly the STIG
baseline this repo's `rhel_stig` role applies (`minlen=15`, all 4
character classes, `maxclassrepeat`, etc.). `passwd` handles that
rejection cleanly through its interactive retry loop; `chpasswd`'s
PAM-integrated batch path does not — it appears to re-validate the same
never-changing candidate password against `pam_pwquality` with no exit
condition, burning CPU forever instead of erroring out.

This is a `chpasswd`/shadow-utils behavior, not a bug in this repo's
`rhel_stig` role — but it's a real, reproducible trap on any host this
role (or an equivalent STIG password policy) has been applied to.
Confirmed on RHEL 10.2 (`shadow-utils-4.15.0-11.el10`); worth assuming it
applies to the same shadow-utils generation on RHEL 8/9 and clones until
checked.

**You'll hit this** any time you deliberately want to set a password
that the active pwquality policy would reject — e.g. reverting a
disposable lab/test VM back to a simple shared password after STIG
hardening was applied. Don't reach for this workaround to set a
policy-compliant password; plain `passwd`/`chpasswd` work fine for that.

## Before you start: clean up a hang if you already triggered one

If you already ran `chpasswd` and it's hung (or you killed the client
side but the remote process is still running):

```bash
# find and kill the orphaned process — killing your local ssh/terminal
# does NOT kill it; it's a detached remote process
ps aux | grep chpasswd
sudo kill -9 <pid>

# clear the stale lock chpasswd leaves behind (safe once the owning
# process above is confirmed dead)
sudo rm -f /etc/passwd.lock
```

`/etc/.pwd.lock` (note the leading dot) is a separate, unrelated lock
file that's normally present and empty — leave it alone.

## The workaround: precompute the hash, write it with `usermod -p`

`usermod -p '<hash>'` writes directly to `/etc/shadow` and does **not**
go through PAM's `chauthtok` path — no `pam_pwquality` involvement, so it
can't hang, and it doesn't care whether the password meets policy. Do
this **on the target host**, as root (or via `sudo`):

```bash
python3 -c "
import crypt, random, string
salt_chars = string.ascii_letters + string.digits
salt = '\$6\$rounds=100000\$' + ''.join(random.choice(salt_chars) for _ in range(16))
print(crypt.crypt('password', salt))
"
```

This prints a hash like:

```
$6$rounds=100000$SRUqdTrCM08N8cn4$j1vQ2r4UfxRvA7DefOSAHscUxIw0nDLpkQV3Fzm7ioiaQcX4LtukVKDlLjyMa9z/nD4.SQZyUS3PwS5W1IOOb/
```

- `$6$` selects SHA-512 — required for STIG's V-258231-class control
  (FIPS-approved hash algorithm). Don't switch this to `$1$`/`$5$`/etc.
- `rounds=100000` should match whatever `SHA_CRYPT_MIN_ROUNDS` is set to
  in `/etc/login.defs` on the target host (`grep SHA_CRYPT_MIN_ROUNDS /etc/login.defs`) — using a lower round count than the enforced
  minimum can itself trip a compliance check even though `usermod`
  doesn't validate it at write time.
- Generate a **fresh random salt per account** — don't reuse one hash
  across multiple users.

Apply it:

```bash
sudo usermod -p '<hash-from-above>' <username>
```

Repeat per account. For several accounts at once, generate all the
hashes first, then apply:

```bash
python3 -c "
import crypt, random, string
salt_chars = string.ascii_letters + string.digits
for user in ['root', 'sysadmin', 'ansible']:
    salt = '\$6\$rounds=100000\$' + ''.join(random.choice(salt_chars) for _ in range(16))
    print(user + ':' + crypt.crypt('password', salt))
" > /tmp/hashes.txt

sudo bash -c '
while IFS=: read -r user hash; do
  usermod -p "$hash" "$user" && echo "updated: $user"
done < /tmp/hashes.txt
'
rm -f /tmp/hashes.txt
```

## Verify

```bash
# hash landed and is SHA-512
sudo getent shadow <username> | cut -d: -f1,2

# the account can actually authenticate with it
sshpass -p '<newpassword>' ssh <username>@<host> 'echo login-ok'

# sudo still works for that account
sshpass -p '<newpassword>' ssh <username>@<host> 'echo <newpassword> | sudo -S id'
```

## Caveats

- This **deliberately bypasses** the pwquality policy you (or the STIG
  role) put in place. Only use it when you specifically want a
  policy-violating password on a host where that's an accepted risk —
  e.g. a disposable, snapshotted lab VM. Never use this to get a weak
  password onto a production or otherwise policy-governed account.
- `usermod -p` doesn't update password-age tracking the way `passwd`
  does by default (`lastchg` in `/etc/shadow` is still updated by
  `usermod`, so age-based expiry accounting stays correct — verified via
  `chage -l <user>` — but double check this on whatever host you're
  applying it to before assuming it's a non-issue).
- Don't delete `/tmp/hashes.txt` (or equivalent) by leaving it lying
  around with plaintext-adjacent hash material longer than needed — the
  example above removes it immediately after use.
