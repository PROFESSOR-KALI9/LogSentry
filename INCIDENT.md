# Incident Summary — LogSentry Sample Logs (14 Dec 2026)

> ⚠️ These logs are **fictional sample data** generated for my SkillMe
> cybersecurity internship. Usernames are made up and IPs are private
> (`192.168.1.x`) or from documentation ranges (`198.51.100.x`,
> `203.0.113.x`). This write-up practises how a real incident summary
> would read.

## Executive summary

On the morning of **14 December 2026**, the sample server saw three
separate brute-force-style attacks within about 25 minutes: an SSH
password-guessing burst against the `admin` account, an SSH
username-spraying attempt across six common account names, and a web
login attack that collected repeated HTTP 401/403 responses. LogSentry
raised **3 alerts**. There is **no evidence any attack succeeded** — no
successful login came from any of the three attacking IPs. Normal users
(alice, bob, sadiq, carol, eve) logged in successfully from internal
`192.168.1.x` addresses throughout.

Overall activity in the sample logs (`sample_auth.log` +
`sample_web.log`): 42 parsed events, 14 successful, 28 failed/refused,
3 malformed lines skipped, 10 unique IPs.

## Timeline

| Time (14 Dec 2026) | Event |
|---|---|
| 08:55–09:04 | Normal morning logins from internal IPs. Alice mistypes her password once (09:02) and succeeds two minutes later — normal user error, correctly **not** alerted. |
| **09:10:00–09:14:19** | **Attack 1 — SSH brute force (HIGH).** 8 failed SSH logins for invalid user `admin` from `203.0.113.77` in under 5 minutes. The `admin` account does not exist on this server ("invalid user"), so the attack could not succeed, but the burst pattern is a textbook brute-force signature. |
| **09:20:00–09:24:30** | **Attack 2 — SSH username spraying (MEDIUM).** 6 failed SSH logins from `198.51.100.23`, each trying a different common username: `root`, `ubuntu`, `test`, `guest`, `oracle`, `deploy`. Spraying many usernames from one IP is why LogSentry also groups failures by IP alone, not only by user+IP. |
| **09:30:00–09:33:44** | **Attack 3 — Web login attack (MEDIUM).** 7 refused web requests (HTTP 401/403) from `203.0.113.99` against `/login`, `/admin` and `/wp-admin`, using a `curl` user agent — an automated tool, not a browser. Probing `/wp-admin` on a non-WordPress site suggests an opportunistic scanner working through a wordlist of admin paths. |
| 09:45–12:40 | Back to normal: successful logins from carol and eve. Dave (`192.168.1.70`) fails 3 SSH logins and 2 web logins spread over ~2 hours — below the burst threshold, so no alert; most likely a forgotten password, worth a friendly check-in rather than an incident. |

## Impact

- **No compromise:** zero successful authentications from
  `203.0.113.77`, `198.51.100.23` or `203.0.113.99`.
- **No valid accounts targeted successfully:** Attack 1 and 2 guessed
  usernames that do not exist on the server.
- **Availability:** unaffected — the bursts were small (6–8 attempts
  each) and the server kept serving normal users.
- **Risk if unaddressed:** the same IPs (or others) will return with
  bigger wordlists. Password-only SSH and web logins with no throttling
  would eventually fall to a large enough dictionary.

## How LogSentry detected it

- Parses Linux `auth.log` (sshd) and Apache/Nginx access logs into one
  event shape; malformed lines are skipped and counted, never fatal.
- Sliding-window rule: **≥ 5 failures within 10 minutes**, grouped by
  user+IP *and* by IP alone, plus the same rule for HTTP 401/403 bursts.
- Severity by burst size: 8 failures = **high**, 6–7 = **medium**.
- Output: `report.json` / `report.html`, visualised in `dashboard.html`.

## Recommended defences

1. **Account lockout / throttling** — lock or delay an account (and
   source IP) after a few failed attempts, e.g. with `fail2ban` for SSH
   and the web login. This turns a 10-minute window of unlimited guesses
   into a handful of tries per hour.
2. **MFA (multi-factor authentication)** — even a guessed password is
   useless without the second factor. The single highest-value control
   for both SSH (key + OTP) and web admin logins.
3. **Rate limiting** — cap login attempts per IP at the web server /
   reverse proxy (e.g. Nginx `limit_req` on `/login`), and add CAPTCHA
   after repeated failures.
4. **SSH hardening** — key-based authentication only, disable password
   login, disable direct `root` login, move SSH off the default port or
   behind a VPN/bastion, and allowlist admin IPs where possible.
5. **Strong, unique passwords + no default accounts** — remove or rename
   default/service accounts (`admin`, `test`, `guest`, `oracle`…) so
   spraying wordlists find nothing to guess against.
6. **Monitoring and alerting** — ship logs to a central place and alert
   in real time (this project's rule is a starting point); review
   top-offending IPs weekly and block repeat offenders at the firewall.
7. **Patch and hide admin surfaces** — keep the web stack updated,
   restrict `/admin` by IP, and return generic errors that don't reveal
   whether a username exists.

## Lessons learned

- Bursts are the signal, totals are noise: dave's 5 failures over two
  hours are a helpdesk ticket; 8 failures in 4 minutes are an attack.
  The sliding window is what separates the two.
- Attackers spray usernames and admin paths from wordlists — grouping by
  IP alone and watching 401/403s catches what per-account rules miss.
- Detection without response is only half the job: lockout, MFA and rate
  limiting would have stopped all three attacks at attempt ~5.
