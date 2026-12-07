# Running and demonstrating the honeypot (no Docker)

The application runs directly on your PC with Java + Maven and a locally installed **MySQL 8**. All data is visible in **MySQL Workbench**.

## 1. Install once

| What | Where |
|---|---|
| MySQL Server 8.4 + MySQL Workbench | MySQL Installer for Windows (dev.mysql.com/downloads/installer) → choose *Server* and *Workbench* |
| JDK 24 or newer, Maven 3.9 | already on this PC |

> **Port clash:** this PC already runs an old WAMP MySQL 5.0 (`wampmysqld`) on port 3306. It is too old for this app. Either stop it (`Stop-Service wampmysqld` as administrator) before installing MySQL 8 on 3306, or install MySQL 8 on another port. This PC's MySQL 8.0 uses **3305**, which is now the default in `run-local.ps1` (override with `-DbPort`).

## 2. Create the database user (once)

Open MySQL Workbench → connect as `root` → open [mysql-setup.sql](mysql-setup.sql) → change the password → run it.

## 3. Start the app

```powershell
powershell -ExecutionPolicy Bypass -File .\run-local.ps1
```

It asks for the `honeypot_app` password, then starts on port 8080. On first start it creates every table and seeds three employee accounts.

| Page | URL | Who it's for |
|---|---|---|
| Employee portal (the bait) | http://localhost:8080/portal.html | Employees **and** attackers see this |
| Attack monitor | http://localhost:8080/soc.html | Security team: live feed + attack launcher |
| Evidence dashboard | http://localhost:8080/ | Hash-chain / post-quantum evidence pipeline |

## 4. Demo accounts

| Kind | Username | Password | What happens |
|---|---|---|---|
| Real employee | `alice` | `Sunrise#2026` | Signs in to her home page |
| Real employee | `bob` | `Blue-Falcon-77` | Signs in |
| Real employee | `priya` | `Lotus!Garden8` | Signs in |
| Honeytoken (trap) | `admin` | `Passw0rd!` | "Succeeds" into a **fake** admin console, flagged HIGH |
| Honeytoken (trap) | `root` | `toor` | Same |

These are local demo values only.

## 5. Demo script

1. **Normal user.** Open the portal, sign in as alice with a typo, then correctly. She lands on her home page, which warns her about the failed attempt. In the monitor it shows as *Legitimate login* (green).
2. **Attacker by hand.** Try 5+ wrong passwords. On the 5th the portal says *sign-in temporarily blocked*. Now even alice's correct password is refused from that network for 60 s.
3. **Attacks from the monitor.** In the Attack monitor click each button. Every one sends real HTTP requests from its own test IP, and the report box shows what the attacker sent and saw:

| Button | What the attacker does | Detected as (rules) |
|---|---|---|
| Brute force | `alice0000`, `alice0001`… against one account | Brute force (R1), then lockout |
| Dictionary | 30 most common passwords against `admin` | Brute force (R1), honeytoken (R8) if it reaches `Passw0rd!` |
| Password spray | `Winter2026!` against 12 usernames | Credential stuffing / spray (R2) |
| Credential stuffing | Leaked `user:password` pairs from another breach | R2, R8 for `root:toor` |
| Rainbow-table crack | Downloads decoy `/backup/users.sql`, cracks the MD5 hashes by table lookup, logs in | Decoy data theft (R7) → honeytoken login (R8) |
| SQL injection | `' OR '1'='1`, `UNION SELECT`, URL-encoded variants on the search box | R6 / R6D (decoded) |
| Cross-site scripting (XSS) | `<script>` payloads in the feedback form | R6 |
| Command injection | `; cat /etc/passwd` appended to a "network diagnostic" field | R6 |
| Username enumeration | Probes `/portal/reset` with 35 usernames to find real accounts | R4 + R7 |
| Path traversal | `../../etc/passwd` and encoded forms | R6 |
| Vulnerability scanner | Nikto walks `/.env`, `/.git`, `/phpmyadmin`… | R5 + R7 |
| Request flood | 45 requests in a burst | R4 |

   The rainbow-table demo also makes the point: the stolen dump uses unsalted MD5 (crackable instantly), while real employee passwords are salted PBKDF2, so precomputed tables are useless against them.

4. **Show it in MySQL Workbench.** Open [workbench-queries.sql](workbench-queries.sql) and run the queries: the `v_attack_feed` view classifies each event, `login_attempt` shows every sign-in outcome, and `portal_user` shows the salted hashes.

## Notes

- The simulated attacker IPs (203.0.113.x, 198.51.100.x, 10.20.30.x) are reserved test addresses. The app only accepts them from the loopback interface in demo mode; real remote visitors are always logged with their real IP.
- The collector (port 9090) is optional. Without it, events stay in `honeypot_db` and the evidence dashboard shows "collector unreachable".
- Keep this on your own machine; do not expose demo mode to the Internet.
- To reset demo data, stop the app, then run the commented `DELETE` statements at the end of `workbench-queries.sql`.
