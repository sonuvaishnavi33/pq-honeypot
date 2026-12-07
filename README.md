# PQ Sentinel — Post-Quantum Honeypot

A hands-on security demo you can run on one PC. It puts up a **fake company login portal** ("Northwind") as bait. Real employees sign in normally; attackers who try to break in are **detected, scored, and recorded in MySQL** — and you watch it all happen live on a dashboard.

It also shows a post-quantum evidence pipeline (hash-chained logs, ML-KEM-768 key exchange, AES-GCM forwarding), but you don't need to understand any of that to run the demo.

> **Never run this on the public Internet.** It is a local demonstration only. See [Safety](#safety).

---

## What you get: three web pages

| Page | URL | What it is |
|---|---|---|
| **Employee portal** | <http://localhost:8080/portal.html> | The fake login page — the bait. Real staff and attackers both land here. |
| **Attack monitor** | <http://localhost:8080/dashboard> | The security console: live events, attacker profiles, a one-click attack lab, and a "How it works" guide. |
| **Evidence dashboard** | <http://localhost:8080/> | The post-quantum evidence pipeline (hash-chain + collector). |

Everything you see is read **live from MySQL**, so you can open MySQL Workbench side by side and watch the same data.

### A note on ports

The whole app runs on **port 8080** — the portal, the monitor, and the decoys. (A separate *collector* service runs on **9090** under Docker; it keeps an independently-verified copy of the evidence and is the "collector unreachable" message you'll see in the local run.)

There is **no separate "real company site" on another port.** The portal *is* the honeypot: it's a decoy built to look like a genuine login page, and every request on it is watched and scored. That's the whole idea of a honeypot — the thing that looks real is the trap. So "honeypot vs. real site" isn't two ports here; the one portal plays the real-looking site while quietly recording everyone who touches it.

---

## Quick start (no Docker) — recommended for a demo

This runs the app directly on Windows with a normal MySQL install, so all the data is visible in **MySQL Workbench**.

### Step 1 — Install the tools (once)

| Tool | How to get it | Check it works |
|---|---|---|
| **Java (JDK 24+)** | [adoptium.net](https://adoptium.net) → Temurin 24 | open a terminal, run `java -version` |
| **Maven 3.9+** | [maven.apache.org/download](https://maven.apache.org/download.cgi) | `mvn -version` |
| **MySQL 8 + Workbench** | [dev.mysql.com/downloads/installer](https://dev.mysql.com/downloads/installer/) → choose *MySQL Server* and *MySQL Workbench* | MySQL Workbench opens and connects |

> **Note the port.** The MySQL installer usually uses port **3306**, but it may pick another (this project was tested on **3305**). You'll see the port on your Workbench connection (e.g. `root@localhost:3305`). Remember it for Step 4.

### Step 2 — Get the code

```shell
git clone https://github.com/sonuvaishnavi33/pq-honeypot.git
cd pq-honeypot
```

### Step 3 — Create the database (once)

1. Open **MySQL Workbench** and connect to your local server as `root`.
2. Open the file [`mysql-setup.sql`](mysql-setup.sql) (File → Open SQL Script), **change the password** in it if you like, and click the **⚡ lightning bolt** to run it.

This creates the `honeypot_db` database and a user `honeypot_app`. The app creates its own tables automatically the first time it starts.

### Step 4 — Start the app

From the `pq-honeypot` folder, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\run-local.ps1
```

- It asks for the `honeypot_app` password (the one from `mysql-setup.sql`).
- If your MySQL is **not** on port 3305, add the port, e.g. `... .\run-local.ps1 -DbPort 3306`.

When you see `Started App`, open the three pages from the table above.

To stop it, press **Ctrl+C** in that terminal.

---

## Demo script (what to click)

Open the **Attack monitor** (<http://localhost:8080/dashboard>) and keep it visible — it refreshes every 2 seconds.

1. **A normal employee signs in.** Open the **Employee portal** in another tab. Sign in as `alice` / `Sunrise#2026`. She reaches her home page. On the monitor this shows up green as a *Legitimate login*.
2. **A human attacker guesses passwords.** On the portal, try 5+ wrong passwords for `alice`. After the 5th, the portal says *sign-in temporarily blocked* — the IP is locked out. The monitor shows failed logins and a lockout.
3. **An attacker uses a stolen "admin" password.** Sign in with `admin` / `Passw0rd!`. This is a **honeytoken** (a trap). The attacker lands in a convincing but **fake** admin console and is flagged **HIGH**.
4. **Run the whole attack catalogue.** On the monitor, open the **Attack lab** and press the buttons. Each one fires real attacks at the honeypot from its own fake attacker IP, and the report shows exactly what the attacker sent and got back:
   - Vulnerability scanner, Username enumeration, Brute force, Dictionary, Password spray, Credential stuffing, **Rainbow-table crack**, SQL injection, Cross-site scripting (XSS), Command injection, Path traversal, Request flood.
5. **Watch it update.** The counters, charts, **Live events** feed, and **Attackers** page all update live as the attacks land.
6. **See it in MySQL.** In Workbench, open [`workbench-queries.sql`](workbench-queries.sql) and run the queries — or just run:
   ```sql
   SELECT * FROM honeypot_db.v_attack_feed ORDER BY seq_no DESC;
   ```
   (Click the **refresh** icon on the result grid to see new rows as attacks run.)

The full, screenshot-level walkthrough is in [DEMO-GUIDE.md](DEMO-GUIDE.md).

### Demo accounts

| Kind | Username | Password | What happens |
|---|---|---|---|
| Real employee | `alice` | `Sunrise#2026` | Signs in to her home page |
| Real employee | `bob` | `Blue-Falcon-77` | Signs in |
| Real employee | `priya` | `Lotus!Garden8` | Signs in |
| **Honeytoken (trap)** | `admin` | `Passw0rd!` | Fake admin console, flagged HIGH |
| **Honeytoken (trap)** | `root` | `toor` | Same |

Real employee passwords are stored as **salted PBKDF2** (120,000 rounds). The decoy "leaked" dump at `/backup/users.sql` uses weak **unsalted MD5** on purpose, so the rainbow-table demo can crack it — and visibly fail against the real accounts.

---

## How detection works

Every request is scored by rules defined in [`application.yml`](src/main/resources/application.yml). The dashboard reads these live, so the "How it works" page never drifts from the real config.

| Rule | What it catches | +Score |
|---|---|---|
| **R1** | Brute force — 5+ failed logins from one IP within 60 seconds | 40 |
| **R2** | Credential stuffing / spray — 10+ different usernames from one IP within 5 minutes | 30 |
| **R3** | Request flood — more than 30 requests from one IP in 10 seconds | 20 |
| **R4** | Automated tool — a known scanner (`sqlmap`, `nikto`, `nmap`, `hydra`, `masscan`) in the User-Agent | 20 |
| **R5** | Malicious payload — a SQL-injection, XSS, command-injection or path-traversal pattern (also flagged if only visible after base64/URL decoding, tagged `R5D`) | 30 |
| **R6** | Sensitive path — a request to a decoy such as `/.env`, `/admin`, `/phpmyadmin`, `/.git`, `/backup`, `/portal/reset` | 15 |
| **R7** | Honeytoken — a login with a planted trap credential | 50 |

A single event can match several rules; the total is capped at 100. **LOW** is under 30, **MEDIUM** is 30–59, **HIGH** is 60+.

---

## Viewing the database in MySQL Workbench

After the app has run at least once, refresh the **SCHEMAS** panel (circular arrow) and expand **honeypot_db**:

| Table / View | What's in it |
|---|---|
| `v_attack_feed` (View) | Every event, classified into a plain-English attack type — **start here** |
| `security_event` | The raw, hash-chained event log |
| `login_attempt` | Every portal sign-in and its outcome (SUCCESS / FAILED / LOCKED / HONEYTOKEN) |
| `portal_user` | The 3 real employees (salted password hashes) |
| `integrity_epoch` | Sealed integrity checkpoints |

To see a table's rows, hover over its name and click the **"Select Rows"** grid icon. `Procedures`, `Functions`, and `Events` are unused and will be empty.

---

## Run the tests

```shell
mvn test
```

All unit tests cover the detection rules, the portal/honeytoken logic, password hashing, and the crypto primitives.

---

## Alternative: run with Docker

If you prefer containers and don't want to install Java/MySQL yourself:

```shell
docker compose -f compose.quickstart.yml up --build -d
```

This builds with Java/Maven, runs two MySQL 8.4 servers, and starts the app on port 8080 (and a collector on 9090). The Docker databases are **not** published to the host, so to browse them you go through the container (`docker compose -f compose.quickstart.yml exec honeypot-db mysql -uroot -p`) rather than Workbench. For the Workbench experience, use the no-Docker quick start above. Stop it with `docker compose -f compose.quickstart.yml down`.

---

## Safety

- This is a **local demo**. Keep it on your own machine; do not expose it to the Internet.
- The credentials in this repo are throwaway demo values. Never reuse real passwords or real people's accounts.
- The app records IP addresses and usernames; treat the database and any exported evidence as sensitive.
- A real deployment would need an isolated host, strong unique secrets, restricted access, and data-retention/privacy controls.

## Project layout

| Path | What it is |
|---|---|
| `src/main/java/pqh/honeypot/` | The honeypot: portal, decoys, rules engine, attack simulator, dashboard API |
| `src/main/resources/static/` | `portal.html` (login), `soc.html` (attack monitor), `index.html` (evidence dashboard) |
| `src/main/resources/application.yml` | All settings and detection thresholds |
| `mysql-setup.sql` / `run-local.ps1` | One-time DB setup and the no-Docker launcher |
| `workbench-queries.sql` | Ready-made queries for the demo |
| `DEMO-GUIDE.md` | Step-by-step walkthrough |
