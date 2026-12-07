-- Handy queries to show the honeypot data in MySQL Workbench during a demo.
-- Run them one at a time (Ctrl+Enter runs the statement under the cursor).
USE honeypot_db;

-- 1. Live attack feed with the attack type classified by MySQL itself
SELECT seq_no, event_time, source_ip, attack_type, http_method, endpoint, username, risk_level, risk_score, rules_hit
FROM v_attack_feed ORDER BY seq_no DESC LIMIT 100;

-- 2. How many of each attack type were seen
SELECT attack_type, COUNT(*) AS events, MAX(risk_score) AS max_score
FROM v_attack_feed GROUP BY attack_type ORDER BY events DESC;

-- 3. Every sign-in on the employee portal and what happened
SELECT id, attempt_time, source_ip, username, outcome, user_agent FROM login_attempt ORDER BY id DESC;

-- 4. Attacker IPs ranked by activity
SELECT source_ip, COUNT(*) AS events, SUM(risk_level='HIGH') AS high_risk, GROUP_CONCAT(DISTINCT attack_type) AS techniques
FROM v_attack_feed WHERE attack_type NOT IN ('Normal traffic', 'Legitimate login')
GROUP BY source_ip ORDER BY events DESC;

-- 5. Real employee accounts: passwords are salted PBKDF2, never plain text or MD5
SELECT username, full_name, department, LEFT(password_hash, 40) AS password_hash_prefix FROM portal_user;

-- 6. Tamper-evidence: every row stores the hash of the previous row
SELECT seq_no, LEFT(prev_hash, 16) AS prev_hash, LEFT(chain_hash, 16) AS chain_hash, sent_status
FROM security_event ORDER BY seq_no DESC LIMIT 20;

-- 7. Start a fresh demo (clears recorded attacks, keeps employee accounts)
-- DELETE FROM login_attempt; DELETE FROM security_event; DELETE FROM integrity_epoch; DELETE FROM integrity_stream_state;
