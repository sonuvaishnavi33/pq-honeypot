-- One-time setup for running the honeypot WITHOUT Docker on a locally installed MySQL 8.x.
-- Open MySQL Workbench, connect as root to localhost:3306, paste this file and run it (lightning icon).
-- Change the password below, and use the same one when run-local.ps1 asks for it.

CREATE DATABASE IF NOT EXISTS honeypot_db CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER IF NOT EXISTS 'honeypot_app'@'localhost' IDENTIFIED BY 'ChangeMe-Local-123';
GRANT ALL PRIVILEGES ON honeypot_db.* TO 'honeypot_app'@'localhost';
FLUSH PRIVILEGES;

-- The application creates its own tables and the v_attack_feed view on first start:
--   security_event, login_attempt, portal_user, integrity_epoch, integrity_stream_state, v_attack_feed
