-- Pixel Crypt: SQL reference for D1 database "lorie".
-- The worker creates these tables by itself. Use this file in the dashboard (D1 > lorie > Console) to run / learn each command.
-- D1 console note: run one statement at a time. Transactions are done by the worker with batch().

-- ===== CREATE TABLE =====
CREATE TABLE IF NOT EXISTS pc_users(k TEXT PRIMARY KEY, name TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, iter INTEGER NOT NULL DEFAULT 100000, created INTEGER NOT NULL, fails INTEGER NOT NULL DEFAULT 0, lockto INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS pc_sessions(t TEXT PRIMARY KEY, k TEXT NOT NULL, exp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pc_runs(id INTEGER PRIMARY KEY AUTOINCREMENT, k TEXT NOT NULL, name TEXT NOT NULL, hero TEXT, room INTEGER, score INTEGER, kills INTEGER, gems INTEGER, ts INTEGER);
CREATE TABLE IF NOT EXISTS pc_records(k TEXT PRIMARY KEY, name TEXT, hero TEXT, score INTEGER NOT NULL DEFAULT 0, room INTEGER NOT NULL DEFAULT 0, kills INTEGER NOT NULL DEFAULT 0, gems INTEGER NOT NULL DEFAULT 0, boss INTEGER NOT NULL DEFAULT 0, runs INTEGER NOT NULL DEFAULT 0, updated INTEGER);
CREATE TABLE IF NOT EXISTS pc_stages(k TEXT NOT NULL, name TEXT NOT NULL, room INTEGER NOT NULL, best_time INTEGER NOT NULL, best_kills INTEGER NOT NULL DEFAULT 0, clears INTEGER NOT NULL DEFAULT 1, updated INTEGER, PRIMARY KEY(k,room));
CREATE TABLE IF NOT EXISTS pc_save(k TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER);
CREATE TABLE IF NOT EXISTS pc_reg(ip TEXT, ts INTEGER);

-- ===== CREATE INDEX =====
CREATE INDEX IF NOT EXISTS pc_runs_k ON pc_runs(k,ts);
CREATE INDEX IF NOT EXISTS pc_records_score ON pc_records(score DESC);
CREATE INDEX IF NOT EXISTS pc_stages_room ON pc_stages(room,best_time);

-- ===== ALTER TABLE =====
-- ALTER TABLE pc_records ADD COLUMN note TEXT;
-- ALTER TABLE pc_records RENAME COLUMN note TO comment;
-- ALTER TABLE pc_records DROP COLUMN comment;
-- ALTER TABLE pc_records RENAME TO pc_records_old;

-- ===== INSERT (create rows) =====
INSERT INTO pc_users(k,name,salt,hash,created) VALUES('testbot','TestBot','x','x',strftime('%s','now')*1000);
INSERT INTO pc_records(k,name,hero,score,room,kills,gems,boss,runs,updated) VALUES('testbot','TestBot','Yuki',500,6,40,30,1,1,strftime('%s','now')*1000);
INSERT INTO pc_stages(k,name,room,best_time,best_kills) VALUES('testbot','TestBot',1,22,3),('testbot','TestBot',2,31,4);   -- many rows at once
-- UPSERT: insert, or update when the key already exists
INSERT INTO pc_stages(k,name,room,best_time,best_kills) VALUES('testbot','TestBot',1,18,3)
  ON CONFLICT(k,room) DO UPDATE SET best_time=MIN(best_time,excluded.best_time), clears=clears+1;
INSERT OR IGNORE INTO pc_reg(ip,ts) VALUES('1.2.3.4',0);
INSERT OR REPLACE INTO pc_save(k,data,updated) VALUES('testbot','{}',0);

-- ===== SELECT (read rows) =====
SELECT * FROM pc_records;
SELECT name, hero, score AS points FROM pc_records WHERE score >= 300 AND room > 3 ORDER BY score DESC LIMIT 10;
SELECT name FROM pc_users WHERE name LIKE 'Test%';
SELECT name FROM pc_records WHERE hero IN ('Yuki','Nyx') OR hero IS NULL;
SELECT DISTINCT hero FROM pc_runs;
SELECT hero, COUNT(*) AS runs, AVG(score) AS avg_score, MAX(room) AS best_room, SUM(kills) AS kills FROM pc_runs GROUP BY hero HAVING COUNT(*) >= 2 ORDER BY runs DESC;
SELECT CASE WHEN score >= 1000 THEN 'legend' WHEN score >= 300 THEN 'hero' ELSE 'rookie' END AS rank, name FROM pc_records;
-- JOIN
SELECT u.name, r.score, r.room FROM pc_users u JOIN pc_records r ON r.k = u.k ORDER BY r.score DESC;
SELECT u.name, COALESCE(r.score,0) AS score FROM pc_users u LEFT JOIN pc_records r ON r.k = u.k;
-- Stage world records (fastest time per room)
SELECT s.room, s.name, s.best_time FROM pc_stages s
  JOIN (SELECT room, MIN(best_time) best FROM pc_stages GROUP BY room) x ON x.room = s.room AND x.best = s.best_time
  GROUP BY s.room ORDER BY s.room;
-- Subquery
SELECT name FROM pc_records WHERE score > (SELECT AVG(score) FROM pc_records);

-- ===== UPDATE (change rows) =====
UPDATE pc_records SET score = score + 100 WHERE room >= 5;
UPDATE pc_users SET fails = 0, lockto = 0 WHERE k = 'testbot';                       -- unlock an account
UPDATE pc_stages SET best_time = 15 WHERE k = 'testbot' AND room = 1;                -- set a stage record
UPDATE pc_records SET name = 'TestBot2' WHERE k = 'testbot';

-- ===== DELETE (remove rows) =====
DELETE FROM pc_sessions WHERE exp < strftime('%s','now')*1000;                       -- expired logins
DELETE FROM pc_stages WHERE k = 'testbot' AND room = 2;                              -- one stage record
DELETE FROM pc_stages WHERE room = 2;                                                -- every record of a stage
DELETE FROM pc_runs WHERE score < 100;
DELETE FROM pc_records WHERE k = 'testbot';
DELETE FROM pc_stages WHERE k = 'testbot';
DELETE FROM pc_users WHERE k = 'testbot';

-- ===== DROP (careful: deletes the whole table and all its data) =====
-- DROP TABLE IF EXISTS pc_reg;
-- DROP INDEX IF EXISTS pc_runs_k;
