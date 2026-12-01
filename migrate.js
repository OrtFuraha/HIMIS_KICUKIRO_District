const initSqlJs = require('sql.js');
const fs = require('fs');
const path = require('path');

const DB_FILE = path.join(__dirname, 'hmis.db');

async function main() {
  const SQL = await initSqlJs();
  const db = new SQL.Database(fs.readFileSync(DB_FILE));
  db.run('PRAGMA foreign_keys = ON');

  db.run(`
CREATE TABLE IF NOT EXISTS individuals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  individual_code TEXT UNIQUE NOT NULL,
  first_name TEXT NOT NULL,
  middle_name TEXT,
  last_name TEXT NOT NULL,
  gender TEXT,
  dob TEXT,
  national_id TEXT,
  phone TEXT,
  photo_path TEXT,
  res_district_id INTEGER, res_sector_id INTEGER, res_cell_id INTEGER, res_village_id INTEGER,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  created_by INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ind_nat_id ON individuals(national_id);
CREATE INDEX IF NOT EXISTS idx_ind_code   ON individuals(individual_code);

CREATE TABLE IF NOT EXISTS apprehension_incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_code TEXT UNIQUE NOT NULL,
  individual_id INTEGER NOT NULL,
  district_id INTEGER NOT NULL,
  sector_id INTEGER NOT NULL,
  cell_id INTEGER NOT NULL,
  village_id INTEGER,
  specific_location TEXT,
  date_of_apprehension TEXT NOT NULL,
  time_of_apprehension TEXT,
  reason TEXT,
  description TEXT,
  officer_id INTEGER NOT NULL,
  officer_name TEXT,
  remarks TEXT,
  outcome TEXT DEFAULT 'Recorded',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_inc_ind  ON apprehension_incidents(individual_id);
CREATE INDEX IF NOT EXISTS idx_inc_cell ON apprehension_incidents(cell_id);
CREATE INDEX IF NOT EXISTS idx_inc_date ON apprehension_incidents(date_of_apprehension);

CREATE TABLE IF NOT EXISTS confiscated_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  item_name TEXT NOT NULL,
  category TEXT,
  description TEXT,
  quantity REAL NOT NULL DEFAULT 0,
  unit TEXT NOT NULL,
  condition TEXT,
  remarks TEXT
);
CREATE INDEX IF NOT EXISTS idx_ci_incident ON confiscated_items(incident_id);

CREATE TABLE IF NOT EXISTS apprehension_attachments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  file_path TEXT NOT NULL,
  original_name TEXT,
  mime TEXT,
  uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

  fs.writeFileSync(DB_FILE, Buffer.from(db.export()));
  db.close();

  // Print table counts so you can confirm nothing was lost
  const db2 = new SQL.Database(fs.readFileSync(DB_FILE));
  const c = t => db2.exec(`SELECT COUNT(*) c FROM ${t}`)[0].values[0][0];
  console.log('✅ Migration done.');
  console.log('  users:', c('users'), '| hawkers:', c('hawkers'), '| villages:', c('villages'));
  console.log('  individuals:', c('individuals'), '| incidents:', c('apprehension_incidents'), '| items:', c('confiscated_items'));
  db2.close();
}
main().catch(e => { console.error(e); process.exit(1); });
