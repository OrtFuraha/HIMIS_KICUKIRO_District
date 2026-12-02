const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');
const initSqlJs = require('sql.js');

const app = express();
const PORT = 2120;
const DB_FILE = path.join(__dirname, 'hmis.db');

// ---------- SQL.JS WRAPPER ----------
// Loads DB into memory, persists after every mutation.
let SQL, db;

function persist() {
  fs.writeFileSync(DB_FILE, Buffer.from(db.export()));
}

// Helper: run query, return rows as objects
function all(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
}
function get(sql, params = []) { return all(sql, params)[0]; }
function run(sql, params = []) {
  db.run(sql, params);
  persist();
  return { lastInsertRowid: get('SELECT last_insert_rowid() AS id').id };
}

// ---------- STARTUP ----------
async function start() {
  SQL = await initSqlJs();
  if (!fs.existsSync(DB_FILE)) {
    console.error('❌ hmis.db not found. Run: node seed.js');
    process.exit(1);
  }
  db = new SQL.Database(fs.readFileSync(DB_FILE));
  db.run('PRAGMA foreign_keys = ON');
  console.log('✅ Loaded hmis.db');

  // ---------- EXPRESS SETUP ----------
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, 'views'));
  app.use(express.static(path.join(__dirname, 'public')));
  app.use(express.urlencoded({ extended: true }));
  app.use(express.json());
  app.use(session({
    secret: 'hmis-secret-key-change-in-production',
    resave: false, saveUninitialized: false,
    cookie: { maxAge: 1000 * 60 * 60 * 8 }
  }));
  app.use((req, res, next) => {
    res.locals.user = req.session.user || null;
    res.locals.currentPath = req.path;
    next();
  });

  // ---------- HELPERS ----------
  function requireAuth(roles = []) {
    return (req, res, next) => {
      if (!req.session.user) return res.redirect('/login');
      if (roles.length && !roles.includes(req.session.user.role)) return res.status(403).send('Access denied');
      next();
    };
  }
  function audit(actorId, action, target, details) {
    run('INSERT INTO audit_logs (actor_id, action, target, details) VALUES (?,?,?,?)',
        [actorId, action, target, details || null]);
  }
  const labelRole = r => ({
    admin:'Administrator', dea:'DEA Officer', district_official:'District Official',
    daso_district:'District DASO Coordinator', daso_sector:'Sector DASO Coordinator',
    cell_commander:'Cell Commander', executive_secretary:'Executive Secretary'
  }[r] || r);

  const DASH_VIEW = {
    admin:'admin', dea:'admin', district_official:'district-official',
    daso_district:'daso-district', daso_sector:'daso-sector',
    cell_commander:'cell-commander', executive_secretary:'executive-secretary'
  };

  // ---------- AUTH ----------
  app.get('/', (req, res) => res.render('home'));

  app.get('/login', (req, res) => {
    if (req.session.user) return res.redirect('/dashboard');
    res.render('login', { error: null });
  });

  app.post('/login', async (req, res) => {
    const { username, password } = req.body || {};
    const u = get('SELECT * FROM users WHERE username = ? AND status = ?', [username, 'active']);
    if (!u || !(await bcrypt.compare(password, u.password))) {
      return res.render('login', { error: 'Invalid username or password' });
    }
    req.session.user = {
      id: u.id, username: u.username, role: u.role,
      name: `${u.first_name} ${u.last_name}`,
      district_id: u.district_id, sector_id: u.sector_id,
      cell_id: u.cell_id, village_id: u.village_id
    };
    req.session.save(() => res.redirect('/dashboard'));
  });

  app.post('/logout', (req, res) => req.session.destroy(() => res.redirect('/')));

  // ---------- DASHBOARD ----------
  app.get('/dashboard', requireAuth(), (req, res) => {
    const u = req.session.user;
    const role = u.role;

    let hawkers;
    if (role === 'admin' || role === 'dea') {
      hawkers = all('SELECT * FROM hawkers');
    } else if (role === 'district_official' || role === 'daso_district') {
      hawkers = all('SELECT * FROM hawkers WHERE district_id = ?', [u.district_id]);
    } else if (role === 'daso_sector') {
      hawkers = all('SELECT * FROM hawkers WHERE sector_id = ?', [u.sector_id]);
    } else if (role === 'cell_commander') {
      hawkers = all('SELECT * FROM hawkers WHERE cell_id = ?', [u.cell_id]);
    } else {
      hawkers = all('SELECT * FROM hawkers WHERE cell_id = ? OR district_id = ?', [u.cell_id, u.district_id]);
    }

    const stats = {
      total: hawkers.length,
      active: hawkers.filter(h => h.status === 'Active').length,
      pending: hawkers.filter(h => h.status === 'Pending').length,
      suspended: hawkers.filter(h => h.status === 'Suspended').length
    };

    const viewData = { user: u, hawkers, stats, labelRole: labelRole };

    if (role === 'admin' || role === 'dea') {
      viewData.systemStats = {
        users: get('SELECT COUNT(*) c FROM users').c,
        hawkers: get('SELECT COUNT(*) c FROM hawkers').c,
        districts: get('SELECT COUNT(*) c FROM districts').c,
        sectors: get('SELECT COUNT(*) c FROM sectors').c,
        cells: get('SELECT COUNT(*) c FROM cells').c,
        villages: get('SELECT COUNT(*) c FROM villages').c
      };
      viewData.recentUsers = all('SELECT id, first_name, last_name, username, role, status, created_at FROM users ORDER BY id DESC LIMIT 5');
    }

    res.render(DASH_VIEW[role] || 'admin', viewData);
  });

  // ---------- USER MANAGEMENT ----------
  app.get('/admin/users', requireAuth(['admin']), (req, res) => {
    const search = (req.query.q || '').trim();
    const baseSql = `SELECT u.*, d.name district, s.name sector, c.name cell, v.name village
      FROM users u
      LEFT JOIN districts d ON d.id=u.district_id
      LEFT JOIN sectors s ON s.id=u.sector_id
      LEFT JOIN cells c ON c.id=u.cell_id
      LEFT JOIN villages v ON v.id=u.village_id`;
    let rows;
    if (search) {
      rows = all(baseSql + ' WHERE u.username LIKE ? OR u.first_name LIKE ? OR u.last_name LIKE ? ORDER BY u.id DESC',
                 [`%${search}%`,`%${search}%`,`%${search}%`]);
    } else {
      rows = all(baseSql + ' ORDER BY u.id DESC');
    }
    res.render('admin-users', { users: rows, search, labelRole, msg: req.query.msg || null, err: req.query.err || null });
  });

  app.get('/admin/users/new', requireAuth(['admin']), (req, res) => {
    const districts = all('SELECT id, name FROM districts ORDER BY name');
    res.render('admin-user-form', { mode: 'create', userRecord: null, districts, err: req.query.err || null });
  });

  app.get('/admin/users/:id/edit', requireAuth(['admin']), (req, res) => {
    const rec = get('SELECT * FROM users WHERE id = ?', [req.params.id]);
    if (!rec) return res.redirect('/admin/users?err=User+not+found');
    const districts = all('SELECT id, name FROM districts ORDER BY name');
    res.render('admin-user-form', { mode: 'edit', userRecord: rec, districts, err: req.query.err || null });
  });

  function validateUserPayload(body) {
    const { first_name, last_name, username, role, password, confirm } = body;
    if (!first_name || !last_name || !username || !role) return 'All required fields must be filled';
    if (!['admin','dea','district_official','daso_district','daso_sector','cell_commander','executive_secretary'].includes(role)) return 'Invalid role';
    if (password !== undefined && password !== confirm) return 'Passwords do not match';
    return null;
  }

  app.post('/admin/users', requireAuth(['admin']), (req, res) => {
    const err = validateUserPayload(req.body);
    if (err) return res.redirect('/admin/users/new?err=' + encodeURIComponent(err));
    const b = req.body;
    if (!b.password) return res.redirect('/admin/users/new?err=' + encodeURIComponent('Password required'));

    try {
      const info = run(`INSERT INTO users
        (first_name,last_name,username,email,phone,staff_id,password,role,status,district_id,sector_id,cell_id,village_id)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        [b.first_name.trim(), b.last_name.trim(), b.username.trim().toLowerCase(),
         b.email || null, b.phone || null, b.staff_id || null,
         bcrypt.hashSync(b.password, 10), b.role, b.status || 'active',
         b.district_id || null, b.sector_id || null, b.cell_id || null, b.village_id || null]);
      audit(req.session.user.id, 'USER_CREATE', 'users', `id=${info.lastInsertRowid}, username=${b.username}`);
      res.redirect('/admin/users?msg=User+created+successfully');
    } catch (e) {
      res.redirect('/admin/users/new?err=' + encodeURIComponent(e.message));
    }
  });

  app.post('/admin/users/:id', requireAuth(['admin']), (req, res) => {
    const id = req.params.id;
    const rec = get('SELECT * FROM users WHERE id = ?', [id]);
    if (!rec) return res.redirect('/admin/users?err=User+not+found');
    const b = req.body;
    const err = validateUserPayload(b);
    if (err) return res.redirect(`/admin/users/${id}/edit?err=` + encodeURIComponent(err));

    try {
      if (b.password && b.password.length >= 6) {
        run(`UPDATE users SET first_name=?, last_name=?, username=?, email=?, phone=?, staff_id=?,
             password=?, role=?, status=?, district_id=?, sector_id=?, cell_id=?, village_id=? WHERE id=?`,
          [b.first_name.trim(), b.last_name.trim(), b.username.trim().toLowerCase(),
           b.email || null, b.phone || null, b.staff_id || null,
           bcrypt.hashSync(b.password, 10), b.role, b.status || 'active',
           b.district_id || null, b.sector_id || null, b.cell_id || null, b.village_id || null, id]);
      } else {
        run(`UPDATE users SET first_name=?, last_name=?, username=?, email=?, phone=?, staff_id=?,
             role=?, status=?, district_id=?, sector_id=?, cell_id=?, village_id=? WHERE id=?`,
          [b.first_name.trim(), b.last_name.trim(), b.username.trim().toLowerCase(),
           b.email || null, b.phone || null, b.staff_id || null,
           b.role, b.status || 'active',
           b.district_id || null, b.sector_id || null, b.cell_id || null, b.village_id || null, id]);
      }
      audit(req.session.user.id, 'USER_UPDATE', 'users', `id=${id}`);
      res.redirect('/admin/users?msg=User+updated');
    } catch (e) {
      res.redirect(`/admin/users/${id}/edit?err=` + encodeURIComponent(e.message));
    }
  });

  app.post('/admin/users/:id/toggle', requireAuth(['admin']), (req, res) => {
    const rec = get('SELECT * FROM users WHERE id = ?', [req.params.id]);
    if (!rec) return res.redirect('/admin/users?err=User+not+found');
    const newStatus = rec.status === 'active' ? 'inactive' : 'active';
    run('UPDATE users SET status = ? WHERE id = ?', [newStatus, rec.id]);
    audit(req.session.user.id, 'USER_STATUS', 'users', `id=${rec.id} -> ${newStatus}`);
    res.redirect('/admin/users?msg=Status+changed+to+' + newStatus);
  });

  app.post('/admin/users/:id/reset', requireAuth(['admin']), (req, res) => {
    const newPw = req.body.new_password;
    if (!newPw || newPw.length < 6) return res.redirect('/admin/users?err=Password+too+short');
    run('UPDATE users SET password = ? WHERE id = ?', [bcrypt.hashSync(newPw, 10), req.params.id]);
    audit(req.session.user.id, 'USER_RESET_PW', 'users', `id=${req.params.id}`);
    res.redirect('/admin/users?msg=Password+reset');
  });

  // ---------- CASCADING JSON APIs ----------
  app.get('/api/sectors/:districtId', requireAuth(), (req, res) => {
    res.json(all('SELECT id, name FROM sectors WHERE district_id = ? ORDER BY name', [req.params.districtId]));
  });
  app.get('/api/cells/:sectorId', requireAuth(), (req, res) => {
    res.json(all('SELECT id, name FROM cells WHERE sector_id = ? ORDER BY name', [req.params.sectorId]));
  });
  app.get('/api/villages/:cellId', requireAuth(), (req, res) => {
    res.json(all('SELECT id, name FROM villages WHERE cell_id = ? ORDER BY name', [req.params.cellId]));
  });

  // ---------- LOCATIONS TREE ----------
  app.get('/admin/locations', requireAuth(['admin']), (req, res) => {
    const tree = all('SELECT id, name FROM districts ORDER BY name').map(d => ({
      ...d,
      sectors: all('SELECT id, name FROM sectors WHERE district_id = ? ORDER BY name', [d.id]).map(s => ({
        ...s,
        cells: all('SELECT id, name FROM cells WHERE sector_id = ? ORDER BY name', [s.id]).map(c => ({
          ...c,
          villageCount: get('SELECT COUNT(*) c FROM villages WHERE cell_id = ?', [c.id]).c
        }))
      }))
    }));
    res.render('admin-locations', { tree });
  });

  // ---------- AUDIT ----------
  app.get('/admin/audit', requireAuth(['admin']), (req, res) => {
    const logs = all(`SELECT a.*, u.username FROM audit_logs a
      LEFT JOIN users u ON u.id = a.actor_id ORDER BY a.id DESC LIMIT 200`);
    res.render('admin-audit', { logs });
  });

  // ---------- HAWKER CREATE (kept) ----------
  app.post('/hawkers', requireAuth(['admin','cell_commander']), (req, res) => {
    const u = req.session.user;
    const b = req.body;
    const district_id = u.role === 'admin' ? (b.district_id || null) : u.district_id;
    const sector_id   = u.role === 'admin' ? (b.sector_id || null)   : u.sector_id;
    const cell_id     = u.role === 'admin' ? (b.cell_id || null)     : u.cell_id;
    const max = get('SELECT MAX(id) m FROM hawkers').m || 0;
    run(`INSERT INTO hawkers (name,id_number,district_id,sector_id,cell_id,status,permit)
         VALUES (?,?,?,?,?,?,?)`,
      [b.name, b.idNumber || null, district_id, sector_id, cell_id,
       b.status || 'Pending', 'HK-2024-' + String(max+1).padStart(3,'0')]);
    audit(u.id, 'HAWKER_CREATE', 'hawkers', b.name);
    res.redirect('/dashboard');
  });

  // ============ APPREHENSION MODULE (Increment B) ============
  const ExcelJS = require('exceljs');
  const PDFDocument = require('pdfkit');
  const multer = require('multer');

  // Photo / attachment storage
  const UPLOAD_DIR = path.join(__dirname, 'public', 'uploads');
  if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  const upload = multer({
    storage: multer.diskStorage({
      destination: (req, file, cb) => cb(null, UPLOAD_DIR),
      filename: (req, file, cb) => cb(null, Date.now() + '-' + file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_'))
    }),
    limits: { fileSize: 5 * 1024 * 1024 }
  });

  function nextCode(prefix, table, col) {
    const r = get(`SELECT COUNT(*) c FROM ${table}`);
    return prefix + '-' + String((r.c || 0) + 1).padStart(6, '0');
  }

  // Role → jurisdiction scope helper
  function scopeForUser(u) {
    // Returns { district_id?, sector_id?, cell_id?, all? } describing what the user may query
    if (u.role === 'admin') return { all: true };
    if (u.role === 'dea') return { district_id: u.district_id };
    if (u.role === 'district_official' || u.role === 'daso_district') return { district_id: u.district_id };
    if (u.role === 'daso_sector') return { sector_id: u.sector_id };
    if (u.role === 'cell_commander') return { cell_id: u.cell_id };
    if (u.role === 'executive_secretary') {
      // ES scoped to whichever level admin assigned; most specific wins
      if (u.village_id) return { cell_id: u.cell_id };
      if (u.cell_id) return { cell_id: u.cell_id };
      if (u.sector_id) return { sector_id: u.sector_id };
      if (u.district_id) return { district_id: u.district_id };
    }
    return { cell_id: -1 }; // nothing
  }
  function incidentWhere(scope, alias = 'i') {
    if (scope.all) return { sql: '1=1', params: [] };
    if (scope.cell_id)     return { sql: `${alias}.cell_id = ?`,     params: [scope.cell_id] };
    if (scope.sector_id)   return { sql: `${alias}.sector_id = ?`,   params: [scope.sector_id] };
    if (scope.district_id) return { sql: `${alias}.district_id = ?`, params: [scope.district_id] };
    return { sql: '1=0', params: [] };
  }

  // ---------- DASHBOARD: Cell Commander stats + recent activity ----------
  app.get('/apprehensions', requireAuth(), (req, res) => {
    const u = req.session.user;
    const scope = scopeForUser(u);
    const w = incidentWhere(scope);

    const incidentCount = get(`SELECT COUNT(*) c FROM apprehension_incidents i WHERE ${w.sql}`, w.params).c;
    const indivCount = get(
      `SELECT COUNT(DISTINCT i.individual_id) c FROM apprehension_incidents i WHERE ${w.sql}`, w.params
    ).c;
    const itemCount = get(
      `SELECT COUNT(*) c FROM confiscated_items ci
       JOIN apprehension_incidents i ON i.id = ci.incident_id WHERE ${w.sql}`, w.params
    ).c;
    const repeatCount = get(
      `SELECT COUNT(*) c FROM (
         SELECT individual_id FROM apprehension_incidents i
         WHERE ${w.sql} GROUP BY individual_id HAVING COUNT(*) > 1)`, w.params
    ).c;

    const recent = all(
      `SELECT i.*, ind.individual_code, ind.first_name, ind.last_name,
              d.name district, s.name sector, c.name cell, v.name village,
              (SELECT COUNT(*) FROM confiscated_items ci WHERE ci.incident_id = i.id) item_count
       FROM apprehension_incidents i
       JOIN individuals ind ON ind.id = i.individual_id
       LEFT JOIN districts d ON d.id = i.district_id
       LEFT JOIN sectors s ON s.id = i.sector_id
       LEFT JOIN cells c ON c.id = i.cell_id
       LEFT JOIN villages v ON v.id = i.village_id
       WHERE ${w.sql}
       ORDER BY i.id DESC LIMIT 10`, w.params
    );

    res.render('apprehensions', {
      user: u, labelRole: labelRole,
      stats: { incidents: incidentCount, individuals: indivCount, items: itemCount, repeat: repeatCount },
      recent
    });
  });

  // ---------- REGISTER FORM ----------
  app.get('/apprehensions/new', requireAuth(['cell_commander','admin']), (req, res) => {
    const u = req.session.user;
    const districts = all('SELECT id, name FROM districts ORDER BY name');
    res.render('apprehension-form', { user: u, districts, err: req.query.err || null, prefill: req.query });
  });

  // ---------- LOOKUP INDIVIDUAL BY NATIONAL ID (AJAX) ----------
  app.get('/api/individuals/lookup', requireAuth(), (req, res) => {
    const nid = (req.query.national_id || '').trim();
    if (!nid) return res.json({ found: false });
    const ind = get('SELECT * FROM individuals WHERE national_id = ?', [nid]);
    if (!ind) return res.json({ found: false });
    const scope = scopeForUser(req.session.user);
    const w = incidentWhere(scope);
    const prev = all(
      `SELECT i.id, i.incident_code, i.date_of_apprehension, i.time_of_apprehension,
              i.reason, i.outcome, i.specific_location,
              d.name district, s.name sector, c.name cell, v.name village,
              u2.first_name || ' ' || u2.last_name officer
       FROM apprehension_incidents i
       LEFT JOIN districts d ON d.id=i.district_id
       LEFT JOIN sectors s ON s.id=i.sector_id
       LEFT JOIN cells c ON c.id=i.cell_id
       LEFT JOIN villages v ON v.id=i.village_id
       LEFT JOIN users u2 ON u2.id=i.officer_id
       WHERE i.individual_id = ? AND ${w.sql}
       ORDER BY i.date_of_apprehension DESC, i.id DESC`,
      [ind.id, ...w.params]
    );
    res.json({ found: true, individual: ind, previous: prev, previousCount: prev.length });
  });

  // ---------- CREATE APPREHENSION (transactional) ----------
  app.post('/apprehensions', requireAuth(['cell_commander','admin']),
    upload.fields([{ name: 'photo', maxCount: 1 }, { name: 'attachments', maxCount: 5 }]),
    (req, res) => {
      try {
        const u = req.session.user;
        const b = req.body;

        // Resolve individual: existing by national_id, or create new
        let individual = null;
        if (b.national_id && b.national_id.trim()) {
          individual = get('SELECT * FROM individuals WHERE national_id = ?', [b.national_id.trim()]);
        }
        let isNewIndividual = false;
        if (!individual) {
          isNewIndividual = true;
          const code = nextCode('IND', 'individuals', 'individual_code');
          const info = run(`INSERT INTO individuals
            (individual_code, first_name, middle_name, last_name, gender, dob, national_id, phone,
             photo_path, res_district_id, res_sector_id, res_cell_id, res_village_id, created_by)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
            [code, b.first_name, b.middle_name || null, b.last_name, b.gender || null,
             b.dob || null, b.national_id || null, b.phone || null,
             req.files?.photo?.[0] ? '/uploads/' + req.files.photo[0].filename : null,
             b.res_district_id || null, b.res_sector_id || null, b.res_cell_id || null, b.res_village_id || null,
             u.id]);
          individual = get('SELECT * FROM individuals WHERE id = ?', [info.lastInsertRowid]);
        }

        // Create incident
        const incCode = nextCode('APP', 'apprehension_incidents', 'incident_code');
        const inc_district_id = b.inc_district_id || u.district_id;
        const inc_sector_id   = b.inc_sector_id   || u.sector_id;
        const inc_cell_id     = b.inc_cell_id     || u.cell_id;
        if (!inc_district_id || !inc_sector_id || !inc_cell_id) {
          return res.redirect('/apprehensions/new?err=' + encodeURIComponent('District, Sector and Cell are required on the incident'));
        }
        const incInfo = run(`INSERT INTO apprehension_incidents
          (incident_code, individual_id, district_id, sector_id, cell_id, village_id, specific_location,
           date_of_apprehension, time_of_apprehension, reason, description, officer_id, officer_name, remarks, outcome)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
          [incCode, individual.id,
           inc_district_id, inc_sector_id, inc_cell_id,
           b.inc_village_id || null, b.specific_location || null,
           b.date_of_apprehension, b.time_of_apprehension || null,
           b.reason || null, b.description || null,
           u.id, u.name, b.remarks || null, b.outcome || 'Recorded']);

        // Confiscated items
        const names = [].concat(b.item_name || []).filter(n => n && n.trim());
        for (let i = 0; i < names.length; i++) {
          run(`INSERT INTO confiscated_items
            (incident_id, item_name, category, description, quantity, unit, condition, remarks)
            VALUES (?,?,?,?,?,?,?,?)`,
            [incInfo.lastInsertRowid,
             names[i], b.item_category?.[i] || null, b.item_description?.[i] || null,
             parseFloat(b.item_quantity?.[i]) || 0, b.item_unit?.[i] || 'Units',
             b.item_condition?.[i] || null, b.item_remarks?.[i] || null]);
        }

        // Attachments
        if (req.files?.attachments) {
          for (const f of req.files.attachments) {
            run(`INSERT INTO apprehension_attachments (incident_id, file_path, original_name, mime)
                 VALUES (?,?,?,?)`,
                [incInfo.lastInsertRowid, '/uploads/' + f.filename, f.originalname, f.mimetype]);
          }
        }

        audit(u.id, 'APPREHENSION_CREATE', 'apprehension_incidents',
              `incident=${incCode}, individual=${individual.individual_code}, new_ind=${isNewIndividual}`);

        res.redirect('/apprehensions/' + incInfo.lastInsertRowid + '?created=1');
      } catch (e) {
        console.error('Apprehension create error:', e);
        res.redirect('/apprehensions/new?err=' + encodeURIComponent(e.message));
      }
    });

  // ---------- VIEW INCIDENT ----------
  app.get('/apprehensions/:id', requireAuth(), (req, res) => {
    const u = req.session.user;
    const scope = scopeForUser(u);
    const w = incidentWhere(scope);

    const inc = get(`SELECT i.*, ind.individual_code, ind.first_name, ind.middle_name, ind.last_name,
        ind.gender, ind.dob, ind.national_id, ind.phone, ind.photo_path,
        ind.res_district_id, ind.res_sector_id, ind.res_cell_id, ind.res_village_id,
        d.name district, s.name sector, c.name cell, v.name village
      FROM apprehension_incidents i
      JOIN individuals ind ON ind.id = i.individual_id
      LEFT JOIN districts d ON d.id=i.district_id
      LEFT JOIN sectors s ON s.id=i.sector_id
      LEFT JOIN cells c ON c.id=i.cell_id
      LEFT JOIN villages v ON v.id=i.village_id
      WHERE i.id = ? AND ${w.sql}`, [req.params.id, ...w.params]);
    if (!inc) return res.status(403).send('Access denied or not found');

    const items = all('SELECT * FROM confiscated_items WHERE incident_id = ?', [inc.id]);
    const attachments = all('SELECT * FROM apprehension_attachments WHERE incident_id = ?', [inc.id]);
    const history = all(`SELECT i.*, d.name district, s.name sector, c.name cell, v.name village
      FROM apprehension_incidents i
      LEFT JOIN districts d ON d.id=i.district_id
      LEFT JOIN sectors s ON s.id=i.sector_id
      LEFT JOIN cells c ON c.id=i.cell_id
      LEFT JOIN villages v ON v.id=i.village_id
      WHERE i.individual_id = ? AND ${w.sql}
      ORDER BY i.date_of_apprehension DESC, i.id DESC`,
      [inc.individual_id, ...w.params]);

    res.render('apprehension-view', {
      user: u, labelRole, incident: inc, items, attachments, history,
      previousCount: history.filter(h => h.id !== inc.id).length,
      created: req.query.created === '1'
    });
  });

  // ---------- INDIVIDUAL PROFILE ----------
  app.get('/individuals/:id', requireAuth(), (req, res) => {
    const u = req.session.user;
    const scope = scopeForUser(u);
    const w = incidentWhere(scope);
    const ind = get('SELECT * FROM individuals WHERE id = ?', [req.params.id]);
    if (!ind) return res.status(404).send('Not found');
    const incidents = all(`SELECT i.*, d.name district, s.name sector, c.name cell, v.name village,
        (SELECT COUNT(*) FROM confiscated_items ci WHERE ci.incident_id = i.id) item_count
      FROM apprehension_incidents i
      LEFT JOIN districts d ON d.id=i.district_id
      LEFT JOIN sectors s ON s.id=i.sector_id
      LEFT JOIN cells c ON c.id=i.cell_id
      LEFT JOIN villages v ON v.id=i.village_id
      WHERE i.individual_id = ? AND ${w.sql}
      ORDER BY i.date_of_apprehension DESC, i.id DESC`, [ind.id, ...w.params]);
    if (incidents.length === 0 && u.role !== 'admin') return res.status(403).send('Access denied');
    res.render('individual-profile', { user: u, labelRole, individual: ind, incidents });
  });

  // ---------- SEARCH INDIVIDUALS ----------
  app.get('/individuals', requireAuth(), (req, res) => {
    const q = (req.query.q || '').trim();
    const u = req.session.user;
    const scope = scopeForUser(u);
    const w = incidentWhere(scope);
    let rows;
    if (q) {
      rows = all(`SELECT DISTINCT ind.*,
          (SELECT COUNT(*) FROM apprehension_incidents i WHERE i.individual_id=ind.id AND ${w.sql}) incidents
        FROM individuals ind
        WHERE ind.first_name LIKE ? OR ind.last_name LIKE ?
           OR ind.national_id LIKE ? OR ind.individual_code LIKE ?`,
        [...w.params, `%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`]);
    } else {
      rows = all(`SELECT DISTINCT ind.*,
          (SELECT COUNT(*) FROM apprehension_incidents i WHERE i.individual_id=ind.id AND ${w.sql}) incidents
        FROM individuals ind ORDER BY ind.id DESC LIMIT 100`,
        w.params);
    }
    res.render('individuals-list', { user: u, labelRole, q, individuals: rows });
  });

  // ---------- REPORTS: LIST + FILTER ----------
  app.get('/reports/apprehensions', requireAuth(), (req, res) => {
    const u = req.session.user;
    const scope = scopeForUser(u);
    const w = incidentWhere(scope);
    const { from, to } = req.query;

    let sql = `SELECT i.*, ind.individual_code, ind.first_name, ind.last_name, ind.national_id,
        d.name district, s.name sector, c.name cell, v.name village,
        (SELECT COUNT(*) FROM confiscated_items ci WHERE ci.incident_id = i.id) item_count
      FROM apprehension_incidents i
      JOIN individuals ind ON ind.id = i.individual_id
      LEFT JOIN districts d ON d.id=i.district_id
      LEFT JOIN sectors s ON s.id=i.sector_id
      LEFT JOIN cells c ON c.id=i.cell_id
      LEFT JOIN villages v ON v.id=i.village_id
      WHERE ${w.sql}`;
    const params = [...w.params];
    if (from) { sql += ' AND i.date_of_apprehension >= ?'; params.push(from); }
    if (to)   { sql += ' AND i.date_of_apprehension <= ?'; params.push(to); }
    sql += ' ORDER BY i.date_of_apprehension DESC, i.id DESC';

    const incidents = all(sql, params);
    res.render('reports-apprehensions', { user: u, labelRole, incidents, from: from || '', to: to || '' });
  });

  // ---------- EXPORT EXCEL ----------
  app.get('/reports/apprehensions.xlsx', requireAuth(), async (req, res) => {
    const u = req.session.user;
    const scope = scopeForUser(u);
    const w = incidentWhere(scope);
    const { from, to } = req.query;
    let sql = `SELECT i.*, ind.individual_code, ind.first_name, ind.middle_name, ind.last_name,
        ind.gender, ind.dob, ind.national_id, ind.phone,
        d.name district, s.name sector, c.name cell, v.name village
      FROM apprehension_incidents i
      JOIN individuals ind ON ind.id = i.individual_id
      LEFT JOIN districts d ON d.id=i.district_id
      LEFT JOIN sectors s ON s.id=i.sector_id
      LEFT JOIN cells c ON c.id=i.cell_id
      LEFT JOIN villages v ON v.id=i.village_id
      WHERE ${w.sql}`;
    const params = [...w.params];
    if (from) { sql += ' AND i.date_of_apprehension >= ?'; params.push(from); }
    if (to)   { sql += ' AND i.date_of_apprehension <= ?'; params.push(to); }
    sql += ' ORDER BY i.date_of_apprehension DESC';
    const rows = all(sql, params);

    const wb = new ExcelJS.Workbook();
    const ws = wb.addWorksheet('Apprehensions');
    ws.columns = [
      { header: 'Incident ID', key: 'incident_code', width: 14 },
      { header: 'Date', key: 'date_of_apprehension', width: 14 },
      { header: 'Individual ID', key: 'individual_code', width: 14 },
      { header: 'Name', key: 'name', width: 28 },
      { header: 'National ID', key: 'national_id', width: 16 },
      { header: 'Gender', key: 'gender', width: 8 },
      { header: 'District', key: 'district', width: 12 },
      { header: 'Sector', key: 'sector', width: 12 },
      { header: 'Cell', key: 'cell', width: 12 },
      { header: 'Village', key: 'village', width: 14 },
      { header: 'Reason', key: 'reason', width: 30 },
      { header: 'Items', key: 'item_count', width: 8 },
      { header: 'Outcome', key: 'outcome', width: 14 }
    ];
    ws.getRow(1).font = { bold: true };
    rows.forEach(r => ws.addRow({
      incident_code: r.incident_code,
      date_of_apprehension: r.date_of_apprehension,
      individual_code: r.individual_code,
      name: `${r.first_name} ${r.middle_name || ''} ${r.last_name}`.replace(/\s+/g, ' ').trim(),
      national_id: r.national_id || '',
      gender: r.gender || '',
      district: r.district || '', sector: r.sector || '', cell: r.cell || '', village: r.village || '',
      reason: r.reason || '',
      item_count: r.item_count,
      outcome: r.outcome || ''
    }));

    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', 'attachment; filename="apprehensions-report.xlsx"');
    await wb.xlsx.write(res);
    res.end();
  });

  // ---------- EXPORT PDF ----------
  app.get('/reports/apprehensions.pdf', requireAuth(), (req, res) => {
    const u = req.session.user;
    const scope = scopeForUser(u);
    const w = incidentWhere(scope);
    const { from, to } = req.query;
    let sql = `SELECT i.*, ind.individual_code, ind.first_name, ind.last_name, ind.national_id,
        d.name district, s.name sector, c.name cell, v.name village
      FROM apprehension_incidents i
      JOIN individuals ind ON ind.id = i.individual_id
      LEFT JOIN districts d ON d.id=i.district_id
      LEFT JOIN sectors s ON s.id=i.sector_id
      LEFT JOIN cells c ON c.id=i.cell_id
      LEFT JOIN villages v ON v.id=i.village_id
      WHERE ${w.sql}`;
    const params = [...w.params];
    if (from) { sql += ' AND i.date_of_apprehension >= ?'; params.push(from); }
    if (to)   { sql += ' AND i.date_of_apprehension <= ?'; params.push(to); }
    sql += ' ORDER BY i.date_of_apprehension DESC';
    const rows = all(sql, params);

    const doc = new PDFDocument({ size: 'A4', margin: 40 });
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', 'attachment; filename="apprehensions-report.pdf"');
    doc.pipe(res);

    doc.fontSize(16).text('HAWKERS MANAGEMENT INFORMATION SYSTEM (HMIS)', { align: 'center' });
    doc.moveDown(0.3);
    doc.fontSize(12).text('Apprehension and Confiscated Items Report', { align: 'center' });
    doc.moveDown(0.3);
    doc.fontSize(9).text('Generated by: ' + u.name + ' (' + labelRole(u.role) + ')', { align: 'center' });
    doc.text('Generated: ' + new Date().toISOString().slice(0, 19).replace('T', ' '), { align: 'center' });
    if (from || to) doc.text('Period: ' + (from || '…') + ' to ' + (to || '…'), { align: 'center' });
    doc.moveDown(1);

    if (rows.length === 0) {
      doc.fontSize(11).text('No apprehension records in this scope.', { align: 'center' });
    }

    const colX = [40, 110, 200, 260, 360, 440, 510];
    const headers = ['Incident', 'Date', 'Individual', 'Name', 'Sector', 'Reason', 'Items'];
    doc.fontSize(9).font('Helvetica-Bold');
    headers.forEach((h, i) => doc.text(h, colX[i], doc.y, { width: (colX[i + 1] || 555) - colX[i] - 4, continued: i < headers.length - 1 }));
    doc.moveDown(0.4).font('Helvetica');

    rows.forEach((r, idx) => {
      if (doc.y > 760) { doc.addPage(); }
      const y0 = doc.y;
      const cells = [
        r.incident_code,
        r.date_of_apprehension,
        r.individual_code,
        `${r.first_name} ${r.last_name}`.slice(0, 24),
        (r.sector || '').slice(0, 12),
        (r.reason || '').slice(0, 22),
        String(r.item_count)
      ];
      cells.forEach((c, i) => doc.text(c, colX[i], y0, { width: (colX[i + 1] || 555) - colX[i] - 4, lineBreak: false }));
      doc.moveDown(0.3);
    });

    doc.end();
  });

  // ---------- SEIZED ITEMS AGGREGATED REPORT ----------
  app.get('/reports/seized-items', requireAuth(), (req, res) => {
    const u = req.session.user;
    const scope = scopeForUser(u);
    const w = incidentWhere(scope);
    const { from, to } = req.query;
    let sql = `SELECT ci.item_name, ci.unit, ci.category,
        SUM(ci.quantity) qty, COUNT(DISTINCT ci.incident_id) incidents
      FROM confiscated_items ci
      JOIN apprehension_incidents i ON i.id = ci.incident_id
      WHERE ${w.sql}`;
    const params = [...w.params];
    if (from) { sql += ' AND i.date_of_apprehension >= ?'; params.push(from); }
    if (to)   { sql += ' AND i.date_of_apprehension <= ?'; params.push(to); }
    sql += ' GROUP BY ci.item_name, ci.unit, ci.category ORDER BY ci.item_name';
    const rows = all(sql, params);
    const incidentsTotal = get(
      `SELECT COUNT(*) c FROM apprehension_incidents i WHERE ${w.sql}`, w.params).c;

    res.render('reports-seized-items', {
      user: u, labelRole, rows, incidentsTotal, from: from || '', to: to || ''
    });
  });
  // ============ END APPREHENSION MODULE ============

  // ---------- START LISTENING ----------
  app.listen(PORT, () => {
    console.log(`\n✅ HMIS (sql.js) running at http://localhost:${PORT}\n`);
    console.log('Demo accounts (all still work):');
    console.log('  admin          / admin123      (Administrator)');
    console.log('  district       / district123   (District Official)');
    console.log('  dea            / dea123        (DEA)');
    console.log('  daso-district  / daso123       (District DASO)');
    console.log('  daso-sector    / daso123       (Sector DASO)');
    console.log('  cell           / cell123       (Cell Commander – Kagasa)');
    console.log('  es             / es123         (Executive Secretary)\n');
  });
}

start().catch(e => { console.error(e); process.exit(1); });
