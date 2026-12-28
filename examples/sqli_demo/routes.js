// Express-style JS demo: vulnerable SQLi vs safe parameterized query.

function getUserVulnerable(req, res, db) {
  const email = req.query.email;
  const sql = `SELECT * FROM users WHERE email = '${email}'`;
  return db.query(sql);
}

function getUserSafe(req, res, db) {
  const email = req.query.email;
  return db.query("SELECT * FROM users WHERE email = $1", [email]);
}
