const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const fs = require('fs');

const app = express();
const DB = 'users.json'; // fine for learning; use a real database later

const loadUsers = () => fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB)) : [];
const saveUsers = users => fs.writeFileSync(DB, JSON.stringify(users, null, 2));

app.use(express.json());
app.use(express.static('public'));
app.use(session({
  // Set SESSION_SECRET when you put this online
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', maxAge: 60 * 60 * 1000 }
}));

function logIn(req, res, username) {
  // A new session ID on login blocks "session fixation" attacks
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Could not log in' });
    req.session.username = username;
    res.json({ username });
  });
}

app.post('/register', async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' ||
      !username.trim() || password.length < 8) {
    return res.status(400).json({ error: 'Enter a username and a password of 8+ characters' });
  }
  const name = username.trim();
  const hash = await bcrypt.hash(password, 12); // never store plain passwords
  const users = loadUsers();
  if (users.some(u => u.username === name)) {
    return res.status(409).json({ error: 'That username is taken' });
  }
  users.push({ username: name, hash });
  saveUsers(users);
  logIn(req, res, name);
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body || {};
  const user = loadUsers().find(u => u.username === String(username).trim());
  if (!user || !(await bcrypt.compare(String(password), user.hash))) {
    return res.status(401).json({ error: 'Wrong username or password' });
  }
  logIn(req, res, user.username);
});

// A protected route: only works when logged in
app.get('/me', (req, res) => {
  if (!req.session.username) return res.status(401).json({ error: 'Not logged in' });
  res.json({ username: req.session.username });
});

app.post('/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.listen(3000, () => console.log('Open http://localhost:3000'));
