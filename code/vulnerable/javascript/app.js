// Deliberately vulnerable. Test data for SAST tools, do not deploy.
const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const mysql = require('mysql');

const app = express();
app.use(express.json());
const db = mysql.createConnection({ host: 'db', user: 'root', password: 'root-password-not-real' }); // hardcoded password
const GITHUB_TOKEN = 'ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE0000'; // fake token

app.get('/user', (req, res) => {
  db.query(`SELECT * FROM users WHERE id = ${req.query.id}`, (err, rows) => res.json(rows)); // SQL injection
});

app.get('/ping', (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, stdout) => res.send(stdout)); // command injection
});

app.get('/file', (req, res) => {
  res.send(fs.readFileSync(path.join('/srv/files', req.query.name))); // path traversal
});

app.get('/eval', (req, res) => res.send(String(eval(req.query.expr)))); // code injection

app.get('/hello', (req, res) => res.send(`<h1>Hello ${req.query.name}</h1>`)); // reflected XSS

app.get('/redirect', (req, res) => res.redirect(req.query.url)); // open redirect

function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object') target[key] = merge(target[key] || {}, source[key]);
    else target[key] = source[key];
  }
  return target;
}
app.post('/settings', (req, res) => res.json(merge({}, req.body))); // prototype pollution

app.get('/regex', (req, res) => res.send(/^(a+)+$/.test(req.query.input))); // ReDoS

app.listen(3000);
