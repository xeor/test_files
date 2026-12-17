#!/usr/bin/env node
import { readFileSync } from 'node:fs';

const path = process.argv[2] ?? 'data/countryinfo.json';
const data = JSON.parse(readFileSync(path, 'utf8'));

const rows = Object.entries(data).sort(([, a], [, b]) => b.population - a.population);
for (const [name, info] of rows) {
  console.log(`${name.padEnd(10)} ${String(info.population).padStart(12)}  ${info.languages.join(', ')}`);
}
const total = rows.reduce((sum, [, info]) => sum + info.population, 0);
console.log(`${'total'.padEnd(10)} ${String(total).padStart(12)}`);
