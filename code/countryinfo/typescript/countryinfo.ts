// node --experimental-strip-types countryinfo.ts, or deno/bun
import { readFileSync } from 'node:fs';

interface Country {
  population: number;
  data_age: string;
  languages: string[];
}

const path: string = process.argv[2] ?? 'data/countryinfo.json';
const data: Record<string, Country> = JSON.parse(readFileSync(path, 'utf8'));

const rows: [string, Country][] = Object.entries(data).sort(([, a], [, b]) => b.population - a.population);
for (const [name, info] of rows) {
  console.log(`${name.padEnd(10)} ${String(info.population).padStart(12)}  ${info.languages.join(', ')}`);
}
const total: number = rows.reduce((sum, [, info]) => sum + info.population, 0);
console.log(`${'total'.padEnd(10)} ${String(total).padStart(12)}`);
