// node _script/axe.mjs FILE... : axe-core in headless Chromium, prints {file: {violations, incomplete}} as JSON.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

// ES modules ignore NODE_PATH: resolve from the install directory (/opt/node in the container).
const require = createRequire(resolve(process.env.NODE_PATH, '..', 'package.json'));
const puppeteer = require('puppeteer-core');
const axeSource = readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
const tags = ['wcag2a', 'wcag2aa', 'wcag2aaa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice', 'experimental'];
const browser = await puppeteer.launch({ executablePath: '/usr/bin/chromium', args: ['--no-sandbox', '--headless=new'] });
const results = {};
for (const file of process.argv.slice(2)) {
  const page = await browser.newPage();
  await page.goto(`file://${resolve(file)}`, { waitUntil: 'load' });
  await page.addScriptTag({ content: axeSource });
  results[file] = await page.evaluate(async (runTags) => {
    const outcome = await window.axe.run(document, { runOnly: { type: 'tag', values: runTags }, resultTypes: ['violations', 'incomplete'] });
    const summary = (items) => items.map((item) => ({ id: item.id, impact: item.impact, nodes: item.nodes.length }));
    return { violations: summary(outcome.violations), incomplete: summary(outcome.incomplete), axe: outcome.testEngine.version };
  }, tags);
  await page.close();
}
await browser.close();
console.log(JSON.stringify(results));
