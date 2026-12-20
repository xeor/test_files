// node parse.mjs <file.eml>... -> JSON {file: view} on stdout (mailparser's simpleParser)
import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { simpleParser } from 'mailparser';

const views = {};
for (const path of process.argv.slice(2)) {
  try {
    const parsed = await simpleParser(await readFile(path));
    const ct = parsed.headers.get('content-type');
    views[basename(path)] = {
      From: parsed.from ? parsed.from.value.map((a) => `${a.name ? a.name + ' ' : ''}<${a.address}>`) : null,
      Subject: parsed.subject ?? null,
      'Content-Type': ct ? ct.value : null,
      attachments: parsed.attachments.filter((a) => a.filename).map((a) => a.filename),
      'unnamed attachments': parsed.attachments.filter((a) => !a.filename).map((a) => a.contentType),
      text: (parsed.text ?? '').slice(0, 80),
      html: Boolean(parsed.html),
    };
  } catch (error) {
    views[basename(path)] = { error: String(error).slice(0, 200) };
  }
}
process.stdout.write(JSON.stringify(views));
