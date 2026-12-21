// glTF Validator over each argument; prints {path: {errors, warnings, infos, codes}} as JSON.
// External resources load only from the file's own directory; any other URI is refused (shows up as an IO error).
const fs = require('fs');
const path = require('path');
const validator = require('gltf-validator');

async function check(file) {
  const directory = path.dirname(path.resolve(file));
  const report = await validator.validateBytes(new Uint8Array(fs.readFileSync(file)), {
    uri: path.basename(file),
    maxIssues: 0,
    externalResourceFunction: (uri) => {
      const target = path.resolve(directory, decodeURIComponent(uri));
      if (/^[a-z][a-z0-9+.-]*:/i.test(uri) || path.dirname(target) !== directory) {
        return Promise.reject(new Error(`refused: ${uri}`));
      }
      return Promise.resolve(new Uint8Array(fs.readFileSync(target)));
    },
  });
  const issues = report.issues;
  return {
    errors: issues.numErrors,
    warnings: issues.numWarnings,
    infos: issues.numInfos,
    codes: [...new Set(issues.messages.filter((message) => message.severity <= 1).map((message) => message.code))].sort(),
  };
}

(async () => {
  const results = {};
  for (const file of process.argv.slice(2)) {
    results[file] = await check(file);
  }
  console.log(JSON.stringify({ validator: validator.version(), results }, null, 1));
})();
