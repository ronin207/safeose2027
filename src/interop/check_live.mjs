// Runs the independent Node checker (src/conformance/independent-node/check.mjs,
// unchanged) on messages captured from a live run.
//   node src/interop/check_live.mjs LIVE_VECTORS.json SCHEMAS.json
import {readFileSync} from 'node:fs';
import {resolve, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const checkerPath = resolve(here, '../conformance/independent-node/check.mjs');
const {checker} = await import(checkerPath);
const live = JSON.parse(readFileSync(process.argv[2]));
const run = checker(JSON.parse(readFileSync(process.argv[3])).schemas);
const rows = live.vectors.map(v => {
  const context = {...live, login_server_keys: v.login_server_keys};
  const actual = run('messages', v, context);
  return {id: v.id, expect: v.expect, actual, match: actual === v.expect};
});
console.log(JSON.stringify({
  checker_sha256: createHash('sha256').update(readFileSync(checkerPath)).digest('hex'),
  node: process.version, total: rows.length, matched: rows.filter(r => r.match).length, rows}, null, 1));
process.exitCode = rows.every(r => r.match) ? 0 : 1;
