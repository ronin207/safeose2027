import {test} from 'node:test';
import assert from 'node:assert/strict';
import {canonical, checker} from './check.mjs';
import {readFileSync} from 'node:fs';

test('canonical serialization uses ECMAScript numbers and UTF-16 key order', () => {
  assert.equal(canonical({z:-0,a:[1e30,1e-7,0.000001,333333333.33333329]}),
    '{"a":[1e+30,1e-7,0.000001,333333333.3333333],"z":0}');
  assert.equal(canonical({'2':0,'10':1,'\uE000':2,'😀':3}), '{"10":1,"2":0,"😀":3,"\uE000":2}');
  assert.throws(()=>canonical('\uD800'));
  assert.throws(()=>canonical(Infinity));
});
test('expected answers cannot affect the verifier', () => {
  const schemas = JSON.parse(readFileSync(new URL('../v1/schemas.json', import.meta.url))).schemas;
  const run = checker(schemas);
  const v = JSON.parse(readFileSync(new URL('../v1/objects.json', import.meta.url))).vectors[0];
  assert.equal(run('objects', {...v,expect:'malformed'}), 'valid');
  assert.equal(run('objects', {...v,object:{...v.object,v:true}}), 'malformed');
  assert.equal(run('objects', {...v,public_key:v.public_key+'='}), 'malformed');
  assert.equal(run('messages', v), 'malformed');
});

test('message verification is independent of labels and rejects alias collisions', () => {
  const schemas = JSON.parse(readFileSync(new URL('../v1/schemas.json', import.meta.url))).schemas;
  const run = checker(schemas);
  const context = JSON.parse(readFileSync(new URL('../v1/messages.json', import.meta.url)));
  const honest = context.vectors[0];
  assert.equal(run('messages', {...honest,expect:'broken_link'}, context), 'accepted');
  const duplicate = structuredClone(honest);
  duplicate.message.Format = duplicate.message.format;
  assert.equal(run('messages', duplicate, context), 'malformed');
  const unknown = structuredClone(honest);
  unknown.message.extra = true;
  assert.equal(run('messages', unknown, context), 'malformed');
});
