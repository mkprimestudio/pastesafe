'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { scan, restore } = require('../logic.js');

test('removes an email and keeps the placeholder stable', () => {
  const { output, findings } = scan('from bob@example.com and again bob@example.com');
  assert.match(output, /<EMAIL_1> and again <EMAIL_1>/);
  assert.strictEqual(findings[0].count, 1);
  assert.ok(!output.includes('bob@example.com'));
});

test('two different emails get different placeholders', () => {
  assert.match(scan('a@x.com then b@y.com').output, /<EMAIL_1> then <EMAIL_2>/);
});

const STRIPE = 'sk' + '_live_' + 'abcdefghij1234567890';
const GH = 'ghp' + '_' + 'abcdefghijklmnopqrstuvwxyz0123456789';

test('catches provider tokens and JWTs', () => {
  const { output, findings } = scan('key ' + STRIPE + ' and ' + GH);
  assert.ok(!output.includes(STRIPE));
  assert.ok(!output.includes(GH));
  assert.strictEqual(findings[0].count, 2);
  assert.match(scan('auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U done').output, /<JWT_1>/);
});

test('catches bearer values and url passwords', () => {
  assert.match(scan('Authorization: Bearer abcdef1234567890abcdef').output, /Bearer <BEARER_1>/);
  const url = scan('connect postgres://admin:hunter2pass@db.internal:5432/app');
  assert.match(url.output, /<URL-CREDENTIALS_1>/);
  assert.ok(!url.output.includes('hunter2pass'));
});

test('only scrubs card numbers that pass the Luhn check', () => {
  assert.match(scan('card 4242 4242 4242 4242 exp 12/30').output, /card <CARD_1> exp/);
  assert.ok(scan('order 1234 5678 9012 3456 shipped').output.includes('1234 5678 9012 3456'));
});

test('long hex strings go, short ones stay', () => {
  const { output } = scan('commit 9f8e7d6c and session deadbeefdeadbeefdeadbeefdeadbeef');
  assert.ok(output.includes('9f8e7d6c'));
  assert.match(output, /session <HEX_1>/);
});

test('private key blocks are removed whole', () => {
  const { output } = scan('before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\nafter');
  assert.match(output, /before\n<PRIVATE-KEY_1>\nafter/);
});

test('overlapping matches do not double scrub', () => {
  const { output } = scan('Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U');
  assert.strictEqual((output.match(/<[A-Z-]+_\d+>/g) || []).length, 1);
});

test('disabled types are left alone', () => {
  const { output } = scan('bob@example.com from 10.0.0.7', { types: ['ipv4'] });
  assert.ok(output.includes('bob@example.com'));
  assert.match(output, /from <IPV4_1>/);
});

test('restore puts the original values back', () => {
  const text = 'mail bob@example.com from 10.0.0.7 with ' + STRIPE;
  const result = scan(text);
  assert.ok(!result.clean);
  assert.strictEqual(restore(result.output, result.map), text);
});

test('clean text reports clean', () => {
  const result = scan('2027-01-01 INFO server started in 412ms');
  assert.strictEqual(result.clean, true);
  assert.strictEqual(result.output, '2027-01-01 INFO server started in 412ms');
});
