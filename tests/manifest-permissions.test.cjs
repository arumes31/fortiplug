'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const manifest = require('../manifest.json');

test('permission changes require review against the documented Firefox access', () => {
  assert.deepEqual([...manifest.permissions].sort(), ['<all_urls>', 'clipboardWrite', 'storage']);
  for (const field of ['optional_permissions', 'host_permissions', 'optional_host_permissions']) {
    assert.deepEqual(manifest[field] ?? [], [], field);
  }
});
