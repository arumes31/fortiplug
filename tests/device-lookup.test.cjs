'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const script = fs.readFileSync(path.join(__dirname, '../src/features/device-lookup.js'), 'utf8');

function setup(responses, { vendorData = '', active = true } = {}) {
  const el = (tag, properties = {}, children = []) => ({
    tag, children, style: {}, value: '',
    replaceChildren(...nodes) { this.children = nodes; },
    setAttribute() {},
    focus() {},
    ...properties,
  });
  let overlay;
  const root = { querySelector: () => null, appendChild: (node) => { overlay = node; } };
  const reads = [];
  const downloads = [];
  const exports = [];
  let feature;
  const FP = {
    active, root: () => root, el, toast() {},
    register: (value) => { feature = value; },
    download: (filename, text, type) => { exports.push({ filename, text, type }); },
    getVdom: () => 'office',
    requestJson: async (url, options) => {
      const path = url.replace('/api/v2/monitor/', '');
      reads.push(path);
      assert.equal(options.vdom, 'office');
      assert.equal(options.method, undefined);
      assert.equal(options.body, undefined);
      const result = responses[path] ?? [];
      if (result instanceof Error) throw result;
      if (typeof result === 'function') return result(options.params);
      return { status: 'success', results: result };
    },
  };
  vm.runInNewContext(script, {
    window: { FortiPlug: FP }, AbortSignal,
    fetch: async (url, options) => {
      downloads.push({ url, options });
      return { ok: !!vendorData, text: async () => vendorData };
    },
  });
  function nodes(node = overlay) {
    return node ? [node, ...node.children.flatMap((child) => nodes(child))] : [];
  }
  const get = (tag) => nodes().find((node) => node.tag === tag);
  return {
    feature, reads, downloads, exports, get, nodes,
    rows: () => (get('tbody')?.children || []).map((row) => row.children.map((cell) => cell.textContent).join(' | ')),
  };
}

test('joins ARP, active devices and FortiSwitch ports by normalized MAC while retaining empty link-up ports', async () => {
  const ui = setup({
    'network/arp': [
      { ip_address: '192.0.2.24', mac_address: '00-00-5E-00-53-01', interface: 'office-vlan' },
      { ip: '192.0.2.25', mac: '02:aa:bb:00:00:01', interface: 'port3' },
      { ip: '192.0.2.26', mac: '00:00:00:00:00:00', interface: 'wan1' },
    ],
    'user/device/query': [
      { hostname: 'Printer', mac: '0000.5e00.5301', ipv4_address: '192.0.2.24', is_online: true },
      { hostname: 'Offline', mac: '00:00:5e:00:53:02', is_online: false },
    ],
    'switch-controller/detected-device': [{ switch_id: 'SW01', port_name: 'port8', mac: '00:00:5e:00:53:01' }],
    'switch-controller/managed-switch': (params) => {
      assert.equal(params.port_stats, true);
      return { status: 'success', results: [{
        serial: 'SW01', name: 'Office switch', ports: [
          { interface: 'port8', status: 'up' }, { interface: 'port9', status: 'up' }, { interface: 'port10', status: 'down' },
        ],
      }] };
    },
    'system/interface/select': {
      port3: { id: 'port3', link: true }, wan1: { id: 'wan1', link: true }, port4: { id: 'port4', link: false },
    },
  }, { vendorData: '00005E     (base 16)\t\tExample Devices, Inc\r\n' });
  await ui.feature.run();
  assert.equal(ui.rows().length, 4);
  assert.ok(ui.rows().includes('Office switch (SW01) / port8 | office-vlan | Printer | 192.0.2.24 | 00:00:5e:00:53:01 | Example Devices, Inc | ARP, Device inventory, FortiSwitch'));
  assert.ok(ui.rows().some((row) => row.includes('port9') && row.endsWith('Link up')));
  assert.ok(ui.rows().some((row) => row.includes('wan1') && row.endsWith('Link up')));
  assert.ok(ui.rows().some((row) => row.includes('port3') && row.includes('Locally administered')));
  assert.doesNotMatch(ui.rows().join('\n'), /Offline|port4|port10|192\.0\.2\.26/);
  assert.equal(ui.downloads.length, 1);
  assert.equal(ui.downloads[0].url, 'https://standards-oui.ieee.org/oui/oui.txt');
  assert.equal(ui.downloads[0].options.credentials, 'omit');
  assert.equal(ui.downloads[0].options.referrerPolicy, 'no-referrer');
  assert.equal(ui.downloads[0].options.body, undefined);
  const input = ui.get('input');
  input.value = '00-00-5e-00-53-01 Example Devices';
  input.oninput();
  assert.equal(ui.rows().length, 1);
});

test('shows partial data when ARP is unavailable and continues paginating device inventory', async () => {
  const ui = setup({
    'network/arp': new Error('Forbidden'),
    'user/device/query': ({ start }) => ({
      status: 'success', start: start || 0, total: 2,
      results: [{ hostname: start ? 'Second' : 'First', mac: start ? '00:00:5e:00:53:03' : '00:00:5e:00:53:01',
        hardware_vendor: 'Vendor from FortiGate', detected_interface: 'lan', is_online: true }],
    }),
  });
  await ui.feature.run();
  assert.equal(ui.rows().length, 2);
  assert.match(ui.rows().join('\n'), /Second.*Vendor from FortiGate/);
  assert.equal(ui.reads.filter((name) => name === 'user/device/query').length, 2);
  assert.ok(ui.nodes().some((node) => node.textContent === 'ARP could not be read completely.'));
  assert.equal(ui.downloads.length, 0);
});

test('falls back to the older inventory endpoint and keeps rows available if IEEE is unreachable', async () => {
  const ui = setup({
    'user/device/query': new Error('Not available'),
    'user/detected-device': [{ mac: '00:00:5e:00:53:01', hostname: 'Printer', detected_interface: 'lan' }],
  });
  await ui.feature.run();
  assert.ok(ui.reads.includes('user/detected-device'));
  assert.match(ui.rows().join('\n'), /Printer/);
  assert.ok(ui.nodes().some((node) => node.textContent?.startsWith('IEEE vendor data unavailable')));
});

test('downloads the visible device rows as CSV with escaped fields and formula-like text', async () => {
  const ui = setup({
    'user/device/query': [
      { mac: '00:00:5e:00:53:01', hostname: '=SUM(1,2)', hardware_vendor: 'Démø "Network", Inc.' },
      { mac: '00:00:5e:00:53:03', hostname: 'Printer', hardware_vendor: 'Example' },
    ],
  });
  await ui.feature.run();
  const download = ui.nodes().find((node) => node.tag === 'button' && node.textContent === 'Download CSV');
  const input = ui.get('input');
  input.value = 'Démø';
  input.oninput();
  download.onclick();
  assert.deepEqual(ui.exports, [{
    filename: 'fortiplug-connected-devices.csv',
    type: 'text/csv;charset=utf-8',
    text: '\uFEFF"Port","FortiGate interface","Device","IP addresses","MAC address","Vendor","Seen via"\r\n' +
      `"","","'=SUM(1,2)","","00:00:5e:00:53:01","Démø ""Network"", Inc.","Device inventory"\r\n`,
  }]);

  input.value = 'no match';
  input.oninput();
  assert.equal(download.disabled, true);
  download.onclick();
  assert.equal(ui.exports.length, 1);
});
