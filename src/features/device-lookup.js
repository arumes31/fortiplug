'use strict';

(() => {
  const FP = window.FortiPlug;
  const OUI_URL = 'https://standards-oui.ieee.org/oui/oui.txt';
  const sources = [
    ['ARP', 'network/arp'],
    ['Device inventory', 'user/device/query'],
    ['FortiSwitch devices', 'switch-controller/detected-device'],
    ['FortiGate interfaces', 'system/interface/select'],
    ['FortiSwitch ports', 'switch-controller/managed-switch', { port_stats: true }],
  ];
  const columns = ['Port', 'FortiGate interface', 'Device', 'IP addresses', 'MAC address', 'Vendor', 'Seen via'];
  const field = (...values) => values.find((value) => typeof value === 'string' && value.trim())?.trim() || '';
  const interfaceName = (row) => field(row.interface, row.interface_name, row.ifname, row.intf, row.dev);
  const byName = (a, b) => a.localeCompare(b, undefined, { numeric: true });

  function toCsv(rows) {
    const cell = (value = '') => {
      // Device names and other observed values can be controlled by network clients.
      const literal = /^[\t\r\n]|^\s*[=+\-@＝＋－＠]/u.test(value) ? "'" + value : value;
      return '"' + literal.replace(/"/g, '""') + '"';
    };
    return '\uFEFF' + [columns, ...rows].map((row) => row.map(cell).join(',')).join('\r\n') + '\r\n';
  }

  function macAddress(value) {
    const hex = value.replace(/[:.\-]/g, '').toLowerCase();
    if (!/^[\da-f]{12}$/.test(hex) || hex === '000000000000' || (parseInt(hex.slice(0, 2), 16) & 1)) return '';
    return hex.match(/../g).join(':');
  }

  // Monitor endpoints may return an array or, for interface status, a map keyed by interface.
  async function readMonitor(path, vdom, params = {}) {
    const items = [];
    let start = 0;
    let previousPage;
    try {
      while (true) {
        const reply = await FP.requestJson('/api/v2/monitor/' + path, { vdom, params: start ? { ...params, start } : params });
        const data = reply.results;
        if (reply.status !== 'success' || !data || typeof data !== 'object') throw new Error('Unexpected response');
        const page = Array.isArray(data) ? data : Object.values(data);
        if (page.some((entry) => !entry || typeof entry !== 'object' || Array.isArray(entry))) throw new Error('Unexpected rows');
        const signature = JSON.stringify(page);
        if (signature === previousPage) throw new Error('Repeated page');
        previousPage = signature;
        if (path === 'system/interface/select' && !Array.isArray(data)) {
          for (const [name, entry] of Object.entries(data)) items.push({ ...entry, name: field(entry.name, entry.id, name) });
        } else {
          for (const entry of page) items.push(entry);
        }
        if (!reply.limit_reached && !(Number(reply.total ?? reply.matched_count) > items.length)) return { items };
        const next = Number(reply.next_idx ?? start + page.length);
        if (!page.length || !Number.isSafeInteger(next) || next <= start) throw new Error('Incomplete response');
        start = next;
      }
    } catch {
      return { items, incomplete: true };
    }
  }

  function buildRows([arp, inventory, switchDevices, interfaces, switches]) {
    const devices = new Map();
    const ports = new Map();
    const populatedPorts = new Set();
    const switchNames = new Map(switches.map((entry) => [field(entry.serial, entry.switch_id), field(entry.name)]));
    const portLabel = (id, port) => {
      const name = switchNames.get(id);
      return name && name !== id ? `${name} (${id}) / ${port}` : `${id} / ${port}`;
    };

    function observe(entries, source) {
      for (const entry of entries) {
        const mac = macAddress(field(entry.mac, entry.mac_address, entry['mac-address']));
        if (!mac) continue;
        if (!devices.has(mac)) {
          devices.set(mac, {
            mac, port: new Set(), intf: new Set(), hostname: '', hardware: '', vendor: '', ip: new Set(), via: new Set(),
          });
        }
        const row = devices.get(mac);
        if (source === 'Device inventory') {
          row.hostname = field(row.hostname, entry.hostname, entry.host_name);
          row.hardware = field(row.hardware, entry.hardware_type, entry.hardware_family);
          row.vendor = field(row.vendor, entry.hardware_vendor);
          if (entry.is_online === false || entry.is_online === 'false') continue;
        }
        const intf = field(entry.detected_interface, interfaceName(entry));
        if (intf) row.intf.add(intf);
        for (const name of Array.isArray(entry.online_interfaces) ? entry.online_interfaces : []) {
          if (field(name)) row.intf.add(field(name));
        }
        for (const ip of [field(entry.ipv4_address, entry.ip_address, entry.ip), field(entry.ipv6_address)]) {
          if (ip && ip !== '0.0.0.0' && ip !== '::') row.ip.add(ip);
        }
        const id = field(entry.switch_id);
        const port = field(entry.port_name, entry['port-name']);
        if (id && port) {
          const label = portLabel(id, port);
          row.port.add(label);
          populatedPorts.add(label);
        }
        row.via.add(source);
      }
    }

    observe(arp, 'ARP');
    observe(inventory, 'Device inventory');
    observe(switchDevices, 'FortiSwitch');

    for (const entry of interfaces) {
      const name = field(entry.name, entry.id);
      if (name && (entry.link === true || entry.link === 'up')) ports.set(name, entry);
    }
    const switchLinkRows = [];
    for (const entry of switches) {
      const id = field(entry.serial, entry.switch_id);
      if (!id || !Array.isArray(entry.ports)) continue;
      for (const port of entry.ports) {
        const name = field(port.interface, port.port_name, port['port-name']);
        const label = portLabel(id, name);
        if (name && (port.status === 'up' || port['link-status'] === 'up') && !populatedPorts.has(label)) {
          switchLinkRows.push({ port: label, intf: field(port.vlan), via: 'Link up' });
        }
      }
    }
    const join = (set) => [...set].sort(byName).join(', ');
    const directPorts = new Set();
    const deviceRows = [...devices.values()].filter((row) => row.via.size).map((row) => {
      const local = (parseInt(row.mac.slice(0, 2), 16) & 2) !== 0;
      if (!row.port.size) {
        for (const name of row.intf) {
          if (!ports.has(name)) continue;
          row.port.add(name);
          directPorts.add(name);
        }
      }
      return {
        mac: row.mac, port: join(row.port), intf: join(row.intf), ip: join(row.ip), via: join(row.via),
        device: field(row.hostname, row.hardware), vendor: row.vendor || (local ? 'Locally administered' : ''),
      };
    });
    const firewallLinkRows = [...ports].filter(([name]) => !directPorts.has(name)).map(([name, port]) => ({
      port: name, intf: name, device: field(port.alias), via: 'Link up',
    }));
    return [...deviceRows, ...firewallLinkRows, ...switchLinkRows]
      .sort((a, b) => byName(a.port || a.intf, b.port || b.intf) || byName(a.device || a.mac || '', b.device || b.mac || ''));
  }

  let vendorRegistry;
  function loadVendors() {
    if (!vendorRegistry) {
      // Fetch the public registry separately from the logged-in FortiGate session.
      vendorRegistry = (async () => {
        const response = await fetch(OUI_URL, {
          credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', signal: AbortSignal.timeout(12000),
        });
        if (!response.ok) throw new Error('IEEE registry unavailable');
        const registry = new Map();
        for (const [, prefix, vendor] of (await response.text()).matchAll(/^([\dA-F]{6})[ \t]+\(base 16\)[ \t]+([^\r\n]+)/gim)) {
          registry.set(prefix.toLowerCase(), vendor.trim());
        }
        if (!registry.size) throw new Error('Unexpected IEEE registry format');
        return registry;
      })().catch((error) => { vendorRegistry = undefined; throw error; });
    }
    return vendorRegistry;
  }

  function showLookup(vdom, rows, failures) {
    const { el } = FP;
    const root = FP.root();
    root.querySelector('.overlay')?.remove();
    const filter = el('input', { type: 'search', placeholder: 'Filter by port, device, IP, MAC, or vendor' });
    filter.setAttribute('aria-label', filter.placeholder);
    filter.style.width = 'min(460px, 100%)';
    const count = el('p', { className: 'muted' });
    count.setAttribute('aria-live', 'polite');
    const vendorStatus = el('p', { className: 'muted', hidden: true });
    vendorStatus.setAttribute('aria-live', 'polite');
    const body = el('tbody');
    const table = el('table', {}, [
      el('thead', {}, [el('tr', {}, columns.map((name) => el('th', { textContent: name, scope: 'col' })))]), body,
    ]);
    const download = el('button', { type: 'button', textContent: 'Download CSV' });
    let visibleRows = [];
    download.onclick = () => {
      if (visibleRows.length) FP.download('fortiplug-connected-devices.csv', toCsv(visibleRows), 'text/csv;charset=utf-8');
    };
    function render() {
      const terms = filter.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
      visibleRows = [];
      for (const row of rows) {
        const values = [row.port, row.intf, row.device, row.ip, row.mac, row.vendor, row.via];
        const searchable = values.join(' ').toLowerCase();
        const compactMac = row.mac?.replace(/:/g, '');
        if (terms.every((term) => searchable.includes(term) ||
            (/^[\da-f][\da-f:.-]*$/.test(term) && compactMac?.includes(term.replace(/[:.-]/g, ''))))) {
          visibleRows.push(values);
        }
      }
      body.replaceChildren(...visibleRows.map((values) =>
        el('tr', {}, values.map((value) => el('td', { textContent: value || '—' })))));
      table.hidden = download.disabled = !visibleRows.length;
      count.textContent = visibleRows.length ? `${visibleRows.length} of ${rows.length} rows` :
        rows.length ? 'No matching ports or devices.' : 'No link-up ports or devices were reported.';
    }
    filter.oninput = render;
    const close = el('button', { type: 'button', textContent: 'Close' });
    const title = el('header', { textContent: 'Connected device lookup · ' + (vdom || 'current VDOM') });
    const dialog = el('div', { className: 'modal wide' }, [
      title,
      el('div', { className: 'body' }, [
        filter, count,
        ...failures.map((name) => el('p', { className: 'muted', textContent: name + ' could not be read completely.' })),
        vendorStatus, table,
      ]),
      el('footer', {}, [download, close]),
    ]);
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    dialog.setAttribute('aria-label', title.textContent);
    const overlay = el('div', { className: 'overlay' }, [dialog]);
    close.onclick = () => overlay.remove();
    overlay.onkeydown = (event) => {
      if (event.key === 'Escape') overlay.remove();
    };
    overlay.onclick = (event) => {
      if (event.target === overlay) overlay.remove();
    };
    root.appendChild(overlay);
    filter.focus();
    render();
    return { render, vendorStatus };
  }

  async function run() {
    if (!FP.active) return;
    const vdom = FP.getVdom();
    FP.toast('Reading connected devices and ports…', '', 0);
    const results = await Promise.all(sources.map(async ([name, path, params]) => {
      const report = await readMonitor(path, vdom, params);
      if (name === 'Device inventory' && report.incomplete && !report.items.length) {
        return readMonitor('user/detected-device', vdom);
      }
      return report;
    }));
    const rows = buildRows(results.map(({ items }) => items));
    const failures = sources.filter((_, index) => results[index].incomplete).map(([name]) => name);
    const { render, vendorStatus } = showLookup(vdom, rows, failures);
    FP.toast('Device lookup ready');
    const unknown = rows.filter(({ mac, vendor }) => mac && !vendor);
    if (!unknown.length) return;
    vendorStatus.hidden = false;
    vendorStatus.textContent = 'Loading IEEE vendor data…';
    try {
      const registry = await loadVendors();
      for (const row of unknown) row.vendor = registry.get(row.mac.replace(/:/g, '').slice(0, 6)) || 'Unknown';
      vendorStatus.textContent = '';
      vendorStatus.hidden = true;
      render();
    } catch {
      vendorStatus.textContent = 'IEEE vendor data unavailable. FortiGate vendor information is shown where available.';
    }
  }

  FP.register({
    id: 'device-lookup',
    label: 'Connected device lookup',
    description: 'Find connected ports, detected devices, ARP entries, and MAC vendors.',
    isAvailable: () => FP.active === true,
    run,
  });
})();
