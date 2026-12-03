'use strict';

(() => {
  const FP = window.FortiPlug;
  const names = (refs = []) => (Array.isArray(refs) ? refs : [refs])
    .map((ref) => typeof ref === 'string' ? ref : ref?.name ?? ref?.['interface-name'] ?? ref?.q_origin_key)
    .filter((name) => typeof name === 'string' && name);
  const interfaceNames = (refs) => names((Array.isArray(refs) ? refs : [refs])
    .map((ref) => ref?.['interface-name'] || ref?.q_origin_key || ref));
  const enabled = (entry) => entry.status !== 'disable';
  const covers = (refs, name) => refs.includes('any') || refs.includes(name);
  const overlaps = (refs, name) => name === 'any' ? refs.length > 0 : covers(refs, name);
  const includesBuiltin = (refs, name) => refs.some((ref) => ref.toLowerCase() === name);
  function resolveIpBlocklist(inventory) {
    const preferred = 'eworx-IP-Blocklist';
    if (inventory.has(preferred)) return { name: preferred };
    const matches = [...inventory].filter((name) => !/[\x00-\x1f\x7f]/.test(name) && /(?:^|-)IP-Blocklist$/i.test(name));
    if (matches.length === 1) return { name: matches[0] };
    return { name: null, issue: matches.length ? 'Multiple IP-Blocklist objects match; review the blocklist manually.' : 'IP-Blocklist' };
  }
  const isDefaultRoute = (prefix) => /^(0\.0\.0\.0(?:\/0|\/0\.0\.0\.0| 0\.0\.0\.0))$/.test(prefix);
  const excludedInterfaces = ['LB-EXADM', 'SYSLOG-IF', 'LB-SSLVPN-DNS', 'LB-DNS'];
  const wirelessVapRequest = ['wirelessVaps', 'cmdb/wireless-controller/vap', false, {
    format: 'name|local-bridging|mesh-backhaul',
  }];
  const policyInterfaceExclusions = (wirelessVaps) => [
    ...excludedInterfaces,
    ...names(wirelessVaps.filter((vap) => vap['local-bridging'] === 'enable' || vap['mesh-backhaul'] === 'enable')),
  ];

  function wanInterfaces({ interfaces, zones, sdwan, staticRoutes, activeRoutes }, { externalOnly = false } = {}) {
    const policyInterface = new Map();
    const systemZones = new Set();
    const wan = new Set(interfaces.filter((intf) => intf.role === 'wan').map((intf) => intf.name));
    const devices = new Map(interfaces.map((intf) => [intf.name, intf]));
    for (const zone of zones) {
      const [zoneName] = names(zone);
      if (!zoneName) continue;
      systemZones.add(zoneName);
      for (const member of interfaceNames(zone.interface)) policyInterface.set(member, zoneName);
    }
    if (sdwan?.status === 'enable') {
      for (const member of sdwan.members || []) {
        const [intf] = interfaceNames(member.interface);
        if (!intf) continue;
        const zone = policyInterface.get(intf) || interfaceNames(member.zone)[0] || 'virtual-wan-link';
        policyInterface.set(intf, zone);
        const device = devices.get(intf);
        const uplink = device?.role === 'wan' || (!['lan', 'dmz'].includes(device?.role) &&
          (['physical', 'aggregate', 'vlan', 'pppoe'].includes(device?.type) ||
            (zone === 'virtual-wan-link' && !device?.type)));
        if (enabled(member) && (!externalOnly || uplink)) wan.add(zone);
      }
    }
    for (const route of staticRoutes.filter(enabled)) {
      if (route.blackhole === 'enable' || names(route.dstaddr).length || route['internet-service'] === 'enable' ||
        names(route['internet-service-name']).length || !isDefaultRoute(route.dst ?? '0.0.0.0 0.0.0.0')) continue;
      for (const intf of [...interfaceNames(route.device), ...interfaceNames(route['sdwan-zone'])]) wan.add(intf);
    }
    for (const route of activeRoutes) {
      if (!isDefaultRoute(route.ip_mask ?? route.dst)) continue;
      for (const intf of interfaceNames(route.interface)) wan.add(intf);
    }
    const normalize = (intf) => policyInterface.get(intf) || intf;
    const policyInterfaces = (refs) => [...new Set(interfaceNames(refs).map(normalize))];
    // Routing data can expose runtime PPPoE devices such as ppp2. Policies
    // reference the configured interface or its zone, not the session device.
    const targets = [...new Set([...wan].map(normalize))].filter((name) => name &&
      (!/^ppp\d+$/i.test(name) || devices.has(name) || systemZones.has(name))).sort();
    return { wan: targets, wanZoneNames: targets.filter((intf) => systemZones.has(intf)), normalize, policyInterfaces };
  }

  const quote = (value) => '"' + String(value).replace(/[\\"]/g, '\\$&') + '"';
  const cliList = (values) => values.map(quote).join(' ');

  async function readTable(path, vdom, singleton = false, params = {}) {
    const results = [];
    let start = 0;
    while (true) {
      const response = await FP.requestJson('/api/v2/' + path, { vdom, params: start ? { ...params, start } : params });
      const data = response.results;
      if (response.status !== 'success' || (singleton ? !data || typeof data !== 'object' : !Array.isArray(data))) {
        throw new Error('Unexpected response from ' + path);
      }
      if (singleton) return { data: Array.isArray(data) ? data[0] || {} : data };
      results.push(...data);
      if (!response.limit_reached && !(Number(response.matched_count) > results.length)) {
        return { data: results, version: response.version };
      }
      const next = Number(response.next_idx);
      if (!data.length || !Number.isSafeInteger(next) || next <= start) {
        throw new Error('Incomplete response from ' + path);
      }
      start = next;
    }
  }

  async function readConfiguration(requests, vdom) {
    const responses = await Promise.allSettled(requests.map(([, path, singleton, params]) =>
      readTable(path, vdom, singleton, params)));
    const data = {};
    const failures = new Map();
    for (const [index, [key, path]] of requests.entries()) {
      const response = responses[index];
      data[key] = response.status === 'fulfilled' ? response.value.data : [];
      if (key === 'policies' && response.status === 'fulfilled') data.policyVersion = response.value.version;
      if (response.status === 'rejected') failures.set(key, path);
    }
    return { data, failures };
  }

  FP.policyAudit = { names, interfaceNames, enabled, covers, overlaps, includesBuiltin, wanInterfaces,
    wirelessVapRequest, policyInterfaceExclusions, quote, cliList, readConfiguration, resolveIpBlocklist };
})();
