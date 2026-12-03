'use strict';

(() => {
  const FP = window.FortiPlug;
  const formula = /^[\t\r\n]|^\s*[=+\-@＝＋－＠]/u;

  function toCsv(headers, records) {
    const cell = (value) => {
      let text = String(value ?? '');
      // Escape literal leading apostrophes as well so spreadsheet protection is reversible.
      if (text.startsWith("'") || formula.test(text)) text = "'" + text;
      return '"' + text.replaceAll('"', '""') + '"';
    };
    const lines = [headers, ...records.map((record) => headers.map((header) => record[header]))];
    return '\uFEFF' + lines.map((row) => row.map(cell).join(',')).join('\r\n') + '\r\n';
  }

  function readCsv(text, required) {
    // Parse a whole quoted field, including embedded line breaks, before consuming its delimiter.
    const field = /(?:"((?:[^"]|"")*)"|([^",\r\n]*))(,|\r\n|\n|\r|$)/gy;
    text = text.replace(/^\uFEFF/, '');
    const rows = [];
    let row = [];
    let pos = 0;
    while (pos < text.length) {
      const match = field.exec(text);
      if (!match) throw new Error(`Invalid CSV quoting in row ${rows.length + 1}.`);
      let value = match[1] === undefined ? match[2] : match[1].replaceAll('""', '"');
      if (value.startsWith("'") && (value[1] === "'" || formula.test(value.slice(1)))) value = value.slice(1);
      row.push(value);
      pos = field.lastIndex;
      if (match[3] === ',') {
        if (pos === text.length) { row.push(''); rows.push(row); }
      } else {
        if (row.length > 1 || row[0] !== '') rows.push(row);
        row = [];
      }
    }
    const headers = rows.shift() || [];
    if (new Set(headers).size !== headers.length || required.some((key) => !headers.includes(key))) {
      throw new Error('Missing or duplicate CSV columns. Start with Export visible policies.');
    }
    return rows.map((cells, index) => {
      if (cells.length !== headers.length) throw new Error(`CSV row ${index + 2} has the wrong number of columns.`);
      return Object.fromEntries(headers.map((key, i) => [key, cells[i]]));
    });
  }

  function savedDescription(name, routes, sourceNames) {
    const clean = name.replace(/\(Copy of(?:\s+[^()]*)?\)/gi, '').trim();
    const known = FP.policyNames.extractPurpose(clean, routes);
    if (routes.some((route) => clean === route || clean.startsWith(route + '_') || clean.startsWith(route + ' ('))) return known;
    if (/^\S+-\S+\s+\([^)]+\)$/.test(clean) && known) return known;
    // Strip a source prefix only when the old name explicitly uses the "LANtoTarget" convention.
    for (const source of sourceNames) {
      if (source && clean.toLowerCase().startsWith(source.toLowerCase() + 'to')) {
        const rest = clean.slice(source.length + 2);
        if (/^[A-Z0-9]/.test(rest)) return rest;
      }
    }
    // LANtoHotspotManager is also common when FortiOS calls the source "_default".
    const lanTarget = /^LANto([A-Z0-9].*)$/.exec(clean);
    return lanTarget ? lanTarget[1] : clean;
  }

  FP.renameReview = { toCsv, readCsv, savedDescription };
})();
