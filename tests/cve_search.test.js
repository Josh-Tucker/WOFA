const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

test('backspacing through a CVE keeps the rendered page bounded', () => {
  const html = fs.readFileSync(`${__dirname}/../templates/cve_search.html`, 'utf8');
  const source = html.split('<script>')[1].split('</script>')[0];
  let search;
  vm.runInNewContext(source, {
    document: { addEventListener: (_, init) => init() },
    Alpine: { data: (_, create) => { search = create(); } },
    URLSearchParams, location: { search: '' }, history: { replaceState() {} },
    clearTimeout,
  });
  for (let i = 21000; i < 21500; i++) search.index['CVE-2025-' + i] = {};
  const collection = html.match(/x-for="cve in (\w+)"/)[1];
  for (let q = 'CVE-2025-21333'; q; q = q.slice(0, -1)) {
    search.query = q;
    search.search();
    assert.equal(search[collection].length, Math.min(25, search.results.length));
  }
  assert.equal(search.results.length, 500);
  search.page++;
  assert.equal(search[collection][0].id, 'CVE-2025-21025');
  search.query = '21333';
  search.search();
  assert.equal(search[collection][0].id, 'CVE-2025-21333');
});
