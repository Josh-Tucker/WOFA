(() => {
  const picker = document.getElementById('picker');
  const { family, version, kind } = picker.elements;
  const rows = Array.from(document.querySelectorAll('#directory [data-path]'));
  const outputs = Array.from(document.querySelectorAll('[data-format]'));
  const base = picker.dataset.base;
  const descriptions = outputs.map(section => section.querySelector('p').textContent);

  function versions() {
    version.replaceChildren(new Option('All versions', ''));
    version.disabled = !family.value;
    for (const { dataset } of rows) {
      if (dataset.version && dataset.family === family.value) {
        version.add(new Option(dataset.version, dataset.path));
      }
    }
  }

  function update() {
    const row = rows.find(item => item.dataset.path === (version.value || family.value));
    const links = row.cells[kind.selectedIndex + 1].querySelectorAll('a');
    for (const id of ['kev', 'oob']) {
      document.getElementById(id + '-note').hidden = kind.value !== id;
    }
    outputs.forEach((section, i) => {
      const link = section.querySelector('.feed-link');
      const button = section.querySelector('button');
      const path = links[i].getAttribute('href');
      link.href = path;
      link.textContent = button.dataset.feedUrl = new URL(path, base).href;
      button.querySelector('span').textContent = 'Copy URL';
      section.querySelector('p').textContent = kind.value
        ? 'All matching releases in the tracked history' : descriptions[i];
    });
  }

  function fromLocation() {
    if (location.hash === '#alerts') {
      const directory = document.getElementById('directory');
      directory.open = true;
      directory.scrollIntoView();
    }
    const params = new URLSearchParams(location.search);
    const selected = rows.find(item => item.dataset.path === params.get('os')) || rows[0];
    family.value = selected.dataset.family || selected.dataset.path;
    versions();
    version.value = selected.dataset.version ? selected.dataset.path : '';
    kind.value = ['#kev', '#oob'].includes(location.hash) ? location.hash.slice(1) : '';
    update();
  }

  picker.addEventListener('change', event => {
    if (event.target === family) versions();
    const scope = version.value || family.value;
    const url = new URL(location.href);
    if (scope) url.searchParams.set('os', scope);
    else url.searchParams.delete('os');
    url.hash = kind.value;
    history.replaceState(null, '', url);
    update();
    window.posthog?.capture('feed_selection_changed', {
      changed_field: event.target.name,
      os_scope: scope || 'all',
      update_type: kind.value || 'all',
    });
  });
  window.addEventListener('hashchange', fromLocation);
  picker.hidden = false;
  fromLocation();
})();
