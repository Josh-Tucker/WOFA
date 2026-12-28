(() => {
  const dialog = document.getElementById('docs-search');
  const input = dialog.querySelector('input');
  const status = dialog.querySelector('[role=status]');
  const results = document.getElementById('search-results');
  let index;

  function rank(section, terms) {
    const heading = section.heading.toLowerCase();
    const page = section.page.toLowerCase();
    const body = section.text.toLowerCase();
    let score = 0;
    for (const term of terms) {
      if (heading.includes(term)) score += 8;
      else if (section.fields.some(field => field.toLowerCase() === term)) score += 7;
      else if (page.includes(term)) score += 4;
      else if (body.includes(term)) score++;
      else return 0;
    }
    return score;
  }

  function snippet(text, terms) {
    const preview = document.createElement('small');
    const lower = text.toLowerCase();
    const term = terms.find(word => lower.includes(word));
    const pos = term ? lower.indexOf(term) : 0;
    const start = pos > 45 ? text.lastIndexOf(' ', pos - 45) + 1 : 0;
    const limit = Math.max(start + 145, pos + (term?.length || 0));
    const end = text.length <= limit ? text.length : text.indexOf(' ', limit);
    const suffix = end < 0 ? text : text.slice(0, end) + (end < text.length ? '…' : '');
    if (!term) {
      preview.textContent = suffix;
      return preview;
    }
    const mark = document.createElement('mark');
    mark.textContent = text.slice(pos, pos + term.length);
    preview.append((start ? '…' : '') + text.slice(start, pos), mark,
      suffix.slice(pos + term.length));
    return preview;
  }

  function search() {
    if (!index) return;
    const terms = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const matches = terms.length
      ? index.map(section => ({ section, score: rank(section, terms) }))
          .filter(hit => hit.score).sort((a, b) => b.score - a.score).map(hit => hit.section)
      : index.filter(section => !section.url.includes('#'));
    results.replaceChildren();
    status.textContent = !terms.length ? 'Documentation' : matches.length
      ? matches.length + (matches.length === 1 ? ' result' : ' results') : 'No matching documentation';
    for (const section of matches) {
      const item = document.createElement('li');
      const link = document.createElement('a');
      link.href = section.url;
      link.textContent = section.heading === section.page
        ? section.page : section.page + ' / ' + section.heading;
      if (terms.length && section.text) link.append(snippet(section.text, terms));
      item.append(link);
      results.append(item);
    }
    results.scrollTop = 0;
  }

  async function openSearch() {
    dialog.showModal();
    input.select();
    if (!index) {
      status.textContent = 'Loading documentation…';
      try {
        const response = await fetch('docs-search.json');
        if (!response.ok) throw new Error();
        index = await response.json();
      } catch {
        status.textContent = 'Search unavailable. Close and reopen to retry.';
        return;
      }
    }
    search();
  }

  document.querySelectorAll('[data-search-open]').forEach(button => {
    button.hidden = false;
    button.addEventListener('click', openSearch);
  });
  document.addEventListener('keydown', event => {
    if (dialog.open || event.ctrlKey || event.altKey || event.metaKey ||
        event.target.closest('input, textarea, select, [contenteditable]')) return;
    if (event.key === '/') {
      event.preventDefault();
      openSearch();
    }
  });
  input.addEventListener('input', search);
  let trackTimer;
  input.addEventListener('input', () => {
    clearTimeout(trackTimer);
    const query = input.value.trim();
    if (!index || query.length < 2) return;
    const resultCount = results.children.length;
    // Wait for typing to settle. The query text itself is not sent.
    trackTimer = setTimeout(() => {
      window.posthog?.capture('docs_searched', {
        query_length: query.length,
        result_count: resultCount,
      });
    }, 1000);
  });
  input.addEventListener('keydown', event => {
    if (event.key === 'Enter') {
      event.preventDefault();
      results.querySelector('a')?.click();
    }
  });
  dialog.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      event.preventDefault();
      dialog.close();
      return;
    }
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    event.preventDefault();
    const links = [...results.querySelectorAll('a')];
    const i = links.indexOf(document.activeElement);
    if (event.key === 'ArrowDown') links[i + 1]?.focus();
    else (links[i - 1] || input).focus();
  });
  results.addEventListener('click', event => {
    const link = event.target.closest('a');
    if (!link) return;
    window.posthog?.capture('docs_search_result_clicked', {
      result_url: link.getAttribute('href'),
      result_position: [...results.querySelectorAll('a')].indexOf(link) + 1,
    });
    dialog.close();
  });
})();
