document.querySelectorAll('[data-feed-url]').forEach(button => {
  button.hidden = false;
  const label = button.querySelector('span');
  let reset;
  button.addEventListener('click', async () => {
    const url = button.dataset.feedUrl;
    try {
      await navigator.clipboard.writeText(url);
      window.posthog?.capture('feed_url_copied', { feed_url: url, feed_format: url.split('.').pop() });
      if (url !== button.dataset.feedUrl) return;
      label.textContent = 'Copied';
      clearTimeout(reset);
      reset = setTimeout(() => { label.textContent = 'Copy URL'; }, 2000);
    } catch {
      window.prompt('Copy feed URL', url);
    }
  });
});
