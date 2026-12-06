// Read-only document checks. No form submission, clicks, credentials or downloads.
(() => {
  const charts = window.Chart && window.Chart.instances
    ? Object.values(window.Chart.instances).map(c => ({
        canvas: c.canvas && c.canvas.id,
        labels: (c.data && c.data.labels || []).length,
        points: (c.data && c.data.datasets || []).reduce((n,d) => n + (d.data || []).filter(v => v !== null && v !== undefined).length, 0)
      })) : [];
  const images = [...document.images];
  const hasSource = i => !!(i.currentSrc || (i.getAttribute("src") || "").trim() || (i.getAttribute("srcset") || "").trim());
  return {
    url: location.href, title: document.title, ready: document.readyState,
    challenge: !!document.querySelector('script#anubis_challenge'),
    images: document.images.length,
    empty_images: images.filter(i => !hasSource(i)).length,
    deferred_images: [...document.images].filter(i => i.loading === "lazy" && !i.complete).map(i => i.currentSrc || i.src),
    broken_images: images.filter(i => hasSource(i) && !(i.loading === "lazy" && !i.complete) && (!i.complete || i.naturalWidth === 0)).map(i => i.currentSrc || i.src),
    charts, canvases: document.querySelectorAll('canvas').length,
    link_count: document.querySelectorAll('a[href]').length,
    links: [...document.querySelectorAll('a[href]')].map(a => a.href).slice(0, 20000),
    resources: performance.getEntriesByType('resource').map(r => r.name).slice(0, 5000)
  };
})()
