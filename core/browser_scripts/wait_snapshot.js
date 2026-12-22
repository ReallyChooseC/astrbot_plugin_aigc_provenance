(() => {
  const g = window.__provenanceGuard;
  return g ? (g.ready && typeof g.snapshot === "function") : false;
})()
