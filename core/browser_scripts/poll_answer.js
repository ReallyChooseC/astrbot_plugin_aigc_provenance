(() => {
  const g = window.__provenanceGuard;
  return typeof g.answer === "string" ? g.answer : "";
})()
