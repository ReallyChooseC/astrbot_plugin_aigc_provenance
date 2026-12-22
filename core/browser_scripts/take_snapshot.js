(() => {
  try {
    const g = window.__provenanceGuard;
    g.answer = "";
    g.snapshot(t => { g.answer = t; }, [{ blobref: @@BLOB_REFERENCE@@ }, void 0, void 0, void 0]);
    return true;
  } catch (why) {
    g.failures.push(String(why));
    return false;
  }
})()
