(() => {
  const g = window.__provenanceGuard = { ready: false, snapshot: null, stop: null, failures: [], answer: "" };
  try {
    const runtime = window[@@GLOBAL_NAME@@];
    runtime.a(@@PROGRAM@@,
      (take, release) => { g.snapshot = take; g.stop = release; g.ready = true; }, true, void 0,
      () => {}, [@@VALUES@@, @@KINDS@@], @@EXTRA@@, false,
      [() => {}, why => { if (g.failures.length < 16) g.failures.push(String(why)); }, () => {}, () => {}],
      void 0);
    return true;
  } catch (why) {
    g.failures.push(String(why));
    return false;
  }
})()
