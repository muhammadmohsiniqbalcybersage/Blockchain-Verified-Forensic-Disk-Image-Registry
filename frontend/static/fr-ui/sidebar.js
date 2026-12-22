// Scope the offset to a tab, account and role. The scope must be a stable non-secret value.
(() => {
  if (window.FRSidebar) return;
  const mounts = new WeakMap();
  function mount(el) {
    if (!el || !el.dataset.frScroll) return;
    const key = 'fr:nav:v1:' + el.dataset.frScroll;
    const old = mounts.get(el);
    if (old?.key === key) { old.restore(); return; }
    old?.dispose();
    const listeners = new AbortController();
    const watch = (node, event, fn, opts = {}) =>
      node.addEventListener(event, fn, {...opts, signal: listeners.signal});
    let y = 0, restoring = false, frame, epoch = 0;
    function save() {
      if (restoring || !el.isConnected || !el.clientHeight || el.scrollHeight <= el.clientHeight) return;
      y = el.scrollTop;
      try { sessionStorage.setItem(key, String(y)); } catch {}
    }
    function stop() {
      epoch++;
      cancelAnimationFrame(frame);
      restoring = false;
    }
    function restore() {
      stop();
      const cycle = epoch;
      try {
        const raw = sessionStorage.getItem(key);
        if (raw == null) return;
        y = Math.max(0, Number(raw) || 0);
      } catch { return; }
      restoring = true;
      const apply = () => { if (el.clientHeight) el.scrollTop = y; };
      apply();
      let tries = 0;
      function settle() {
        if (cycle !== epoch) return;
        apply();
        if (++tries < 3 || (tries < 45 && el.scrollHeight - el.clientHeight < y - 1)) {
          frame = requestAnimationFrame(settle);
        } else restoring = false;
      }
      frame = requestAnimationFrame(settle);
    }
    for (const event of ['wheel','pointerdown','keydown','touchstart']) watch(el,event,stop,{passive:true});
    watch(el,'scroll',save,{passive:true});
    watch(el,'click',save,{capture:true});
    watch(window,'pagehide',save);
    watch(window,'pageshow',restore);
    watch(el,'fr:nav-ready',restore);
    const dispose = () => { stop();listeners.abort();mounts.delete(el); };
    mounts.set(el,{key,restore,save,dispose});
    restore();
    document.fonts?.ready.then(() => { if (restoring && !listeners.signal.aborted) restore(); });
  }
  window.FRSidebar = {mount, save: el=>mounts.get(el)?.save(), unmount: el=>mounts.get(el)?.dispose()};
  const init = () => document.querySelectorAll('[data-fr-scroll]').forEach(mount);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded',init,{once:true});
  else init();
})();
