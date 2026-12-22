/**
 * Lightweight IntersectionObserver scroll reveal respecting prefers-reduced-motion.
 */
(function () {
  const revealEls = document.querySelectorAll('.reveal-on-scroll');
  if (revealEls.length === 0) return;

  const prefersReduced =
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (prefersReduced || !('IntersectionObserver' in window)) {
    revealEls.forEach(function (el) {
      el.classList.add('is-visible');
    });
    return;
  }

  const observer = new IntersectionObserver(
    function (entries, obs) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          obs.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.08, rootMargin: '0px 0px -24px 0px' }
  );

  revealEls.forEach(function (el) {
    observer.observe(el);
  });
})();
