/* Global 3D Micro-Interactions & Reduced-Motion-Safe Hero Tilt */
(function () {
  const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduced) return;

  // Gentle mouse-responsive perspective on Landing Hero illustration frame
  const heroFrame = document.querySelector('.hero-illustration-frame');
  const heroSec = document.getElementById('hero');
  if (heroFrame && heroSec) {
    heroSec.addEventListener('pointermove', (e) => {
      const r = heroSec.getBoundingClientRect();
      const nx = ((e.clientX - r.left) / Math.max(1, r.width) - 0.5) * 6;
      const ny = ((e.clientY - r.top) / Math.max(1, r.height) - 0.5) * -6;
      heroFrame.style.transform = `perspective(900px) rotateY(${nx.toFixed(2)}deg) rotateX(${ny.toFixed(2)}deg)`;
    });
    heroSec.addEventListener('pointerleave', () => {
      heroFrame.style.transform = 'perspective(900px) rotateY(0deg) rotateX(0deg)';
    });
  }
})();
