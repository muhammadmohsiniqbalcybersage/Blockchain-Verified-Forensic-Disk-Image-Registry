/**
 * Navigation behavior: mobile menu drawer, keyboard Escape handling,
 * and active section highlighting on scroll.
 */
(function () {
  const toggleBtn = document.getElementById('mobile-menu-toggle');
  const drawer = document.getElementById('mobile-nav-drawer');
  const desktopLinks = document.querySelectorAll('.nav-link[data-section]');
  const mobileLinks = document.querySelectorAll('.mobile-nav-link[data-section]');

  function setDrawerOpen(isOpen) {
    if (!toggleBtn || !drawer) return;
    toggleBtn.setAttribute('aria-expanded', String(isOpen));
    toggleBtn.setAttribute('aria-label', isOpen ? 'Close navigation menu' : 'Open navigation menu');
    drawer.hidden = !isOpen;
  }

  if (toggleBtn && drawer) {
    toggleBtn.addEventListener('click', function () {
      const expanded = toggleBtn.getAttribute('aria-expanded') === 'true';
      setDrawerOpen(!expanded);
    });

    mobileLinks.forEach(function (link) {
      link.addEventListener('click', function () {
        setDrawerOpen(false);
      });
    });

    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && toggleBtn.getAttribute('aria-expanded') === 'true') {
        setDrawerOpen(false);
        toggleBtn.focus();
      }
    });
  }

  function setActiveNav(sectionId) {
    [desktopLinks, mobileLinks].forEach(function (group) {
      group.forEach(function (link) {
        const isMatch = link.getAttribute('data-section') === sectionId;
        link.classList.toggle('active', isMatch);
      });
    });
  }

  const sectionIds = ['hero', 'features', 'how-it-works', 'about', 'contact'];
  const sections = sectionIds
    .map(function (id) { return document.getElementById(id); })
    .filter(Boolean);

  if (sections.length > 0 && 'IntersectionObserver' in window) {
    const observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            setActiveNav(entry.target.id);
          }
        });
      },
      { rootMargin: '-35% 0px -55% 0px', threshold: 0.01 }
    );

    sections.forEach(function (sec) {
      observer.observe(sec);
    });
  }
})();
