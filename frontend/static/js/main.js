/**
 * Main landing page interactions: accessible FAQ accordion.
 */
(function () {
  const accordion = document.getElementById('faq-accordion');
  if (!accordion) return;

  const triggers = accordion.querySelectorAll('.faq-trigger');

  triggers.forEach(function (trigger) {
    trigger.addEventListener('click', function () {
      const isExpanded = trigger.getAttribute('aria-expanded') === 'true';
      const panelId = trigger.getAttribute('aria-controls');
      const panel = panelId ? document.getElementById(panelId) : null;
      const item = trigger.closest('.faq-item');

      // Collapse all other items for clean reading
      triggers.forEach(function (otherTrigger) {
        if (otherTrigger !== trigger) {
          otherTrigger.setAttribute('aria-expanded', 'false');
          const otherPanelId = otherTrigger.getAttribute('aria-controls');
          const otherPanel = otherPanelId ? document.getElementById(otherPanelId) : null;
          if (otherPanel) otherPanel.hidden = true;
          const otherItem = otherTrigger.closest('.faq-item');
          if (otherItem) otherItem.classList.remove('is-open');
        }
      });

      trigger.setAttribute('aria-expanded', String(!isExpanded));
      if (panel) panel.hidden = isExpanded;
      if (item) item.classList.toggle('is-open', !isExpanded);
    });
  });
})();
