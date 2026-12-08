(() => {
  function markSection() {
    const section = location.hash || '#overview';
    document.querySelectorAll('.tabs a').forEach((element) => {
      if (element.getAttribute('href') === section) element.setAttribute('aria-current', 'location');
      else element.removeAttribute('aria-current');
    });
  }
  window.addEventListener('hashchange', markSection);
  markSection();
})();
