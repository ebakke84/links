// Lastes i <head> før siden tegnes, så valgt lys/mørk-modus og sidemeny ikke blinker
try {
  const t = localStorage.getItem('lp-theme');
  if (t) document.documentElement.dataset.theme = t;
  if (localStorage.getItem('lp-rail') === 'slim') document.documentElement.classList.add('rail-slim');
} catch (e) {}
