// Classic script in the <head>, before the stylesheets: it sets data-theme on <html> before the first
// paint so the page never flashes the wrong theme (web-redesign S1, criterion 6). Light is the
// default (enterprise-ui, AD-500, supersedes AD-096) whatever the system prefers; only a saved
// "dark" changes it. A missing or throwing localStorage leaves the light theme. No data reaches the page from here, only an attribute, so
// there is no textContent to write; the rule is the same one as shell-model.js `resolveTheme`.
(function () {
  var theme = 'light';
  try {
    if (window.localStorage.getItem('assay.ui.theme') === 'dark') theme = 'dark';
  } catch (e) {
    theme = 'light';
  }
  document.documentElement.setAttribute('data-theme', theme);
})();
