document.addEventListener('DOMContentLoaded', () => {
  for (const element of document.querySelectorAll('[data-autoselect]')) {
    element.addEventListener('click', () => element.select());
  }
});
