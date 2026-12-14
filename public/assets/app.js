// SecureReport client-side helpers. External file (no inline JS) so the CSP
// can block all inline scripts. These checks are for convenience only:
// the server re-validates everything.
document.addEventListener('DOMContentLoaded', function () {
  // Confirmation dialog for forms marked data-confirm (account actions).
  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (ev) {
      if (!window.confirm(form.getAttribute('data-confirm'))) ev.preventDefault();
    });
  });

  // Evidence input: warn early about too many / too large files.
  var input = document.querySelector('input[type=file][data-max-files]');
  var box = document.getElementById('file-js-error');
  if (input && box) {
    input.addEventListener('change', function () {
      var maxFiles = parseInt(input.dataset.maxFiles, 10);
      var maxSize = parseInt(input.dataset.maxSize, 10);
      var msg = '';
      if (input.files.length > maxFiles) msg = 'You can upload at most ' + maxFiles + ' files.';
      Array.prototype.forEach.call(input.files, function (f) {
        if (f.size > maxSize) msg = f.name + ' is larger than 5 MB.';
      });
      box.textContent = msg;          // textContent, not innerHTML: no XSS via file names
      box.hidden = msg === '';
    });
  }
});
