(function () {
  const token = window.ADMIN_CSRF_TOKEN || '';

  function injectCsrf(root) {
    if (!token) return;
    (root || document).querySelectorAll('form').forEach(function (form) {
      const method = (form.getAttribute('method') || 'get').toLowerCase();
      if (method !== 'post') return;
      let input = form.querySelector('input[name="csrf_token"]');
      if (input) {
        input.value = token;
      } else {
        input = document.createElement('input');
        input.type = 'hidden';
        input.name = 'csrf_token';
        input.value = token;
        form.appendChild(input);
      }
    });
  }

  window.adminCsrfHeaders = function (extra) {
    const h = Object.assign({}, extra || {});
    if (window.ADMIN_CSRF_TOKEN) h['X-CSRF-Token'] = window.ADMIN_CSRF_TOKEN;
    return h;
  };

  window.showAdminToast = function (message) {
    const el = document.getElementById('devicesLiveToast');
    if (!el) return;
    el.textContent = message;
    el.classList.add('is-visible');
    if (window.__adminToastTimer) clearTimeout(window.__adminToastTimer);
    window.__adminToastTimer = setTimeout(function () {
      el.classList.remove('is-visible');
    }, 3800);
  };

  function openDeniedModal() {
    const el = document.getElementById('adminDeniedModal');
    if (!el || typeof bootstrap === 'undefined') {
      alert(window.ADMIN_DENIED_GENERIC || 'Insufficient permission');
      return;
    }
    bootstrap.Modal.getOrCreateInstance(el).show();
  }

  let pendingConfirmAction = null;

  function openConfirmModal(trigger) {
    const el = document.getElementById('adminConfirmModal');
    if (!el || typeof bootstrap === 'undefined') {
      if (window.confirm(trigger.getAttribute('data-confirm-message') || 'Confirm?')) {
        executeConfirmTarget(trigger);
      }
      return;
    }

    const title = trigger.getAttribute('data-confirm-title') || 'Confirm';
    const message = trigger.getAttribute('data-confirm-message') || '';
    const warning = trigger.getAttribute('data-confirm-warning') || '';
    const okLabel = trigger.getAttribute('data-confirm-ok') || 'Confirm';
    const cancelLabel = trigger.getAttribute('data-confirm-cancel') || 'Cancel';
    const tone = trigger.getAttribute('data-confirm-tone') || 'danger';
    const icon = trigger.getAttribute('data-confirm-icon') || (tone === 'warn' ? 'fas fa-triangle-exclamation' : 'fas fa-trash');
    const detailsRaw = trigger.getAttribute('data-confirm-details') || '';

    el.querySelector('#adminConfirmTitle').textContent = title;
    el.querySelector('#adminConfirmMessage').textContent = message;

    const warnEl = el.querySelector('#adminConfirmWarning');
    if (warning) {
      warnEl.textContent = warning;
      warnEl.style.display = 'block';
    } else {
      warnEl.style.display = 'none';
    }

    const iconWrap = el.querySelector('#adminConfirmIconWrap');
    iconWrap.className = 'admin-confirm-icon' + (tone === 'warn' ? ' tone-warn' : '');
    iconWrap.innerHTML = `<i class="${icon}"></i>`;

    const detailsEl = el.querySelector('#adminConfirmDetails');
    detailsEl.innerHTML = '';
    if (detailsRaw) {
      try {
        const list = JSON.parse(detailsRaw);
        if (Array.isArray(list) && list.length) {
          list.forEach(function (item) {
            const row = document.createElement('div');
            row.className = 'admin-confirm-details__row';
            const k = document.createElement('span');
            k.className = 'text-secondary';
            k.textContent = item.label || '';
            const v = document.createElement('strong');
            v.textContent = item.value || '';
            if (item.mono) v.style.fontFamily = 'ui-monospace, Menlo, Consolas, monospace';
            row.appendChild(k);
            row.appendChild(v);
            detailsEl.appendChild(row);
          });
          detailsEl.style.display = 'block';
        } else {
          detailsEl.style.display = 'none';
        }
      } catch {
        detailsEl.style.display = 'none';
      }
    } else {
      detailsEl.style.display = 'none';
    }

    const okBtn = el.querySelector('#adminConfirmOkBtn');
    const cancelBtn = el.querySelector('#adminConfirmCancelBtn');
    okBtn.textContent = okLabel;
    cancelBtn.textContent = cancelLabel;
    okBtn.className = tone === 'warn' ? 'btn btn-warning fw-bold px-4 rounded-pill' : 'btn btn-danger fw-bold px-4 rounded-pill';

    pendingConfirmAction = trigger;
    bootstrap.Modal.getOrCreateInstance(el).show();
  }

  function executeConfirmTarget(target) {
    if (!target) return;
    if (target.tagName === 'FORM') {
      target.dataset.confirmBypass = '1';
      target.submit();
      return;
    }
    const postAction = target.getAttribute('data-confirm-action');
    if (target.getAttribute('data-confirm-post') === '1' && postAction) {
      const form = document.createElement('form');
      form.method = 'POST';
      form.action = postAction;
      if (window.ADMIN_CSRF_TOKEN) {
        const csrf = document.createElement('input');
        csrf.type = 'hidden';
        csrf.name = 'csrf_token';
        csrf.value = window.ADMIN_CSRF_TOKEN;
        form.appendChild(csrf);
      }
      document.body.appendChild(form);
      form.submit();
      return;
    }
    if (target.tagName === 'A' && target.getAttribute('href')) {
      window.location.href = target.getAttribute('href');
    }
  }

  function init() {
    injectCsrf(document);

    // Permission & confirm intercept on submit
    document.addEventListener(
      'submit',
      function (e) {
        const form = e.target;
        if (!form || form.tagName !== 'FORM') return;

        const perm = form.getAttribute('data-admin-perm');
        if (perm && window.ADMIN_PERMS && window.ADMIN_PERMS[perm] === false) {
          e.preventDefault();
          e.stopPropagation();
          openDeniedModal();
          return;
        }

        if (form.hasAttribute('data-admin-confirm') && form.dataset.confirmBypass !== '1') {
          const minLen = parseInt(form.getAttribute('data-confirm-minlength') || '0', 10);
          const minName = form.getAttribute('data-confirm-minlength-name') || '';
          if (minLen > 0 && minName) {
            const inp = form.querySelector(`[name="${minName}"]`);
            if (inp && inp.value.length < minLen) {
              e.preventDefault();
              window.showAdminToast(form.getAttribute('data-confirm-minlength-msg') || `Minimum ${minLen} characters`);
              inp.focus();
              return;
            }
          }
          e.preventDefault();
          openConfirmModal(form);
        }
      },
      true
    );

    // Permission & confirm intercept on click
    document.addEventListener(
      'click',
      function (e) {
        const copyBtn = e.target.closest('[data-copy-text]');
        if (copyBtn) {
          const txt = copyBtn.getAttribute('data-copy-text') || '';
          if (navigator.clipboard && txt) {
            navigator.clipboard.writeText(txt).then(function () {
              window.showAdminToast(copyBtn.getAttribute('data-copy-msg') || 'Copied');
            });
          }
          return;
        }

        const target = e.target.closest('[data-admin-perm], [data-admin-confirm]');
        if (!target || target.tagName === 'FORM') return;

        const perm = target.getAttribute('data-admin-perm');
        if (perm && window.ADMIN_PERMS && window.ADMIN_PERMS[perm] === false) {
          e.preventDefault();
          e.stopPropagation();
          openDeniedModal();
          return;
        }

        if (target.hasAttribute('data-admin-confirm')) {
          e.preventDefault();
          openConfirmModal(target);
        }
      },
      true
    );

    const okBtn = document.getElementById('adminConfirmOkBtn');
    if (okBtn) {
      okBtn.addEventListener('click', function () {
        const target = pendingConfirmAction;
        pendingConfirmAction = null;
        const modalEl = document.getElementById('adminConfirmModal');
        if (modalEl && typeof bootstrap !== 'undefined') {
          bootstrap.Modal.getOrCreateInstance(modalEl).hide();
        }
        executeConfirmTarget(target);
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
