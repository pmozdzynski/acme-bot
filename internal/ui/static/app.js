(function () {
  "use strict";

  var pending = null;

  function ensureModal() {
    var el = document.getElementById("app-confirm");
    if (el) return el;

    el = document.createElement("div");
    el.id = "app-confirm";
    el.className = "confirm-overlay";
    el.hidden = true;
    el.setAttribute("role", "dialog");
    el.setAttribute("aria-modal", "true");
    el.setAttribute("aria-labelledby", "app-confirm-title");
    el.innerHTML =
      '<div class="confirm-panel">' +
      '<h2 id="app-confirm-title" class="confirm-title">Confirm</h2>' +
      '<p class="confirm-msg"></p>' +
      '<div class="confirm-actions">' +
      '<button type="button" class="btn secondary confirm-cancel">Cancel</button>' +
      '<button type="button" class="btn confirm-ok">OK</button>' +
      "</div></div>";
    document.body.appendChild(el);

    el.querySelector(".confirm-cancel").addEventListener("click", function () {
      close(false);
    });
    el.querySelector(".confirm-ok").addEventListener("click", function () {
      close(true);
    });
    el.addEventListener("click", function (e) {
      if (e.target === el) close(false);
    });
    document.addEventListener("keydown", function (e) {
      if (!pending) return;
      if (e.key === "Escape") {
        e.preventDefault();
        close(false);
      } else if (e.key === "Enter") {
        e.preventDefault();
        close(true);
      }
    });
    return el;
  }

  function open(message, onResult) {
    var el = ensureModal();
    el.querySelector(".confirm-msg").textContent = message;
    el.hidden = false;
    pending = onResult;
    var ok = el.querySelector(".confirm-ok");
    ok.focus();
  }

  function close(ok) {
    var el = document.getElementById("app-confirm");
    if (el) el.hidden = true;
    var cb = pending;
    pending = null;
    if (cb) cb(ok);
  }

  function submitConfirmed(form) {
    form.setAttribute("data-confirm-ok", "1");
    if (typeof form.requestSubmit === "function") {
      form.requestSubmit();
    } else {
      form.submit();
    }
  }

  document.addEventListener(
    "submit",
    function (e) {
      var form = e.target;
      if (!(form instanceof HTMLFormElement)) return;
      var msg = form.getAttribute("data-confirm");
      if (!msg || form.getAttribute("data-confirm-ok") === "1") return;
      e.preventDefault();
      e.stopPropagation();

      // Optional second confirm when a named checkbox is checked
      // (e.g. re-issue with "also revoke old at CA").
      var checkName = form.getAttribute("data-confirm-if-checked");
      var msg2 = form.getAttribute("data-confirm-double");
      var needDouble = false;
      if (checkName && msg2) {
        var el = form.elements.namedItem(checkName);
        if (el && el.checked) needDouble = true;
      }

      open(msg, function (ok) {
        if (!ok) return;
        if (!needDouble) {
          submitConfirmed(form);
          return;
        }
        open(msg2, function (ok2) {
          if (!ok2) return;
          submitConfirmed(form);
        });
      });
    },
    true
  );

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      try {
        if (!document.execCommand("copy")) throw new Error("copy failed");
        resolve();
      } catch (err) {
        reject(err);
      } finally {
        document.body.removeChild(ta);
      }
    });
  }

  var toastTimer = null;

  function showCopyToast(message) {
    var el = document.getElementById("app-toast");
    if (!el) {
      el = document.createElement("div");
      el.id = "app-toast";
      el.className = "app-toast";
      el.setAttribute("role", "status");
      el.setAttribute("aria-live", "polite");
      document.body.appendChild(el);
    }
    el.textContent = message || "Copied";
    el.classList.add("show");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      el.classList.remove("show");
      toastTimer = null;
    }, 2000);
  }

  function markCopied(btn) {
    var label = btn.querySelector(".copybox-label");
    var isAlias = btn.classList.contains("alias-copy");
    var iconOnly = isAlias || (!label && btn.querySelector(".copybox-icon"));
    if (isAlias) {
      btn.classList.add("copied");
      showCopyToast("Alias copied");
      setTimeout(function () {
        btn.classList.remove("copied");
      }, 2000);
      return;
    }
    var prev = label ? label.textContent : btn.textContent;
    btn.classList.add("copied");
    if (label) label.textContent = "Copied";
    else if (!iconOnly) btn.textContent = "Copied";
    setTimeout(function () {
      btn.classList.remove("copied");
      if (label) label.textContent = prev;
      else if (!iconOnly) btn.textContent = prev;
    }, 1400);
  }

  function readTargetText(btn) {
    var target = btn.getAttribute("data-copy-target") || btn.getAttribute("data-download-target");
    if (target) {
      var el = document.getElementById(target);
      if (!el) return "";
      return el.value != null ? el.value : el.textContent || "";
    }
    return btn.getAttribute("data-copy") || "";
  }

  function downloadText(filename, text) {
    var blob = new Blob([text], { type: "application/octet-stream" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename || "download.txt";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  document.addEventListener("click", function (e) {
    var dl = e.target.closest("[data-download-target]");
    if (dl) {
      e.preventDefault();
      var body = readTargetText(dl);
      if (!body) return;
      downloadText(dl.getAttribute("data-download-name") || "download.txt", body);
      return;
    }

    var btn = e.target.closest("[data-copy], [data-copy-target]");
    if (!btn) return;
    var text = readTargetText(btn);
    if (!text) return;
    e.preventDefault();
    copyText(text)
      .then(function () {
        markCopied(btn);
      })
      .catch(function () {
        window.prompt("Copy:", text);
      });
  });
})();
