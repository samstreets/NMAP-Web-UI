// Small helpers; no inline scripts are used anywhere (CSP: script-src 'self').
(function () {
  "use strict";

  // Confirmation prompts: <form data-confirm="...">
  document.addEventListener("submit", function (ev) {
    var f = ev.target;
    if (f && f.dataset && f.dataset.confirm && !window.confirm(f.dataset.confirm)) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
    }
  }, true);

  // Show/hide port list input for the custom preset.
  function syncPorts() {
    var sel = document.querySelector("select[name=port_preset]");
    var box = document.getElementById("custom-ports");
    if (sel && box) box.hidden = sel.value !== "custom";
  }
  document.addEventListener("change", function (ev) {
    if (ev.target && ev.target.name === "port_preset") syncPorts();
  });

  // Live progress for a scan page: <div id="scan-live" data-events="/scans/1/events" data-matrix="/scans/1/matrix">
  function startScanStream() {
    var live = document.getElementById("scan-live");
    if (!live || !window.EventSource) return;
    var log = document.getElementById("eventlog");
    var es = new EventSource(live.dataset.events);
    var refreshMatrix = function () {
      var diff = document.querySelector("input[name=diff]");
      var url = live.dataset.matrix + (diff && diff.checked ? "?diff=1" : "");
      if (window.htmx) htmx.ajax("GET", url, { target: "#matrix", swap: "innerHTML" });
    };
    es.addEventListener("job", function (ev) {
      var d = JSON.parse(ev.data);
      var row = document.getElementById("job-" + d.job_id);
      if (!row) return;
      var st = row.querySelector(".jstatus"); if (st) st.textContent = d.status;
      var pr = row.querySelector("progress"); if (pr) pr.value = d.progress || 0;
      var ip = row.querySelector(".jip"); if (ip && d.exit_ip) ip.textContent = d.exit_ip;
      var er = row.querySelector(".jerr"); if (er) er.textContent = d.error || "";
    });
    es.addEventListener("log", function (ev) {
      var d = JSON.parse(ev.data);
      if (!log) return;
      var line = document.createElement("div");
      line.textContent = d.at + "  [" + d.exit + "] " + d.message;
      log.appendChild(line);
      log.scrollTop = log.scrollHeight;
    });
    es.addEventListener("jobdone", refreshMatrix);
    es.addEventListener("scan", function (ev) {
      var d = JSON.parse(ev.data);
      var st = document.getElementById("scan-status"); if (st) st.textContent = d.status;
      if (d.final) {
        es.close();
        refreshMatrix();
        var c = document.getElementById("cancel-form"); if (c) c.hidden = true;
      }
    });
    es.onerror = function () { /* browser retries automatically */ };
  }

  // ---------------------------------------------------------------- passkeys (WebAuthn)
  function b64uToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function creationOptions(o) {
    if (PublicKeyCredential.parseCreationOptionsFromJSON) return PublicKeyCredential.parseCreationOptionsFromJSON(o);
    o.challenge = b64uToBuf(o.challenge);
    o.user.id = b64uToBuf(o.user.id);
    (o.excludeCredentials || []).forEach(function (c) { c.id = b64uToBuf(c.id); });
    return o;
  }
  function requestOptions(o) {
    if (PublicKeyCredential.parseRequestOptionsFromJSON) return PublicKeyCredential.parseRequestOptionsFromJSON(o);
    o.challenge = b64uToBuf(o.challenge);
    (o.allowCredentials || []).forEach(function (c) { c.id = b64uToBuf(c.id); });
    return o;
  }
  function credentialJSON(cred) {
    try { if (cred.toJSON) return cred.toJSON(); } catch (e) { /* fall back below (some password managers) */ }
    var r = cred.response, out = { id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || null,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}, response: {
        clientDataJSON: bufToB64u(r.clientDataJSON) } };
    if (r.attestationObject) {
      out.response.attestationObject = bufToB64u(r.attestationObject);
      out.response.transports = r.getTransports ? r.getTransports() : [];
    } else {
      out.response.authenticatorData = bufToB64u(r.authenticatorData);
      out.response.signature = bufToB64u(r.signature);
      out.response.userHandle = r.userHandle ? bufToB64u(r.userHandle) : null;
    }
    return out;
  }
  function postJSON(url, csrf, body) {
    return fetch(url, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "Accept": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body || {}) }).then(function (r) {
      return r.text().then(function (t) {
        var d; try { d = JSON.parse(t); } catch (e) { d = { error: t || ("Request failed (" + r.status + ")") }; }
        if (!r.ok) throw new Error(d.error || d.detail || ("Request failed (" + r.status + ")"));
        return d;
      });
    });
  }
  function showError(el, msg) { if (el) { el.textContent = msg; el.hidden = !msg; } }
  function cancelled(e) { return e && (e.name === "NotAllowedError" || e.name === "AbortError"); }

  function setupPasskeyLogin() {
    var box = document.getElementById("passkey-login");
    if (!box || !window.PublicKeyCredential || !navigator.credentials) return;
    box.hidden = false;
    var csrf = box.dataset.csrf, btn = document.getElementById("passkey-login-button");
    var err = document.getElementById("passkey-login-error"), pending = null;

    function run(conditional) {
      if (pending) pending.abort();
      var ctl = window.AbortController ? new AbortController() : null;
      pending = ctl;
      return postJSON("/login/passkey/options", csrf).then(function (opts) {
        var req = { publicKey: requestOptions(opts) };
        if (ctl) req.signal = ctl.signal;
        if (conditional) req.mediation = "conditional";
        return navigator.credentials.get(req);
      }).then(function (cred) {
        if (!cred) return;
        return postJSON("/login/passkey", csrf, { credential: credentialJSON(cred) }).then(function (d) {
          window.location.assign(d.redirect || "/scans");
        });
      }).catch(function (e) {
        if (cancelled(e)) { if (!conditional && ctl === pending) startConditional(); return; }
        showError(err, e.message || String(e));
      });
    }
    function startConditional() {
      // Offer passkeys in the username field's autofill, where the browser supports it.
      if (PublicKeyCredential.isConditionalMediationAvailable) {
        PublicKeyCredential.isConditionalMediationAvailable().then(function (ok) { if (ok) run(true); }, function () {});
      }
    }
    btn.addEventListener("click", function () { showError(err, ""); btn.disabled = true;
      run(false).then(function () { btn.disabled = false; }); });
    startConditional();
  }

  function setupPasskeyAdd() {
    var form = document.getElementById("passkey-add");
    if (!form) return;
    var btn = document.getElementById("passkey-add-button"), err = document.getElementById("passkey-add-error");
    if (!window.PublicKeyCredential || !navigator.credentials) {
      btn.disabled = true;
      document.getElementById("passkey-unsupported").hidden = false;
      return;
    }
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      showError(err, "");
      btn.disabled = true;
      var csrf = form.dataset.csrf, pw = form.elements.current_password, name = form.elements.name.value;
      postJSON("/account/passkeys/options", csrf, { current_password: pw.value }).then(function (opts) {
        pw.value = "";
        return navigator.credentials.create({ publicKey: creationOptions(opts) });
      }).then(function (cred) {
        return postJSON("/account/passkeys", csrf, { credential: credentialJSON(cred), name: name });
      }).then(function (d) {
        window.location.assign(d.redirect || "/account");
      }).catch(function (e) {
        btn.disabled = false;
        if (e && e.name === "InvalidStateError") return showError(err, "This device already has a passkey for your account.");
        showError(err, cancelled(e) ? "Cancelled. Enter your password and try again." : (e.message || String(e)));
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () { syncPorts(); startScanStream(); setupPasskeyLogin(); setupPasskeyAdd(); });
})();
