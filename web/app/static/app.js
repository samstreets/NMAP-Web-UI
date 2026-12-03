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

  document.addEventListener("DOMContentLoaded", function () { syncPorts(); startScanStream(); });
})();
