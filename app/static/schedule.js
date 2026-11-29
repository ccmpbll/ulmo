// Schedule editor: show the fields the chosen frequency needs, ask the server for the next runs
// (it knows the schedule time zone), and swap the Tags/Limit choices when the playbook changes.
(function () {
  var form = document.getElementById("sched-form");
  if (!form) return;
  var options = JSON.parse(document.getElementById("sched-options").textContent);
  var preset = form.elements.preset;
  var esc = function (s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  };
  var show = function (sel, on) { form.querySelector(sel).hidden = !on; };
  var timer = null;

  function fields() {
    var p = preset.value;
    show(".w-dow", p === "weekly");
    show(".w-time", p === "daily" || p === "weekly");
    show(".w-cron", p === "custom");
  }

  function preview() {
    var q = new URLSearchParams({
      preset: preset.value, time: form.elements.time.value, dow: form.elements.dow.value, cron: form.elements.cron.value,
    });
    fetch("/ansible/schedules/preview?" + q, { credentials: "same-origin" })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        var err = document.getElementById("sched-err");
        var cronInput = form.elements.cron;
        var on = form.elements.enabled.checked;
        err.hidden = !d.error;
        err.textContent = d.error || "";
        cronInput.classList.toggle("bad", !!d.error && preset.value === "custom");
        if (d.error) {
          document.getElementById("sched-next").innerHTML = "";
          document.getElementById("sched-cron").innerHTML = "";
          return;
        }
        if (preset.value !== "custom") cronInput.value = d.cron;
        document.getElementById("sched-next").innerHTML = on
          ? d.next.map(function (t) { return "<span>" + esc(t) + "</span>"; }).join("")
          : '<span class="hint">Paused, nothing will run.</span>';
        document.getElementById("sched-cron").innerHTML = "cron <code>" + esc(d.cron) + "</code>";
      })
      .catch(function () {});
  }

  function later() { clearTimeout(timer); timer = setTimeout(preview, 250); }

  function chips(name, values, checked) {
    return '<div class="chip-list">' + values.map(function (v) {
      return '<label class="tag-chip"><input type="checkbox" name="' + name + '" value="' + esc(v) + '"' +
        (checked.indexOf(v) >= 0 ? " checked" : "") + " /> " + esc(v) + "</label>";
    }).join("") + "</div>";
  }

  function playbook() {
    var o = options[form.elements.rel_path.value];
    var tags = document.getElementById("sched-tags");
    var lim = document.getElementById("sched-limit");
    if (!o) return;
    document.getElementById("sched-var-lbl").hidden = o.known;
    document.getElementById("sched-var-warn").hidden = o.known;
    tags.innerHTML = o.tags.length
      ? chips("tags", o.tags, []) + '<div class="hint">None ticked = the whole playbook.</div>'
      : '<span class="hint">No tags in this playbook.</span>';
    if (o.known && o.hosts.length === 1 && !o.groups.length) {
      lim.innerHTML = '<span class="hint">Runs on <code>' + esc(o.hosts[0]) + "</code> only, nothing to limit.</span>";
    } else {
      lim.innerHTML = chips("limit", o.groups.concat(o.hosts), []) + '<div class="hint">' +
        (o.known ? "" : "Couldn't work out this playbook's hosts, so every inventory host is shown. ") +
        "None ticked = all of the playbook's hosts.</div>";
    }
  }

  function toggled() {
    var on = form.elements.enabled.checked;
    form.querySelector(".sw-label").textContent = on ? "On" : "Paused";
    form.classList.toggle("off", !on);
    preview();
  }

  preset.addEventListener("change", function () { fields(); preview(); });
  ["time", "dow", "cron"].forEach(function (n) { form.elements[n].addEventListener("input", later); });
  form.elements.dow.addEventListener("change", preview);
  form.elements.rel_path.addEventListener("change", playbook);
  form.elements.enabled.addEventListener("change", toggled);
  fields();
  toggled();
})();
