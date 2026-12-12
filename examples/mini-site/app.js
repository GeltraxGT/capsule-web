"use strict";

/*
 * Capsule Notes — offline mini-site script.
 * No external resources, no network calls except the same-directory
 * data.json that ships with the site. If even that fetch is unavailable
 * (for example when opened via file://, or inside a capsule runtime that
 * inlines files differently), a bundled fallback copy of the sample data
 * is used so the page still renders fully offline.
 */

var FALLBACK_DATA = {
  version: 1,
  kind: "sample-weather-snapshot",
  note: "Static sample data bundled with the site. Not a live forecast.",
  location: "Example Town",
  unit: "celsius",
  days: [
    { day: "Today", condition: "Sunny intervals", high: 24, low: 15 },
    { day: "Tomorrow", condition: "Light rain", high: 19, low: 12 },
    { day: "Day after", condition: "Overcast", high: 20, low: 13 },
    { day: "Later", condition: "Clear", high: 26, low: 16 }
  ],
  seed_notes: [
    "This note shipped inside data.json.",
    "Add your own note below — it is stored locally and works offline."
  ]
};

var STORAGE_KEY = "capsule-notes:notes:v1";

function el(id) {
  return document.getElementById(id);
}

function renderStatus() {
  var status = el("net-status");
  if (!status) return;
  var online = typeof navigator === "undefined" ? true : navigator.onLine;
  status.textContent = online
    ? "Online — but this page does not need the network."
    : "Offline — everything on this page still works.";
  status.classList.toggle("online", !!online);
}

function renderWeather(data) {
  var grid = el("weather-grid");
  var note = el("weather-note");
  var version = el("data-version");
  if (note && data) {
    note.textContent =
      "Sample snapshot for " + (data.location || "Example Town") +
      " from data.json — not a live forecast.";
  }
  if (version && data) {
    version.textContent = "data version " + data.version;
  }
  if (!grid || !data || !Array.isArray(data.days)) return;
  grid.textContent = "";
  data.days.forEach(function (day) {
    var card = document.createElement("div");
    card.className = "weather-day";

    var name = document.createElement("div");
    name.className = "day";
    name.textContent = day.day;

    var temp = document.createElement("div");
    temp.className = "temp";
    temp.textContent = day.high + "° / " + day.low + "°";

    var condition = document.createElement("div");
    condition.className = "condition";
    condition.textContent = day.condition;

    card.appendChild(name);
    card.appendChild(temp);
    card.appendChild(condition);
    grid.appendChild(card);
  });
}

function loadNotes(seedNotes) {
  try {
    var raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) {
      var parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) return parsed;
    }
  } catch (err) {
    /* localStorage unavailable (private mode, sandbox): use seeds in-memory. */
  }
  return (seedNotes || []).map(function (text) {
    return { text: text, created_at: null, seed: true };
  });
}

function saveNotes(notes) {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(notes));
  } catch (err) {
    /* Storage unavailable: notes live for this page view only. */
  }
}

function renderNotes(notes) {
  var list = el("notes-list");
  var empty = el("notes-empty");
  if (!list) return;
  list.textContent = "";
  if (empty) empty.hidden = notes.length > 0;
  notes.forEach(function (note, index) {
    var item = document.createElement("li");

    var text = document.createElement("span");
    text.textContent = note.text;
    item.appendChild(text);

    var meta = document.createElement("span");
    meta.className = "when";
    meta.textContent = note.created_at
      ? new Date(note.created_at).toLocaleDateString()
      : "bundled";
    item.appendChild(meta);

    var remove = document.createElement("button");
    remove.type = "button";
    remove.className = "secondary";
    remove.textContent = "Delete";
    remove.setAttribute("aria-label", "Delete note: " + note.text);
    remove.addEventListener("click", function () {
      notes.splice(index, 1);
      saveNotes(notes);
      renderNotes(notes);
    });
    item.appendChild(remove);

    list.appendChild(item);
  });
}

function init(data) {
  renderStatus();
  renderWeather(data);
  var notes = loadNotes(data && data.seed_notes);
  renderNotes(notes);

  var form = el("note-form");
  var input = el("note-input");
  if (form && input) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var text = input.value.trim();
      if (!text) return;
      notes.unshift({ text: text, created_at: Date.now() });
      saveNotes(notes);
      renderNotes(notes);
      input.value = "";
      input.focus();
    });
  }

  window.addEventListener("online", renderStatus);
  window.addEventListener("offline", renderStatus);
}

function start() {
  // Same-directory data file that ships with the site. Any failure
  // (file:// restrictions, capsule inlining) falls back to the
  // bundled copy so the page is never blank offline.
  if (typeof fetch === "function") {
    fetch("data.json")
      .then(function (response) {
        if (!response.ok) throw new Error("data.json: " + response.status);
        return response.json();
      })
      .then(init)
      .catch(function () {
        init(FALLBACK_DATA);
      });
  } else {
    init(FALLBACK_DATA);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", start);
} else {
  start();
}
