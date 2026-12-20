// Engine core: the helpers every block uses (also handed to custom blocks as `api`).
// Requests never need to change this file. The app itself is ../app.config.js.

import config from "../app.config.js";

export { config };
export const types = config.types;

function typeOf(type) {
  if (!types[type]) throw new Error(`app.config.js has no type "${type}". Types: ${Object.keys(types).join(", ")}`);
  return types[type];
}
export const fieldsOf = (type) => typeOf(type).fields;
export const titleField = (type) => Object.keys(fieldsOf(type))[0];
const labelOf = (name, field) => field.label ?? name[0].toUpperCase() + name.slice(1);

// ---------- DOM ----------

// el("div.card.half", { onclick }, child, "text", [more])  -- props may be left out
export function el(tag, props, ...kids) {
  const [name, ...classes] = tag.split(".");
  const node = document.createElement(name || "div");
  if (classes.length) node.className = classes.join(" ");
  if (props instanceof Node || Array.isArray(props) || typeof props !== "object" || props === null) {
    kids.unshift(props);
    props = {};
  }
  for (const [key, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...kids.flat(3).filter((kid) => kid != null && kid !== false && kid !== ""));
  return node;
}

export function svg(markup, viewBox = "0 0 24 24") {
  const box = document.createElement("template");
  box.innerHTML = `<svg class="icon" viewBox="${viewBox}" aria-hidden="true">${markup}</svg>`;
  return box.content.firstChild;
}

export const ICONS = {
  home: "M4 11l8-7 8 7v8a1 1 0 0 1-1 1h-4v-6H9v6H5a1 1 0 0 1-1-1z",
  list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  chart: "M5 20V10M12 20V4M19 20v-7",
  check: "M5 12.5l4.5 4.5L19 7.5",
  calendar: "M5 6h14v14H5zM5 10h14M9 3v4M15 3v4",
  star: "M12 3.5l2.6 5.4 5.9.8-4.3 4.1 1 5.9-5.2-2.8-5.2 2.8 1-5.9L3.5 9.7l5.9-.8z",
  heart: "M12 20s-7-4.4-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 10c0 5.6-7 10-7 10z",
  book: "M5 4h10a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3zM5 17a3 3 0 0 1 3-3h10",
  money: "M12 3v18M16.5 7.5c-.8-1.2-2.4-2-4.5-2-2.5 0-4.2 1.3-4.2 3.2 0 4.4 9 2 9 6.6 0 1.9-1.9 3.2-4.6 3.2-2.3 0-4-.9-4.8-2.3",
  flame: "M12 3c1 3.5 5 5.5 5 10a5 5 0 0 1-10 0c0-1.8.8-3 1.8-4 .3 1.4 1 2.2 1.9 2.6C10.3 9 10.6 5.6 12 3z",
  clock: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM12 8v4l3 2",
  user: "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM4.5 20a7.5 7.5 0 0 1 15 0",
  leaf: "M5 19c0-9 5-14 15-14 0 10-5 15-14 14zM5 19l7-7",
  bolt: "M13 3L5 14h6l-1 7 8-11h-6z",
  cart: "M4 5h2l2 10h9l2-7H7M9 19h.01M17 19h.01",
  dumbbell: "M4 9v6M7 6v12M17 6v12M20 9v6M7 12h10",
  note: "M6 4h9l4 4v12H6zM14 4v5h5M9 13h6M9 17h4",
  plus: "M12 5v14M5 12h14",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
  gear: "M4 7h9m5 0h2M4 17h2m5 0h9M15.5 4.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM8.5 14.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z",
};
export const icon = (name) => svg(`<path d="${ICONS[name] ?? ICONS.star}"/>`);

// card("Title", ...children)  or  card({ title, action: aButton }, ...children)
export function card(head, ...kids) {
  const { title, action } = typeof head === "string" ? { title: head } : head;
  return el("section.card", {}, (title || action) && el("header.card-head", {}, el("h2", {}, title ?? ""), action), kids);
}

export const addButton = (type) =>
  el("button.button", { onclick: () => openForm(type) }, icon("plus"), `Add ${typeOf(type).label.toLowerCase()}`);

// The friendly "nothing here yet" panel.
export const empty = (text, action) =>
  el("div.empty", {}, el("span.empty-art", {}, icon(config.icon)), el("p", {}, text), action);

let toastTimer;
// toast("Deleted", "Undo", () => putItBack())
export function toast(message, actionLabel, onAction) {
  document.querySelector(".toast")?.remove();
  const box = el("div.toast", { role: "status" }, message);
  if (actionLabel) box.append(el("button", { onclick: () => { box.remove(); onAction(); } }, actionLabel));
  document.body.append(box);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.remove(), 6000);
}

// ---------- Dates ----------

const pad = (n) => String(n).padStart(2, "0");
export const iso = (date) => `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
export const toDate = (text) => new Date(`${text}T00:00`);
// day() is today as "2026-01-31"; day(-1) is yesterday; day(7) is a week from now
export function day(offset = 0, from = new Date()) {
  const date = new Date(from);
  date.setDate(date.getDate() + offset);
  return iso(date);
}
// The period a date falls in, as a sortable key: per is "day", "week", "month" or "year"
export function bucket(text, per) {
  if (per === "year") return text.slice(0, 4);
  if (per === "month") return text.slice(0, 7);
  if (per === "week") return day(-((toDate(text).getDay() + 6) % 7), toDate(text));
  return text;
}
const sameBucket = (per) => (value) => bucket(value, per) === bucket(day(), per);
const PERIODS = {
  today: (value) => value === day(),
  past: (value) => value < day(),
  future: (value) => value > day(),
  "this-week": sameBucket("week"),
  "this-month": sameBucket("month"),
  "this-year": sameBucket("year"),
  "last-7-days": (value) => value > day(-7) && value <= day(),
  "last-30-days": (value) => value > day(-30) && value <= day(),
};
const dateText = (text, options) => toDate(text).toLocaleDateString(undefined, options);
export function friendly(text) {
  const names = { [day()]: "Today", [day(1)]: "Tomorrow", [day(-1)]: "Yesterday" };
  const year = text.slice(0, 4) === day().slice(0, 4) ? undefined : "numeric";
  return names[text] ?? dateText(text, { day: "numeric", month: "short", year });
}
export function bucketLabel(key, per, long) {
  if (per === "year") return key;
  if (per === "month") return dateText(`${key}-01`, long ? { month: "long", year: "numeric" } : { month: "short" });
  if (per === "week") return dateText(key, { day: "numeric", month: "short" });
  return long ? friendly(key) : dateText(key, { weekday: "short" }).slice(0, 2);
}

// ---------- Saved data (localStorage) ----------

const KEY = config.storageKey || "app-data";
const listeners = [];
const newId = () => Math.random().toString(36).slice(2, 10);

// Sample records may say due: "today", "today+3" or "today-2", and checked: [0, 1, 2] (days ago).
function seed(type) {
  return (types[type].sample ?? []).map((sample) => {
    const record = { id: newId(), ...sample };
    for (const [name, field] of Object.entries(fieldsOf(type))) {
      if (field.type === "date" && /^today/.test(record[name])) record[name] = day(Number(record[name].slice(5)) || 0);
    }
    if (Array.isArray(record.checked)) record.checked = Object.fromEntries(record.checked.map((ago) => [day(-ago), true]));
    return record;
  });
}

function load() {
  let saved = null;
  try {
    saved = JSON.parse(localStorage.getItem(KEY));
  } catch {}
  const data = saved?.records ? saved : { mode: "auto", records: {} };
  for (const type of Object.keys(types)) data.records[type] ??= seed(type);
  return data;
}

let state = load();

function save() {
  try {
    localStorage.setItem(KEY, JSON.stringify(state));
  } catch {}
  listeners.forEach((listener) => listener());
}

export const onChange = (listener) => listeners.push(listener);
export const getMode = () => state.mode ?? "auto";
export function setMode(mode) {
  state.mode = mode;
  save();
}
export const exportData = () => JSON.stringify(state, null, 2);
export function importData(text) {
  const data = JSON.parse(text);
  if (!data?.records) throw new Error("Not a backup file");
  state = data;
  for (const type of Object.keys(types)) state.records[type] ??= [];
  save();
}
export function eraseAll() {
  for (const type of Object.keys(types)) state.records[type] = [];
  save();
}

// where: { done: false, priority: ["High", "Medium"], due: "past", notes: "empty" }
function matches(type, record, where = {}) {
  const fields = fieldsOf(type);
  return Object.entries(where).every(([name, want]) => {
    const value = record[name];
    if (Array.isArray(want)) return want.includes(value);
    if (typeof want === "boolean") return Boolean(value) === want;
    if (want === "empty") return value == null || value === "";
    if (fields[name]?.type === "date" && PERIODS[want]) return Boolean(value) && PERIODS[want](value);
    return value === want;
  });
}

export const records = (type, where) => typeOf(type) && state.records[type].filter((record) => matches(type, record, where));

export function add(type, record) {
  const saved = { id: newId(), ...record };
  state.records[type].unshift(saved);
  save();
  return saved;
}
export function update(type, id, changes) {
  const record = state.records[type].find((item) => item.id === id);
  if (record) Object.assign(record, changes);
  save();
}
export function remove(type, id) {
  const index = state.records[type].findIndex((item) => item.id === id);
  if (index < 0) return;
  const [record] = state.records[type].splice(index, 1);
  save();
  toast(`${typeOf(type).label} deleted`, "Undo", () => {
    state.records[type].splice(index, 0, record);
    save();
  });
}

// Daily check-offs live on the record as checked: { "2026-01-31": true }
export function toggleCheck(type, id, date = day()) {
  const record = state.records[type].find((item) => item.id === id);
  const checked = { ...record.checked };
  if (checked[date]) delete checked[date];
  else checked[date] = true;
  update(type, id, { checked });
}
// { current, best } run of checked days; today not being ticked yet does not break a streak
export function streak(record) {
  const checked = record.checked ?? {};
  let current = 0;
  for (let ago = checked[day()] ? 0 : 1; checked[day(-ago)]; ago++) current++;
  let best = 0, run = 0, previous;
  for (const date of Object.keys(checked).sort()) {
    run = previous && day(1, toDate(previous)) === date ? run + 1 : 1;
    best = Math.max(best, run);
    previous = date;
  }
  return { current, best };
}

// ---------- Numbers ----------

// calc({ type, calc, field, where }) -> number.
// calc: count | sum | avg | min | max | percent | checked-today | streak | best-streak
export const calc = (options) => calcRows(records(options.type, options.where), options);
export function calcRows(rows, { type, calc: how = "count", field }) {
  if (how === "count") return rows.length;
  if (how === "percent") return Math.round((rows.length / (records(type).length || 1)) * 100);
  if (how === "checked-today") return rows.filter((row) => row.checked?.[day()]).length;
  if (how === "streak") return Math.max(0, ...rows.map((row) => streak(row).current));
  if (how === "best-streak") return Math.max(0, ...rows.map((row) => streak(row).best));
  const numbers = rows.map((row) => row[field]).filter((value) => value !== "" && value != null).map(Number);
  if (!numbers.length) return 0;
  const sum = numbers.reduce((total, n) => total + n, 0);
  return { sum, avg: Math.round((sum / numbers.length) * 10) / 10, min: Math.min(...numbers), max: Math.max(...numbers) }[how] ?? 0;
}
// The same number as words: "$42.00", "35 min", "60%", "3 days"
export function calcText(options, value = calc(options), short = false) {
  const how = options.calc ?? "count";
  if (how === "percent") return `${value}%`;
  if (how.endsWith("streak")) return `${value} ${value === 1 ? "day" : "days"}`;
  if (how === "count" || how === "checked-today") return String(value);
  return format(options.type, options.field, value, short);
}

// ---------- Showing one value ----------

// short: true drops the cents from money (used where space is tight)
export function format(type, name, value, short = false) {
  const field = fieldsOf(type)[name] ?? {};
  if (value == null || value === "") return "";
  if (field.type === "money") {
    return Number(value).toLocaleString(undefined, { style: "currency", currency: config.currency || "USD", maximumFractionDigits: short ? 0 : undefined });
  }
  if (field.type === "number") return `${Number(value).toLocaleString()}${field.unit ? ` ${field.unit}` : ""}`;
  if (field.type === "date") return friendly(value);
  if (field.type === "checkbox") return value ? labelOf(name, field) : "";
  if (field.type === "rating") return Number.isInteger(value) ? "★".repeat(value) + "☆".repeat(5 - value) : `${value} ★`;
  return String(value);
}

const TONES = ["blue", "amber", "green", "violet", "red", "gray"];
// A small element for a value: coloured chip for select, stars for rating, plain text otherwise.
export function show(type, name, value) {
  const field = fieldsOf(type)[name] ?? {};
  const text = format(type, name, value);
  if (!text) return null;
  if (field.type === "select") {
    const index = Math.max(0, field.options.indexOf(value));
    return el(`span.chip.tone-${field.tones?.[index] ?? TONES[index % TONES.length]}`, {}, text);
  }
  if (field.type === "checkbox") return el("span.chip.tone-green", {}, text);
  return el(field.type === "rating" ? "span.stars" : "span.value", {}, text);
}

// ---------- Add / edit dialog ----------

function starPicker(name, value) {
  const input = el("input", { type: "hidden", name, value: value ?? "" });
  const stars = [1, 2, 3, 4, 5].map((n) =>
    el("button.star", { type: "button", ariaLabel: `${n} of 5`, onclick: () => { input.value = Number(input.value) === n ? "" : n; paint(); } }, "★"));
  const paint = () => stars.forEach((star, i) => star.classList.toggle("on", i < Number(input.value)));
  paint();
  return el("span.star-picker", {}, input, stars);
}

function control(name, field, value) {
  const common = { name, required: field.required, placeholder: field.placeholder };
  if (field.type === "longtext") return el("textarea", { ...common, rows: 3, value: value ?? "" });
  if (field.type === "select") {
    return el("select", common, !field.required && el("option", { value: "" }, "None"),
      field.options.map((option) => el("option", { selected: option === value }, option)));
  }
  if (field.type === "checkbox") return el("input", { type: "checkbox", name, checked: Boolean(value) });
  if (field.type === "rating") return starPicker(name, value);
  const type = { number: "number", money: "number", date: "date" }[field.type] ?? "text";
  return el("input", { ...common, type, value: value ?? "", step: field.type === "money" ? "0.01" : "any", min: field.min, max: field.max });
}

// openForm("task") adds a record; openForm("task", record) edits or deletes it.
export function openForm(type, record) {
  const { label, fields } = typeOf(type);
  const form = el("form.form", { method: "dialog" });
  for (const [name, field] of Object.entries(fields)) {
    const start = record ? record[name] : field.default === "today" && field.type === "date" ? day() : field.default;
    form.append(el(`label.field.field-${field.type}`, {}, el("span", {}, labelOf(name, field)), control(name, field, start)));
  }
  const dialog = el("dialog.dialog", { onclose: () => dialog.remove() },
    el("h2", {}, `${record ? "Edit" : "Add"} ${label.toLowerCase()}`), form);
  form.append(el("footer.form-actions", {},
    record && el("button.button.danger", { type: "button", onclick: () => { dialog.close(); remove(type, record.id); } }, "Delete"),
    el("span.spacer"),
    el("button.button.ghost", { type: "button", onclick: () => dialog.close() }, "Cancel"),
    el("button.button", { type: "submit" }, "Save")));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const values = {};
    for (const [name, field] of Object.entries(fields)) {
      const input = form.elements[name];
      if (field.type === "checkbox") values[name] = input.checked;
      else if (["number", "money", "rating"].includes(field.type)) values[name] = input.value === "" ? "" : Number(input.value);
      else values[name] = input.value.trim();
    }
    dialog.close();
    if (record) update(type, record.id, values);
    else add(type, values);
  });
  document.body.append(dialog);
  dialog.showModal();
}
