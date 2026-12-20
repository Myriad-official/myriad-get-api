// The built-in blocks: list, stats, chart, checkoff. Their options are listed in README.md.
// Requests never need to change this file. New blocks go in ../custom.js.

import {
  types, fieldsOf, titleField, el, svg, icon, card, empty, addButton, openForm, records, update, toggleCheck, streak,
  calc, calcRows, calcText, format, show, day, iso, bucket, bucketLabel, friendly,
} from "./core.js";

const labelOf = (type, name) => fieldsOf(type)[name]?.label ?? name;

// ---------- list: rows or a table, with add / edit / delete, search, filters, groups ----------

function compare(field, a, b) {
  if (a === b) return 0;
  if (a == null || a === "") return 1; // empty values go last
  if (b == null || b === "") return -1;
  if (field.type === "select") return field.options.indexOf(a) - field.options.indexOf(b);
  return typeof a === "number" && typeof b === "number" ? a - b : String(a).localeCompare(String(b));
}

function filterSelect(type, name, memory, draw) {
  const field = fieldsOf(type)[name];
  const label = labelOf(type, name);
  const choices = field.type === "checkbox" ? [[label, true], [`Not ${label.toLowerCase()}`, false]]
    : field.type === "rating" ? [5, 4, 3, 2, 1].map((n) => [format(type, name, n), n])
    : field.options.map((option) => [option, option]);
  const select = el("select", { ariaLabel: label, onchange: () => {
    if (select.selectedIndex) memory.filters[name] = choices[select.selectedIndex - 1][1];
    else delete memory.filters[name];
    draw();
  } }, el("option", {}, `${label}: all`), choices.map(([text, value]) => el("option", { selected: memory.filters[name] === value }, text)));
  return select;
}

function list(options, api, memory) {
  const { type, show: shown = [], check, group, per = "day" } = options;
  const fields = fieldsOf(type);
  const title = titleField(type);
  const body = el("div.list-body");
  memory.filters ??= {};

  const row = (record) => el(`div.row${check && record[check] ? ".done" : ""}`, {},
    check && el("button.tick", { ariaLabel: labelOf(type, check), ariaPressed: String(Boolean(record[check])),
      onclick: () => update(type, record.id, { [check]: !record[check] }) }, icon("check")),
    el("button.row-main", { onclick: () => openForm(type, record) },
      el("span.row-title", {}, format(type, title, record[title]) || "Untitled"),
      el("span.row-meta", {}, shown.map((name) => show(type, name, record[name])))));

  const table = (rows) => el("div.table-wrap", {}, el("table", {},
    el("thead", {}, el("tr", {}, [title, ...shown].map((name) => el(`th.cell-${fields[name].type}`, {}, labelOf(type, name))))),
    el("tbody", {}, rows.map((record) => el("tr", { onclick: () => openForm(type, record) },
      el("td", {}, el("button.link", {}, format(type, title, record[title]) || "Untitled")),
      shown.map((name) => el(`td.cell-${fields[name].type}`, {}, show(type, name, record[name]))))))));

  const groupOf = (record) => {
    const value = record[group];
    if (fields[group].type === "date" && per === "when" && value) return value < day() ? "Earlier" : value === day() ? "Today" : "Upcoming";
    if (fields[group].type === "date") return value ? bucketLabel(bucket(value, per), per, true) : `No ${labelOf(type, group).toLowerCase()}`;
    if (fields[group].type === "checkbox") return value ? labelOf(type, group) : `Not ${labelOf(type, group).toLowerCase()}`;
    return format(type, group, value) || "Other";
  };

  function draw() {
    const query = (memory.query ?? "").trim().toLowerCase();
    let rows = records(type, { ...options.where, ...memory.filters });
    if (query) rows = rows.filter((record) => Object.keys(fields).some((name) => String(record[name] ?? "").toLowerCase().includes(query)));
    const sortBy = (options.sort ?? "").replace(/^-/, "");
    if (sortBy) rows.sort((a, b) => compare(fields[sortBy], a[sortBy], b[sortBy]) * (options.sort.startsWith("-") ? -1 : 1));
    if (group && fields[group].type === "select") rows.sort((a, b) => compare(fields[group], a[group], b[group]));
    const render = options.layout === "table" ? table : (items) => items.map(row);

    if (!rows.length) {
      const filtered = query || Object.keys(memory.filters).length;
      body.replaceChildren(empty(filtered ? "Nothing matches." : options.empty ?? `No ${types[type].plural.toLowerCase()} yet.`, !filtered && addButton(type)));
      return;
    }
    const sections = new Map();
    for (const record of rows) {
      const key = group ? groupOf(record) : "";
      sections.set(key, [...(sections.get(key) ?? []), record]);
    }
    const total = (items) => options.total && el("span.total", {}, calcText({ type, calc: "sum", field: options.total }, calcRows(items, { type, calc: "sum", field: options.total })));
    body.replaceChildren(...[...sections].flatMap(([name, items]) => [
      group && el("h3.group", {}, el("span", {}, name), total(items) || el("span.count", {}, String(items.length))),
      render(items),
    ]).flat().filter(Boolean));
    if (options.total) body.append(el("p.list-total", {}, "Total", total(rows)));
  }

  const tools = (options.search || options.filters) && el("div.tools", {},
    options.search && el("label.search", {}, icon("search"), el("input", { type: "search", placeholder: "Search", ariaLabel: "Search",
      value: memory.query ?? "", oninput: (event) => { memory.query = event.target.value; draw(); } })),
    (options.filters ?? []).map((name) => filterSelect(type, name, memory, draw)));
  draw();
  return card({ title: options.title ?? types[type].plural, action: options.add !== false && addButton(type) }, tools, body);
}

// ---------- stats: a row of big numbers ----------

const ring = (percent) => svg(
  `<circle cx="18" cy="18" r="15" class="ring-track"/><circle cx="18" cy="18" r="15" class="ring-fill" pathLength="100" stroke-dasharray="${percent} 100"/>`, "0 0 36 36");

function stats(options) {
  return el("section.stats", {}, options.items.map((raw) => {
    const item = { type: options.type, ...raw };
    const text = item.calc === "checked-today" ? `${calc(item)}/${records(item.type, item.where).length}` : calcText(item);
    return el("div.stat", {},
      el("span.stat-label", {}, item.label),
      el(`strong.stat-value${text.length > 7 ? ".long" : ""}`, {}, text),
      item.hint && el("span.stat-hint", {}, item.hint),
      item.calc === "percent" && el("span.ring", {}, ring(calc(item))));
  }));
}

// ---------- chart: bars by category, or columns by day / week / month ----------

function periods(per, count) {
  const keys = [];
  const date = new Date();
  for (let i = 0; i < count; i++) {
    keys.unshift(bucket(iso(date), per));
    if (per === "month") date.setDate(0); // last day of the month before
    else if (per === "year") date.setFullYear(date.getFullYear() - 1);
    else date.setDate(date.getDate() - (per === "week" ? 7 : 1));
  }
  return keys;
}

function chart(options) {
  const { type, by, per = "month" } = options;
  const field = fieldsOf(type)[by];
  const rows = records(type, options.where);
  const overTime = by === "checked" || field?.type === "date";
  let bars; // [label, value]
  if (by === "checked") {
    bars = periods(per, options.last ?? 7).map((key) => [bucketLabel(key, per),
      rows.reduce((sum, row) => sum + Object.keys(row.checked ?? {}).filter((date) => bucket(date, per) === key).length, 0)]);
  } else if (overTime) {
    bars = periods(per, options.last ?? 6).map((key) => [bucketLabel(key, per),
      calcRows(rows.filter((row) => row[by] && bucket(row[by], per) === key), options)]);
  } else {
    const values = field.options ?? (field.type === "checkbox" ? [true, false] : [...new Set(rows.map((row) => row[by]))]);
    bars = values.map((value) => [
      field.type === "checkbox" ? (value ? field.label ?? by : `Not ${(field.label ?? by).toLowerCase()}`) : format(type, by, value) || "Other",
      calcRows(rows.filter((row) => (field.type === "checkbox" ? Boolean(row[by]) === value : row[by] === value)), options)]);
    if (!field.options) bars.sort((a, b) => b[1] - a[1]);
  }
  const top = Math.max(...bars.map(([, value]) => value), 0);
  const text = (value) => (by === "checked" ? String(value) : calcText(options, value, overTime));
  const size = (value) => `${top ? Math.max(value ? 3 : 0, (value / top) * 100) : 0}%`;
  const body = !top ? empty(options.empty ?? "Nothing to chart yet.")
    : overTime ? el("div.columns", {}, bars.map(([label, value], i) => el(`div.column${i === bars.length - 1 ? ".now" : ""}`, {},
        el("span.column-value", {}, value ? text(value) : ""), el("span.column-bar", { style: `height:${size(value)}` }), el("span.column-label", {}, label))))
    : el("div.bars", {}, bars.map(([label, value]) => el("div.bar", {},
        el("span.bar-label", {}, label), el("span.bar-value", {}, text(value)),
        el("span.bar-track", {}, el("span.bar-fill", { style: `width:${size(value)}` })))));
  return card(options.title ?? "Chart", body);
}

// ---------- checkoff: tick each record once a day, with streaks ----------

function checkoff(options) {
  const { type, days: count = 7 } = options;
  const title = titleField(type);
  const days = Array.from({ length: count }, (_, i) => day(i - count + 1));
  const rows = records(type, options.where);
  const body = !rows.length ? empty(options.empty ?? `No ${types[type].plural.toLowerCase()} yet.`, addButton(type))
    : el("div.habits", {}, rows.map((record) => {
        const { current, best } = streak(record);
        return el("div.habit", {},
          el("button.habit-name", { onclick: () => openForm(type, record) },
            el("span.row-title", {}, record[title] || "Untitled"),
            el("span.row-meta", {}, (options.show ?? []).map((name) => show(type, name, record[name])))),
          el("div.habit-days", {}, days.map((date) => el(
            `button.day${record.checked?.[date] ? ".on" : ""}${date === day() ? ".today" : ""}`,
            { ariaLabel: friendly(date), ariaPressed: String(Boolean(record.checked?.[date])), onclick: () => toggleCheck(type, record.id, date) },
            bucketLabel(date, "day")))),
          el(`span.habit-streak${current ? ".lit" : ""}`, {}, icon("flame"), el("strong", {}, String(current)), el("small", {}, `best ${best}`)));
      }));
  return card({ title: options.title ?? types[type].plural, action: options.add !== false && addButton(type) }, body);
}

export const blocks = { list, stats, chart, checkoff };
