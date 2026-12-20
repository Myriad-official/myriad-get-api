// The shell: top bar, screens, settings. It draws whatever ../app.config.js describes.
// Requests never need to change this file.

import * as api from "./core.js";
import { blocks as builtIn } from "./blocks.js";
import * as custom from "../custom.js";

const { config, el, icon, card, ICONS } = api;
const blocks = { ...builtIn, ...custom.blocks };
const root = document.documentElement;
const slug = (screen) => screen.name.toLowerCase().replace(/[^a-z0-9]+/g, "-");
const memory = {}; // what each block remembers between redraws (search text, filters)

// ?look=punch in the address previews another look without editing the config.
root.dataset.look = new URLSearchParams(location.search).get("look") ?? config.look ?? "paper";
document.title = config.name;
if (custom.css) document.head.append(el("style", {}, custom.css));

// The tab icon is the app icon on the look's accent colour.
function tabIcon() {
  const probe = el("i", { style: "color:var(--accent);background:var(--on-accent)" });
  document.body.append(probe);
  const { color, backgroundColor } = getComputedStyle(probe);
  probe.remove();
  const image = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-6 -6 36 36"><rect x="-6" y="-6" width="36" height="36" rx="9" fill="${color}"/><path d="${ICONS[config.icon] ?? ICONS.star}" fill="none" stroke="${backgroundColor}" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  document.querySelector("link[rel=icon]").href = `data:image/svg+xml,${encodeURIComponent(image)}`;
}

function applyMode() {
  const mode = api.getMode();
  if (mode === "auto") delete root.dataset.mode;
  else root.dataset.mode = mode;
}

function settings() {
  const modes = el("div.segments", {}, ["auto", "light", "dark"].map((mode) =>
    el("button", { ariaPressed: String(api.getMode() === mode), onclick: () => { api.setMode(mode); dialog.close(); } }, mode)));
  const download = () => {
    const link = el("a", { href: URL.createObjectURL(new Blob([api.exportData()], { type: "application/json" })), download: `${slug(config)}-backup.json` });
    link.click();
  };
  const restore = el("input", { type: "file", accept: "application/json", hidden: true, onchange: async () => {
    try {
      api.importData(await restore.files[0].text());
      api.toast("Backup restored");
    } catch {
      api.toast("That file is not a backup from this app");
    }
    dialog.close();
  } });
  const dialog = el("dialog.dialog", { onclose: () => dialog.remove() },
    el("h2", {}, "Settings"),
    el("p.field", {}, el("span", {}, "Appearance"), modes),
    el("p.field", {}, el("span", {}, "Your data stays in this browser"),
      el("span.button-row", {},
        el("button.button.ghost", { onclick: download }, "Download backup"),
        el("button.button.ghost", { onclick: () => restore.click() }, "Restore backup"), restore,
        el("button.button.danger", { onclick: () => { if (confirm("Erase everything saved in this app?")) { api.eraseAll(); dialog.close(); } } }, "Erase all"))),
    el("footer.form-actions", {}, el("span.spacer"), el("button.button", { onclick: () => dialog.close() }, "Done")));
  document.body.append(dialog);
  dialog.showModal();
}

function drawBlock(options, key) {
  try {
    if (!blocks[options.block]) throw new Error(`No block called "${options.block}". Blocks: ${Object.keys(blocks).join(", ")}`);
    const node = blocks[options.block](options, api, (memory[key] ??= {}));
    if (options.half) node.classList.add("half");
    return node;
  } catch (error) {
    console.error(error);
    return card("This block has a problem", el("p.problem", {}, error.message));
  }
}

function draw() {
  const { screens } = config;
  const screen = screens.find((item) => `#/${slug(item)}` === location.hash) ?? screens[0];
  const today = new Date().toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" });
  const scroll = scrollY;
  document.querySelector("#app").replaceChildren(
    el("header.top", {},
      el("a.brand", { href: `#/${slug(screens[0])}` }, el("span.logo", {}, icon(config.icon)), config.name),
      screens.length > 1 && el("nav.tabs", { ariaLabel: "Screens" }, screens.map((item) =>
        el("a", { href: `#/${slug(item)}`, ariaCurrent: item === screen ? "page" : null }, icon(item.icon ?? "list"), el("span", {}, item.name)))),
      el("button.icon-button", { ariaLabel: "Settings", onclick: settings }, icon("gear"))),
    el(`main.screen${screens.length > 1 ? ".has-tabs" : ""}`, {},
      el("div.hero", {},
        el("p.eyebrow", {}, today),
        el("h1", {}, screen.title ?? screen.name),
        el("p.tagline", {}, screen.intro ?? (screen === screens[0] ? config.tagline : ""))),
      el("div.grid", {}, screen.blocks.map((options, i) => drawBlock(options, `${slug(screen)}:${i}`)))));
  scrollTo(0, scroll);
}

applyMode();
tabIcon();
draw();
api.onChange(() => {
  applyMode();
  draw();
});
addEventListener("hashchange", () => {
  draw();
  scrollTo(0, 0);
});
