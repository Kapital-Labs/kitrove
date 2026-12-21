"use strict";

const session = location.hash.slice(1);
const byId = id => document.getElementById(id);
const labels = { claude: "Claude Code", codex: "Codex", pi: "Pi", opencode: "OpenCode" };
const titles = {
  overview: "Overview", collection: "Collection", packs: "Pack sources", tools: "Tool status", inventory: "Find skills", duplicates: "Duplicate copies",
  activity: "Activity", health: "Health and trust", sharing: "Share and recover",
};
const descriptions = {
  overview: "See what you’ve saved and choose what to do next.",
  collection: "Review saved skills and packs, then choose where to add them.",
  packs: "Inspect packs from a source you chose before adding them to your collection.",
  tools: "See which tools can find your saved skills, what Kitrove manages, and what needs review.",
  inventory: "Browse skills Kitrove can see in the selected scope.",
  duplicates: "Compare the copies a tool may discover. The tool's settings determine what it loads.",
  activity: "See recent confirmed actions for this collection on this computer.",
  health: "Check collection storage and see machine-local script decisions.",
  sharing: "Preview changes to a shared folder or find the right recovery steps.",
};
const states = {
  unmanaged: "Outside Kitrove", managed_unchanged: "Current", managed_modified: "Changed",
  missing_managed: "Missing", conflicting_duplicate: "Same name", unknown: "Needs review",
};
const cellStates = {
  managed: ["Managed", "good"], shared: ["Shared folder", "info"],
  update: ["Collection updated", "info"], edited: ["Locally edited", "review"],
  outside: ["Outside Kitrove", "quiet"], duplicates: ["Multiple copies", "review"],
  missing: ["Managed copy missing", "review"], unverified: ["Unverified", "review"],
  incompatible: ["Not compatible", "quiet"], not_seen: ["Not seen", "quiet"],
};
const attentionStates = new Set(["update", "edited", "duplicates", "missing", "unverified", "incompatible"]);
const themeValues = new Set(["system", "light", "dark"]);
const theme = byId("theme-select");
try {
  const saved = localStorage.getItem("kitrove.appearance");
  if (themeValues.has(saved)) theme.value = saved;
} catch { /* Following the OS does not depend on browser storage. */ }
function setTheme() {
  const preference = theme.value;
  if (themeValues.has(preference)) document.documentElement.dataset.theme = preference;
}
setTheme();
theme.addEventListener("change", () => {
  setTheme();
  try { localStorage.setItem("kitrove.appearance", theme.value); } catch { /* Session-only. */ }
});

const PAGE_SIZE = 12;
const MAX_BATCH = 20;
const MAX_PACK_CHANGES = 20;
const results = byId("results");
const detail = byId("detail");
const feedback = byId("feedback");
let page = "overview";
let offset = 0;
let revision = 0;
let selectionRevision = 0;
let configuration = {};
let records = [];
let selected = null;
let toolsData = null;
let chosenBulk = new Set();
let activityData = [];

function node(tag, value, className) {
  const element = document.createElement(tag);
  if (value !== undefined) element.textContent = value;
  if (className) element.className = className;
  return element;
}

function button(value, action, className) {
  const element = node("button", value, className);
  element.type = "button";
  element.addEventListener("click", action);
  return element;
}

function status(value, warn = false) {
  feedback.textContent = value;
  feedback.classList.toggle("bad", warn);
}

async function api(route, method = "GET") {
  const response = await fetch("/api/" + route, {
    method, headers: { "X-Kitrove-Session": session }, cache: "no-store",
  });
  if (response.status === 403) throw new Error("Open the full address printed by Kitrove.");
  const value = await response.json();
  if (!response.ok) throw new Error(value.message || "Kitrove could not complete this request.");
  return value;
}

function pathPart(value) {
  if (!/^[a-zA-Z0-9:._-]+$/.test(value)) throw new Error("Kitrove could not use this identifier.");
  return value;
}

function jsonDetails(value) {
  const item = node("details");
  item.append(node("summary", "Full details"), node("pre", JSON.stringify(value, null, 2)));
  return item;
}

function showView(next, focus = true, initialStatus = "") {
  page = next;
  byId("search").value = "";
  byId("tool-filter").value = "";
  byId("status-filter").value = initialStatus;
  byId("search").placeholder = page === "collection" ? "Find a skill or pack" : "Find a skill";
  byId("content").dataset.view = next;
  for (const entry of document.querySelectorAll("[data-page]")) {
    if (entry.dataset.page === page) entry.setAttribute("aria-current", "page");
    else entry.removeAttribute("aria-current");
  }
  byId("title").textContent = titles[page];
  byId("summary").textContent = descriptions[page];
  if (focus) byId("title").focus();
  return load();
}

async function load(notice = "") {
  const current = ++revision;
  const view = page;
  offset = 0;
  selected = null;
  ++selectionRevision;
  detail.hidden = true;
  detail.replaceChildren();
  results.replaceChildren();
  records = [];
  toolsData = null;
  chosenBulk = new Set();
  byId("filters").hidden = !["collection", "packs", "tools", "inventory", "duplicates"].includes(view);
  byId("tool-filter").parentElement.hidden = ["collection", "packs"].includes(view);
  byId("status-filter-control").hidden = view !== "tools";
  byId("scope-filter-control").hidden = view !== "tools" || !configuration.has_project;
  try {
    if (view === "packs") {
      if (!configuration.has_collection || !configuration.pack_source) {
        results.append(node("p", "Open a collection with a known pack source selected in the terminal."),
          node("pre", "kitrove ui --environment ~/Kitrove --pack-folder /path/to/pack-source"));
        status(notice);
        return;
      }
      status(configuration.pack_source.terminal ? "Checking pack source. If asked, sign in from the terminal." : "Checking pack source…");
      const data = await api("pack-source");
      if (current !== revision) return;
      records = data.packs.map(pack => ({...pack, kind: "pack"}));
      renderList();
      status(notice);
      return;
    }
    if (view === "activity") {
      const data = configuration.has_collection ? await api("activity") : { events: [] };
      if (current !== revision) return;
      activityData = data.events;
      renderActivityPage();
      status(notice);
      return;
    }
    if (view === "sharing") {
      status("");
      renderSharing();
      return;
    }
    if (view === "overview") {
      status(configuration.has_collection ? "Reading collection…" : "");
      const collection = configuration.has_collection ? await api("collection") : null;
      if (current !== revision) return;
      renderOverview(collection, current);
      status(notice);
      return;
    }
    if (view === "tools") {
      if (!configuration.has_collection) {
        results.append(node("p", "Create a collection with kitrove init, then reopen the dashboard."));
        status(notice);
        return;
      }
      status("Scanning tool folders…");
      const data = await api("tools/" + byId("scope-filter").value);
      if (current !== revision) return;
      toolsData = data;
      renderGrid();
      status(notice);
      return;
    }
    status("Reading local files…");
    const data = await api(view === "duplicates" ? "inventory" : view);
    if (current !== revision) return;
    if (view === "collection") {
      records = [...data.items, ...data.packs.map(pack => ({ ...pack, kind: "pack" }))];
      byId("summary").textContent = data.status.clean
        ? descriptions.collection
        : "Collection checks found an issue. Open Health and trust before applying changes.";
    } else if (view === "inventory") {
      records = data.scan.entries.filter(row => row.native_id || row.asset_id || row.observation_id);
      const skipped = data.scan.entries.length - records.length;
      if (skipped) byId("summary").textContent = descriptions.inventory + " " +
        skipped + " folder or inventory findings are listed below.";
      renderList();
      const findings = [...data.scan.findings, ...data.scan.entries.filter(
        row => !row.native_id && !row.asset_id && !row.observation_id).flatMap(row => row.findings)];
      if (findings.length) {
        const extra = jsonDetails(findings);
        extra.firstElementChild.textContent = "Scan findings";
        results.append(extra);
      }
      status(notice);
      return;
    } else if (view === "duplicates") {
      records = data.duplicates;
    } else {
      renderHealth(data);
      status(notice);
      return;
    }
    renderList();
    status(notice);
  } catch (error) {
    if (current === revision) status(error.message, true);
  }
}

function recordName(row) { return row.native_id || row.asset_id || row.id || row.name || row.source_relative_path || "Unnamed skill"; }

function renderOverview(collection, current) {
  const tiles = node("div", undefined, "tiles");
  const tile = (title, caption, destination) => {
    const item = button("", () => showView(destination));
    item.append(node("strong", title), node("span", caption));
    tiles.append(item);
  };
  if (collection) {
    const count = collection.items.filter(item => item.kind === "skill").length;
    const hero = node("section", undefined, "hero");
    const introduction = node("div");
    introduction.append(node("p", "Your portable collection", "eyebrow"),
      node("h2", count ? "See where your skills are used" : "Give your skills a home"),
      node("p", count ? "Review what’s saved, what’s shared, and what’s changed." :
        "Start by finding skills in your existing tools.", "muted"));
    const shortcuts = node("div", undefined, "hero-actions");
    shortcuts.append(button(count ? "Check tool status" : "Find local skills",
      () => showView(count ? "tools" : "inventory"), "primary"));
    if (count) shortcuts.append(button("Review changes", () => showView("tools", true, "attention")));
    hero.append(introduction, shortcuts);
    results.append(hero);
    tile(count + (count === 1 ? " saved skill" : " saved skills"),
      "Browse your collection and preview what to add to a tool.", "collection");
    const packs = collection.packs.length;
    tile(packs + (packs === 1 ? " pack" : " packs"), "Inspect a saved group of capabilities.", "collection");
  } else {
    results.append(node("p", "No collection selected. Run kitrove init to create one, or browse skills on this computer."));
  }
  tile("Find skills", "Scan local tool folders and collect selected skills.", "inventory");
  tile("Review duplicates", "See where a tool might discover more than one copy.", "duplicates");
  if (collection) {
    tile("Health and trust", collection.status.clean
      ? "Inspect collection and private storage." : "Collection checks found an issue. Inspect storage before writing.", "health");
    tile("Share and recover", "Preview a folder sync or find the recovery commands.", "sharing");
  }
  results.append(tiles);
  if (collection) {
    const activity = node("section", undefined, "panel");
    const heading = node("div", undefined, "page-head");
    heading.append(node("h2", "Recent activity"), button("View all activity", () => showView("activity")));
    activity.append(heading, node("p", "Confirmed dashboard actions on this computer.", "muted"));
    results.append(activity);
    api("activity").then(data => {
      if (current !== revision) return;
      activity.append(activityList(data.events.slice(0, 5)));
    }).catch(error => {
      if (current === revision) activity.append(node("p", error.message, "bad"));
    });
  }
}

function renderActivityPage() {
  const panel = node("section", undefined, "panel");
  panel.append(node("h2", "Confirmed actions"),
    node("p", "Up to 100 recent dashboard actions. You can preview undo for a recent single placement.", "muted"));
  const events = activityData.slice(offset, offset + PAGE_SIZE);
  panel.append(activityList(events));
  const controls = pagination(activityData.length, events.length, renderActivityPage);
  if (controls) panel.append(controls);
  results.replaceChildren(panel);
}

const activityDates = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
function activityList(events) {
  if (!events.length) return node("p", "No actions recorded yet.");
  const names = { placement: "Placement confirmed", removal: "Managed copy removal confirmed",
    undo_placement: "Placement undone", collection: "Collection confirmed",
    folder_sync: "Shared folder sync confirmed", git_sync: "Git sync confirmed" };
  const list = node("ol", undefined, "facts activity-list");
  for (const entry of events) {
    const date = new Date(entry.timestamp * 1000);
    const time = node("time", activityDates.format(date));
    time.dateTime = date.toISOString();
    const row = node("li");
    const line = node("div", undefined, "activity-line");
    line.append(node("strong", names[entry.action]), time);
    row.append(line);
    const target = [labels[entry.tool],
      entry.scope === "project" ? "Project" : entry.scope === "user" ? "All projects" : ""].filter(Boolean);
    if (target.length) row.append(node("div", target.join(" · "), "muted"));
    if (entry.items.length) row.append(node("div", entry.items.join(", ")));
    const latest = entry.installed_receipt && activityData.find(item =>
      item.tool === entry.tool && item.scope === entry.scope && item.items.includes(entry.items[0]));
    if (latest === entry && (entry.scope !== "project" || configuration.has_project)) {
      const actions = node("div", undefined, "actions");
      const target = [pathPart(entry.items[0]), entry.tool, entry.scope].join("/");
      const open = (undo) => {
        const current = ++selectionRevision;
        const title = node("h2", (undo ? "Undo placement of " : "Review ") + entry.items[0]);
        title.tabIndex = -1;
        const outcome = node("div");
        detail.hidden = false;
        detail.replaceChildren(title, outcome);
        title.focus();
        if (undo) {
          title.after(node("p", "This removes the copy Kitrove originally added. The saved skill stays in your collection. Other tools may also see this copy through a shared folder."));
          const record = entry.installed_receipt;
          preview("undo/" + target + "/" + pathPart(record.receipt_id) + "/" + pathPart(record.fingerprint), outcome, "Confirm undo placement", current);
        } else showComparison(target, outcome, current);
      };
      actions.append(button("Preview undo", () => open(true)), button("Review current copy", () => open(false)));
      row.append(actions);
    }
    list.append(row);
  }
  return list;
}

function renderGrid() {
  if (!toolsData) return;
  const query = byId("search").value.trim().toLowerCase();
  const toolFilter = byId("tool-filter").value;
  const stateFilter = byId("status-filter").value;
  const tools = Object.keys(labels).filter(tool => !toolFilter || tool === toolFilter);
  const searched = toolsData.rows.filter(row => row.id.toLowerCase().includes(query));
  const matched = searched.filter(row => !stateFilter || row.cells.some(cell => tools.includes(cell.tool) &&
    (stateFilter === "attention" ? attentionStates.has(cell.state) : stateFilter === cell.state)));
  const rows = matched.slice(offset, offset + PAGE_SIZE);

  results.replaceChildren();
  const context = node("div", undefined, "grid-note");
  context.append(node("p", "Based on files and receipts. Tool loading isn’t verified.", "muted"));
  if (toolsData.limited) {
    const note = node("p", undefined, "muted");
    note.append(document.createTextNode("Scan incomplete. "), button("View scan findings", () => showView("inventory"), "text-button"));
    context.append(note);
  }
  results.append(context);
  if (tools.length > 1) results.append(node("p", "Scroll for more tools or filter by tool.", "muted matrix-hint"));
  const batchControls = tools.length === 1 ? bulkToolbar(tools[0], toolsData.scope, rows) : null;
  if (batchControls && toolsData.rows.length) results.append(batchControls.element);
  else if (toolsData.rows.length) results.append(node("p", "Choose one tool to preview several skills together.", "muted"));
  const panel = node("section", undefined, "panel matrix-panel");
  if (!rows.length) {
    panel.append(node("p", toolsData.rows.length ? "No skills match these filters." :
      "No saved skills to check yet. Use Find skills to collect one.", "empty"));
    results.append(panel);
    return;
  }
  const scroller = node("div", undefined, "matrix-scroll");
  scroller.tabIndex = 0;
  scroller.setAttribute("role", "region");
  scroller.setAttribute("aria-label", "Scrollable skill and tool status grid");
  const table = node("table", undefined, "matrix");
  table.append(node("caption", "Saved skills by tool"));
  const header = node("thead");
  const columns = node("tr");
  if (batchControls) {
    const column = node("th", "Select");
    column.className = "select-col";
    column.scope = "col";
    columns.append(column);
  }
  const skill = node("th", "Saved skill");
  skill.scope = "col";
  columns.append(skill);
  for (const tool of tools) {
    const column = node("th", labels[tool]);
    column.scope = "col";
    const count = matched.filter(row => row.cells.some(cell => cell.tool === tool && attentionStates.has(cell.state))).length;
    column.append(node("span", count ? count + " to review" : "No flagged skills", "col-count"));
    columns.append(column);
  }
  header.append(columns);
  table.append(header);
  const body = node("tbody");
  for (const row of rows) {
    const line = node("tr");
    if (batchControls) {
      const check = node("input");
      check.type = "checkbox";
      check.className = "bulk-checkbox";
      check.checked = chosenBulk.has(row.id);
      check.setAttribute("aria-label", "Select " + row.id + " for " + labels[tools[0]]);
      const field = node("td", undefined, "select-col");
      field.append(check);
      line.append(field);
      check.addEventListener("change", () => {
        if (check.checked && chosenBulk.size === MAX_BATCH) {
          check.checked = false;
          status("Select up to " + MAX_BATCH + " skills per batch.");
          return;
        }
        if (check.checked) chosenBulk.add(row.id);
        else chosenBulk.delete(row.id);
        status("");
        dismissDetail();
        batchControls.update();
      });
    }
    const name = node("th", row.id);
    name.scope = "row";
    line.append(name);
    for (const tool of tools) {
      const cell = row.cells.find(cell => cell.tool === tool);
      const td = node("td");
      if (cell) {
        const [caption, tone] = cellStates[cell.state];
        const item = button(caption, () => renderToolDetail(row, cell, item), "tool-cell " + tone);
        item.setAttribute("aria-label", row.id + " · " + labels[tool] + " · " + caption);
        td.append(item);
      }
      line.append(td);
    }
    body.append(line);
  }
  table.append(body);
  scroller.append(table);
  panel.append(scroller);
  const controls = pagination(matched.length, rows.length, renderGrid);
  if (controls) {
    const footer = node("div", undefined, "matrix-foot");
    footer.append(controls);
    panel.append(footer);
  }
  results.append(panel);
}

function bulkToolbar(tool, scope, rows) {
  const bar = node("section", undefined, "bulk-bar");
  bar.setAttribute("aria-label", "Bulk placement");
  const count = node("p");
  count.setAttribute("role", "status");
  const clear = button("Clear", () => {
    chosenBulk.clear();
    dismissDetail();
    renderGrid();
    byId("search").focus();
  });
  const selectPage = button("Select this page", () => {
    for (const row of rows) chosenBulk.add(row.id);
    dismissDetail();
    renderGrid();
    document.querySelector(".bulk-bar .primary").focus();
  });
  const open = button("Preview selected", () => {
    const selection = ++selectionRevision;
    const title = node("h2", "Batch preview for " + labels[tool]);
    title.tabIndex = -1;
    const outcome = node("div");
    detail.replaceChildren(title, outcome);
    detail.hidden = false;
    title.focus();
    const submit = ids => {
      const route = ["bulk", tool, scope, ...[...ids].sort().map(pathPart)].join("/");
      preview(route, outcome, "Confirm batch placement", selection, subset => {
        chosenBulk = new Set(subset);
        renderGrid();
        submit(chosenBulk);
      });
    };
    submit(chosenBulk);
  }, "primary");
  const update = () => {
    count.textContent = chosenBulk.size + " selected for " + labels[tool] +
      (scope === "project" ? " · This project" : " · All projects") + " · Max " + MAX_BATCH;
    clear.disabled = open.disabled = chosenBulk.size === 0;
    const unselected = rows.filter(row => !chosenBulk.has(row.id)).length;
    selectPage.disabled = unselected === 0 || chosenBulk.size + unselected > MAX_BATCH;
  };
  update();
  bar.append(count, selectPage, clear, open);
  return { element: bar, update };
}

function renderToolDetail(row, cell, sourceButton) {
  const current = ++selectionRevision;
  const scope = toolsData.scope;
  detail.hidden = false;
  const title = node("h2", row.id + " in " + labels[cell.tool]);
  title.tabIndex = -1;
  const close = button("Close details", () => {
    ++selectionRevision;
    detail.hidden = true;
    detail.replaceChildren();
    sourceButton.focus();
  });
  const heading = node("div", undefined, "page-head");
  heading.append(title, close);
  detail.replaceChildren(heading, node("p", cell.message));
  if (cell.fidelity) detail.append(node("p", "Saved compatibility · " + cell.fidelity, "muted"));
  const kinds = { managed: "Managed copy", shared: "Shared copy", outside: "Observed copy",
    missing: "Expected location", unverified: "Unverified location" };
  if (cell.copies.length) {
    const copies = node("ul", undefined, "facts");
    for (const copy of cell.copies) {
      const item = node("li", kinds[copy.kind] + (copy.owner ? " · " + labels[copy.owner] : ""));
      const location = copy.path || [copy.root, copy.relative_path].filter(Boolean).join(" / ");
      if (location) item.append(node("div", location, "muted"));
      copies.append(item);
    }
    detail.append(copies);
  }
  const controls = node("div", undefined, "actions");
    const outcome = node("div");
  const placement = [pathPart(row.id), cell.via || cell.tool, scope].join("/");
  if (cell.state === "missing" && cell.copies.some(copy => copy.kind !== "missing")) {
    detail.append(node("p", "Another copy was observed. Review it before adding a replacement.", "muted"));
  } else if (["not_seen", "update", "missing"].includes(cell.state)) {
    const label = cell.via ? "Preview updating the shared copy" : "Preview placement";
    const approval = cell.via ? "Confirm update in " + labels[cell.via] : "Confirm placement";
    if (cell.via) detail.append(node("p", "Update the copy managed for " + labels[cell.via] +
      " to avoid creating a second copy for " + labels[cell.tool] + ".", "muted"));
    controls.append(button(label, () => preview("place/item/" + placement, outcome, approval, current), "primary"));
  }
  if (!["not_seen", "incompatible", "unverified"].includes(cell.state)) {
    controls.append(button("Compare " + (cell.via ? "shared copy" : "placement destination"),
      () => showComparison(placement, outcome, current)));
  }
  if (cell.state === "duplicates") controls.append(button("Review duplicate copies", () => showView("duplicates")));
  if (cell.state === "unverified") controls.append(button("Check storage", () => showView("health")));
  detail.append(controls, outcome);
  title.focus();
}

function pagination(total, shown, render) {
  if (total <= PAGE_SIZE) return null;
  const controls = node("div", undefined, "pages");
  const move = increment => {
    offset += increment;
    dismissDetail();
    render();
    (page === "activity" ? byId("title") : byId("search")).focus();
  };
  const previous = button("Previous", () => move(-PAGE_SIZE));
  previous.disabled = offset === 0;
  const next = button("Next", () => move(PAGE_SIZE));
  next.disabled = offset + shown >= total;
  controls.append(previous, node("span", (offset + 1) + "–" + (offset + shown) + " of " + total), next);
  return controls;
}

function dismissDetail() {
  selected = null;
  ++selectionRevision;
  detail.hidden = true;
  detail.replaceChildren();
}

function renderList() {
  const query = byId("search").value.trim().toLowerCase();
  const tool = byId("tool-filter").value;
  const matched = records.filter(row => recordName(row).toLowerCase().includes(query)
    && (!tool || (row.harness || row.tool) === tool));
  const items = matched.slice(offset, offset + PAGE_SIZE);
  const panel = node("div", undefined, "panel");
  const findings = results.querySelector("details");
  if (page === "collection" && records.length) {
    const actions = node("div", undefined, "actions");
    actions.append(button("Create pack", () => renderPackEditor(), "primary"));
    panel.append(actions);
  }
  if (!items.length) {
    panel.append(node("p", page === "duplicates" && !query && !tool
      ? "No duplicate skill copies found." : "No items match."));
    results.replaceChildren(panel);
    if (findings) results.append(findings);
    return;
  }
  const list = node("ul", undefined, "records");
  for (const row of items) {
    const item = node("li");
    const rowButton = button("", () => {
      selected = row;
      for (const rowControl of list.querySelectorAll("button")) rowControl.setAttribute("aria-pressed", "false");
      rowButton.setAttribute("aria-pressed", "true");
      renderDetail(row);
    }, "record");
    rowButton.setAttribute("aria-pressed", String(row === selected));
    rowButton.append(node("strong", recordName(row)));
    const information = row.tool ? labels[row.tool] : row.harness
      ? labels[row.harness] + " · " + (states[row.classification] || "Observed")
      : row.kind.replaceAll("_", " ");
    rowButton.append(node("span", information, "tag"));
    item.append(rowButton);
    list.append(item);
  }
  panel.append(list);
  const controls = pagination(matched.length, items.length, renderList);
  if (controls) panel.append(controls);
  results.replaceChildren(panel);
  if (findings) results.append(findings);
}

function renderDetail(row) {
  const current = ++selectionRevision;
  detail.hidden = false;
  const title = node("h2", recordName(row));
  title.tabIndex = -1;
  detail.replaceChildren(title);
  title.focus();
  if (page === "packs") {
    renderSourcePack(row, current);
    return;
  }
  if (page === "duplicates") {
    detail.append(node("p", row.identical ? "The captured bundles match." : "These copies share a name and have different or unverified contents."));
    const list = node("ul", undefined, "facts");
    for (const copy of row.copies) {
      const path = copy.destination || [copy.root, copy.relative_path].filter(Boolean).join(" / ");
      list.append(node("li", path + (copy.unchanged_managed ? " · Managed and unchanged" : "")));
    }
    detail.append(list);
    if (row.cleanup && configuration.has_collection) {
      const outcome = node("div");
      const operation = ["remove-duplicate", row.cleanup.id, row.tool, row.cleanup.evidence].map(pathPart).join("/");
      detail.append(button("Preview removing the managed duplicate", () => preview(operation, outcome,
        "Remove managed duplicate", current)), outcome);
    } else {
      detail.append(node("p", "Kitrove only offers cleanup when it can verify an unchanged managed copy and matching shared copy.", "muted"));
    }
    return;
  }
  if (page === "inventory") {
    detail.append(node("p", [labels[row.harness], row.scope, row.logical_root, row.source_relative_path].filter(Boolean).join(" · ")));
    if (row.findings.length) detail.append(jsonDetails(row.findings));
    if (!configuration.has_collection) {
      detail.append(node("p", "Run kitrove init to create a collection before collecting skills."));
    } else if (row.observation_id && row.portable_hash && !row.receipt_id) {
      const outcome = node("div");
      detail.append(button("Preview collection", () => preview("collect/" + pathPart(row.observation_id), outcome, "Collect this skill", current)), outcome);
    }
    return;
  }
  if (row.kind === "pack") {
    const details = node("div");
    detail.append(node("p", row.direct_member_count + " direct members"), details);
    api("pack/" + pathPart(row.id)).then(data => {
      if (current !== selectionRevision) return;
      details.append(packContents(data), jsonDetails(data));
      if (data.pack.source.kind === "authored_pack") {
        details.append(button("Edit pack members", () => renderPackEditor(row, data)));
      }
    }).catch(error => { if (current === selectionRevision) details.append(node("p", error.message, "bad")); });
  }
  const tool = node("select");
  for (const [value, label] of Object.entries(labels)) {
    const option = node("option", label);
    option.value = value;
    tool.append(option);
  }
  const toolLabel = node("label", "Destination tool");
  toolLabel.append(tool);
  const scope = node("select");
  for (const [value, label] of [["user", "All projects"], ["project", "This project"]]) {
    if (value === "project" && !configuration.has_project) continue;
    const option = node("option", label);
    option.value = value;
    scope.append(option);
  }
  const scopeLabel = node("label", "Scope");
  scopeLabel.append(scope);
  const outcome = node("div");
  const controls = node("div", undefined, "actions");
  const target = () => [pathPart(row.id), tool.value, scope.value].join("/");
  const clear = () => {
    outcome.replaceChildren();
    delete outcome.dataset.request;
  };
  tool.addEventListener("change", clear);
  scope.addEventListener("change", clear);
  controls.append(button("Preview adding", () => preview(
    "place/" + (row.kind === "pack" ? "pack/" : "item/") + target(), outcome, "Add to tool", current)));
  if (row.kind === "skill") {
    controls.append(button("Compare copies", () => showComparison(target(), outcome, current)));
    controls.append(button("Preview removing", () => preview("remove/" + target(), outcome, "Remove managed copy", current)));
  }
  detail.append(toolLabel, scopeLabel, controls, outcome);
}

function renderPackEditor(row, data) {
  const current = ++selectionRevision;
  const editing = Boolean(data);
  const previous = new Set();
  const candidates = new Map(records.map(item => [item.id, item.kind]));
  if (editing) {
    candidates.delete(data.pack.id);
    for (const component of data.components) {
      if (component.direct) {
        previous.add(component.id);
        candidates.set(component.id, component.kind === "pack" ? "pack" : component.asset_kind);
      }
    }
  } else {
    selected = null;
    for (const control of results.querySelectorAll(".record")) control.setAttribute("aria-pressed", "false");
  }
  const chosen = new Set(previous);
  const choices = [...candidates].sort(([left], [right]) =>
    Number(previous.has(right)) - Number(previous.has(left)) || left.localeCompare(right));
  const title = node("h2", editing ? "Edit pack members" : "Create a pack");
  title.tabIndex = -1;
  const description = node("p", "Group saved items into a pack. Each member keeps its own origin. Adding a pack to a tool is a separate step.");
  const name = node("input");
  name.type = "text";
  name.value = editing ? data.pack.id : "";
  name.readOnly = editing;
  name.autocomplete = "off";
  const nameLabel = node("label", "Pack name");
  nameLabel.append(name);
  const search = node("input");
  search.type = "search";
  search.placeholder = "Find saved items";
  const searchLabel = node("label", "Find members");
  searchLabel.append(search);
  const count = node("p", undefined, "muted");
  count.setAttribute("aria-live", "polite");
  const warning = node("p", undefined, "bad");
  warning.setAttribute("aria-live", "polite");
  const list = node("div");
  const outcome = node("div");
  const changes = () => [
    ...[...chosen].filter(id => !previous.has(id)).map(id => "a:" + id),
    ...[...previous].filter(id => !chosen.has(id)).map(id => "r:" + id),
  ];
  const operation = () => editing
    ? ["pack-update", data.pack.id, data.pack.revision, ...changes()].map(pathPart).join("/")
    : ["pack-create", name.value.trim(), ...[...chosen]].map(pathPart).join("/");
  const approve = button(editing ? "Preview membership update" : "Preview new pack", () =>
    preview(operation(), outcome, editing ? "Save membership changes" : "Create pack", current), "primary");
  const clearPreview = () => {
    delete outcome.dataset.request;
    outcome.replaceChildren();
  };
  const update = () => {
    const changed = changes().length;
    count.textContent = editing
      ? chosen.size + " direct members · " + changed + " membership changes (up to " + MAX_PACK_CHANGES + ")"
      : chosen.size + " selected · Choose up to " + MAX_PACK_CHANGES;
    const validName = /^[a-z0-9][a-z0-9._-]*$/.test(name.value.trim());
    const overlong = validName && operation().length > 4096;
    warning.textContent = overlong ? "These identifiers are too long for a dashboard preview. Use the pack command in your terminal." :
      !editing && name.value && !validName ? "Use lowercase letters, numbers, dots, underscores or hyphens. Start with a letter or number." : "";
    approve.disabled = !validName || !chosen.size || !changed || overlong;
  };
  let start = 0;
  const renderChoices = () => {
    const query = search.value.trim().toLowerCase();
    const matches = choices.filter(([id]) => id.toLowerCase().includes(query));
    const visible = matches.slice(start, start + PAGE_SIZE);
    list.replaceChildren();
    if (!visible.length) list.append(node("p", "No saved items match.", "muted"));
    for (const [id, kind] of visible) {
      const label = node("label", undefined, "pack-member");
      const check = node("input");
      check.type = "checkbox";
      check.checked = chosen.has(id);
      check.addEventListener("change", () => {
        if (check.checked) chosen.add(id);
        else chosen.delete(id);
        if (changes().length > MAX_PACK_CHANGES) {
          check.checked = !check.checked;
          if (check.checked) chosen.add(id);
          else chosen.delete(id);
          warning.textContent = "Review up to " + MAX_PACK_CHANGES + " membership changes at a time.";
          return;
        }
        clearPreview();
        update();
      });
      label.append(check, node("span", id + " · " + kind.replaceAll("_", " ") +
        (previous.has(id) ? " · Current member" : "")));
      list.append(label);
    }
    if (matches.length > PAGE_SIZE) {
      const controls = node("div", undefined, "pages");
      const move = step => {
        start += step;
        renderChoices();
        search.focus();
      };
      const back = button("Previous members", () => move(-PAGE_SIZE));
      back.disabled = start === 0;
      const next = button("Next members", () => move(PAGE_SIZE));
      next.disabled = start + visible.length >= matches.length;
      controls.append(back, node("span", (start + 1) + "–" + (start + visible.length) + " of " + matches.length), next);
      list.append(controls);
    }
  };
  name.addEventListener("input", () => {
    clearPreview();
    update();
  });
  search.addEventListener("input", () => {
    start = 0;
    renderChoices();
  });
  const actions = node("div", undefined, "actions");
  actions.append(approve, button("Cancel", () => editing ? renderDetail(row) : dismissDetail()));
  detail.hidden = false;
  detail.replaceChildren(title, description, nameLabel, searchLabel, count, list, warning, actions, outcome);
  renderChoices();
  update();
  title.focus();
}

let requestNumber = 0;
function begin(outcome) {
  const value = String(++requestNumber);
  outcome.dataset.request = value;
  outcome.replaceChildren(node("p", "Reading local files…", "muted"));
  return value;
}
function active(outcome, selection, request) {
  return selection === selectionRevision && outcome.dataset.request === request;
}

async function showComparison(target, outcome, selection) {
  const stamp = begin(outcome);
  try {
    const data = await api("review/" + target);
    if (!active(outcome, selection, stamp)) return;
    const status = {
      current: "Neither copy changed since placement.", saved_changed: "Only the saved skill changed.",
      tool_changed: "Only the tool copy changed.", both_changed: "Both copies changed. Kitrove won’t choose one for you.",
      absent: "No copy at this destination.", missing: "The managed copy is missing.",
      unmanaged: "This copy is outside Kitrove’s management.", unverified: "Kitrove couldn’t verify this copy or its ownership.",
    };
    outcome.replaceChildren(node("h3", status[data.state]), node("p", data.destination, "muted"));
    if (data.excerpt && (data.excerpt.tool.lines.length || data.excerpt.saved.lines.length)) {
      const comparison = node("div", undefined, "diff-columns");
      for (const [label, part] of [["Tool copy", data.excerpt.tool], ["Saved skill", data.excerpt.saved]]) {
        const side = node("section");
        side.append(node("h3", label), node("pre", part.lines.join("\n") || "(no lines here)"));
        if (part.omitted) side.append(node("p", part.omitted + " more changed lines", "muted"));
        comparison.append(side);
      }
      outcome.append(node("p", "Changed excerpt starts at line " + data.excerpt.start + ".", "muted"), comparison);
    } else if (data.excerpt && !data.supporting_changes) {
      outcome.append(node("p", "No text differences in the skill document."));
    } else if (data.supporting_changes !== null && data.supporting_changes !== undefined && !data.excerpt) {
      outcome.append(node("p", "A safe, bounded text excerpt isn’t available. Review the files locally.", "muted"));
    }
    if (data.supporting_changes) outcome.append(node("p", data.supporting_changes + " supporting files differ.", "muted"));
    const controls = node("div", undefined, "actions");
    const planned = node("div");
    if (["saved_changed", "missing", "absent"].includes(data.state)) controls.append(button("Preview adding the saved version", () =>
      preview("place/item/" + target, planned, "Confirm placement", selection)));
    if (data.can_collect_edit) controls.append(button("Preview bringing the tool edit back", () =>
      preview("collect-edit/" + target, planned, "Confirm collection update", selection)));
    else if (data.state === "tool_changed" || data.state === "both_changed") {
      outcome.append(node("p", "This placement used an earlier collection revision. Compare the copies here or review the files locally. Kitrove won’t replace either copy.", "muted"));
    }
    controls.append(button("Leave copies as they are", () => {
      delete planned.dataset.request;
      planned.replaceChildren(node("p", "No changes made."));
    }));
    outcome.append(controls, planned);
  } catch (error) {
    if (active(outcome, selection, stamp)) outcome.replaceChildren(node("p", error.message, "bad"));
  }
}

function packContents(inspection, previous) {
  const contents = node("section");
  const list = node("ul", undefined, "facts preview-list");
  const old = new Map((previous?.components || []).map(item => [item.id, item.revision]));
  for (const item of inspection.components) {
    const line = node("li");
    const labels = [item.id, item.asset_kind || "pack"];
    if (previous !== undefined) {
      labels.push(!old.has(item.id) ? "New" : old.get(item.id) === item.revision ? "Unchanged" : "Changed");
    }
    line.append(node("strong", labels.join(" · ")));
    const member = inspection.member_details?.[item.id];
    if (member) appendPackMemberDetails(line, member, item.compatibility || {});
    old.delete(item.id);
    list.append(line);
  }
  for (const id of old.keys()) list.append(node("li", id + " · Not in the source revision"));
  contents.append(node("h3", "Pack contents"), list,
    node("p", "Declarations describe captured content. License validity, installed requirements and trust are separate checks.", "muted"));
  return contents;
}

function appendPackMemberDetails(line, member, compatibility) {
  line.append(node("div", member.content_class.replaceAll("_", " ") +
    (member.required_bindings.length ? " · Local bindings: " + member.required_bindings.join(", ") : ""), "muted breakable"));
  const fields = member.declarations;
  if (fields.status === "verified_portable") {
    line.append(node("div", "Declared license: " + (fields.license ?? "Not declared"), "breakable"),
      node("div", "Declared environment: " + (fields.compatibility ?? "Not declared"), "breakable"));
  } else {
    const reasons = {
      no_portable_skill: "no supported portable skill",
      unavailable: "metadata not available within inspection limits",
      inspection_limit: "inspection limit"
    };
    line.append(node("div", "License and environment: Unknown (" + reasons[fields.status] + ")", "muted"));
  }
  if (Object.keys(compatibility).length) {
    line.append(node("div", Object.entries(compatibility).map(([tool, value]) =>
      (labels[tool] || tool) + " " + value.fidelity).join(" · "), "muted"));
  }
  if (member.origins.length) {
    const origins = node("details");
    origins.append(node("summary", "Recorded member origins"));
    for (const origin of member.origins) {
      origins.append(node("div", origin.variant + " · " + origin.source + (origin.scope ? " (" + origin.scope + ")" : ""), "breakable"),
        node("div", "Source revision: " + origin.revision, "muted breakable"),
        node("div", "Exact source hash: " + origin.exact_source_hash, "muted breakable"));
    }
    line.append(origins);
  } else {
    line.append(node("div", "Member origins: Unknown", "muted"));
  }
}

async function renderSourcePack(row, selection) {
  const content = node("div");
  detail.append(content);
  const stamp = begin(content);
  const key = pathPart(row.id) + "/" + pathPart(row.revision);
  try {
    const data = await api("pack-source/" + key);
    if (!active(content, selection, stamp)) return;
    const current = data.local;
    const incoming = data.incoming;
    const source = row.source.repository || row.source.path || row.source.harness || row.source.kind.replaceAll("_", " ");
    content.replaceChildren(node("p", "Pack source · " + configuration.pack_source.location, "breakable"),
      node("p", "Recorded origin · " + source, "muted breakable"),
      node("p", "Exact revision · " + row.revision, "muted breakable"));
    if (row.required_bindings.length) {
      content.append(node("p", row.required_bindings.length + " named bindings require local configuration.", "muted"));
    }
    content.append(packContents(incoming, current));
    if (current) {
      content.append(node("p", current.pack.revision === row.revision ? "This exact revision is already saved." :
        "A different revision is saved. This review does not replace it. Use collection sync or the supported pack rollback workflow when appropriate.", "muted"));
      return;
    }
    const outcome = node("div");
    content.append(button("Preview saving this revision", () => preview("pack-intake/" + key, outcome,
      "Save pack to collection", selection), "primary"), outcome);
  } catch (error) {
    if (active(content, selection, stamp)) content.replaceChildren(node("p", error.message, "bad"));
  }
}

async function preview(operation, outcome, confirmation, selection, previewSubset) {
  const stamp = begin(outcome);
  try {
    const plan = await api("preview/" + operation);
    if (!active(outcome, selection, stamp)) return;
    const isBulk = plan.operation === "bulk_placement";
    if (!isBulk && (plan.phase === "blocked" || plan.status === "blocked")) {
      outcome.replaceChildren(node("p", plan.message || "Kitrove blocked this plan.", "bad"), jsonDetails(plan));
      return;
    }
    const digest = plan.batch_digest || plan.plan_digest;
    const details = jsonDetails(plan);
    const heading = node("h3", isBulk ? (digest ? "Changes to review" : "No changes made") : "Preview", "preview-heading");
    const explanation = node("p", digest ? "Review the exact changes below. Your files change only after you confirm." : "");
    const approve = button(confirmation, async () => {
      approve.disabled = true;
      try {
        const result = await api("confirm/" + operation + "/" + pathPart(digest), "POST");
        const message = result.history_warning || "Confirmed changes completed.";
        if (active(outcome, selection, stamp)) await load(message);
        else status(message + " Refresh to see the current files.");
      } catch (error) {
        if (active(outcome, selection, stamp)) outcome.replaceChildren(node("p", error.message, "bad"));
        else status(error.message, true);
      }
    }, "primary");
    const summary = isBulk ? bulkSummary(plan, previewSubset) : planSummary(plan);
    details.open = !summary.childElementCount;
    outcome.replaceChildren(heading, explanation, summary, details);
    if (digest) outcome.append(approve);
  } catch (error) {
    if (active(outcome, selection, stamp)) outcome.replaceChildren(node("p", error.message, "bad"));
  }
}

function bulkSummary(plan, previewSubset) {
  const summary = node("div");
  if (plan.status === "blocked") {
    summary.append(node("p", "This selection can’t be approved as a batch.", "bad"));
    if (plan.conflict) summary.append(node("p", plan.conflict, "muted"));
  }
  for (const [title, entries] of [["Needs review", plan.review], ["No changes needed", plan.skipped]]) {
    if (!entries.length) continue;
    const list = node("ul", undefined, "facts preview-list");
    for (const entry of entries) {
      const item = node("li");
      item.append(node("strong", entry.id), node("div", entry.reason, "muted"));
      list.append(item);
    }
    summary.append(node("h3", title), list);
  }
  if (plan.plan) summary.append(planSummary(plan.plan));
  if (plan.status === "blocked" && plan.eligible.length && previewSubset) {
    const count = plan.eligible.length;
    summary.append(button("Preview " + count + " without blockers", () => previewSubset(plan.eligible)));
  }
  return summary;
}

function planSummary(plan) {
  const summary = node("div");
  if (plan.status === "ready" && Number.isInteger(plan.upload_objects)) {
    summary.append(node("p", plan.upload_objects + " objects to upload · " + plan.download_objects + " to download"));
    for (const [key, label] of [["items", "Saved items"], ["packs", "Packs"], ["profiles", "Profiles"]]) {
      if (!plan[key]?.length) continue;
      const list = node("ul", undefined, "facts preview-list");
      for (const row of plan[key]) list.append(node("li", row.name + " · Local: " + row.local + " · Shared: " + row.remote));
      summary.append(node("h3", label), list);
    }
  } else if (plan.operation === "pack_create_plan" || plan.operation === "pack_update_plan") {
    summary.append(node("p", (plan.operation === "pack_create_plan" ? "Create " : "Update ") +
      plan.pack.id + " with " + plan.members.length + " direct members. This changes the saved pack only."));
    for (const [label, members] of [["Add members", plan.added_members], ["Remove members", plan.removed_members],
      ["Also update parent packs", plan.affected_packs.filter(pack => pack.pack_id !== plan.pack.id).map(pack => pack.pack_id)]]) {
      if (!members.length) continue;
      const list = node("ul", undefined, "facts preview-list");
      for (const member of members) list.append(node("li", member));
      summary.append(node("h3", label), list);
    }
  } else if (plan.operation === "pack_adopt_plan") {
    summary.append(node("p", "Save " + plan.pack_id + " and its verified contents to the collection. This doesn’t place anything in your tools."),
      node("p", "Exact revision · " + plan.pack_revision, "muted"));
  } else if (plan.operation === "adopt" || plan.operation === "update_adoption") {
    const list = node("ul", undefined, "facts");
    for (const [tool, result] of Object.entries(plan.fidelity)) {
      list.append(node("li", labels[tool] + " · " + result.fidelity.replaceAll("_", " ") +
        (result.reason_codes.length ? " (" + result.reason_codes.join(", ") + ")" : "")));
    }
    if (plan.component_changes) {
      summary.append(node("p", "Update the saved skill. Portable version " + plan.component_changes.portable + "."),
        node("p", Object.entries(plan.component_changes.native).map(([tool, value]) => labels[tool] + " " + value).join(" · "), "muted"));
    } else summary.append(node("p", "Save " + plan.asset_id + " to the collection. Original files stay in place."));
    summary.append(list);
  } else {
    if (plan.keep_shared_copy) {
      summary.append(node("p", "Keep the matching shared copy at " + plan.keep_shared_copy,
        "breakable"));
    }
    const rows = plan.items || [plan];
    const dispositions = { install: "Add", managed_update: "Update", no_op: "Already current",
      restore: "Restore missing copy", remove: "Remove" };
    const destinations = node("ul", undefined, "facts preview-list");
    for (const row of rows) {
      const path = row.destination || row.relative_destination;
      if (!path) continue;
      const item = node("li", [row.asset_id, labels[row.target] || row.target,
        row.operation === "remove_skill" ? "Remove" :
          dispositions[row.disposition] || row.disposition?.replaceAll("_", " ")].filter(Boolean).join(" · "));
      item.append(node("div", path, "muted"));
      destinations.append(item);
    }
    for (const row of plan.shared_skills || []) {
      destinations.append(node("li", row.asset_id + " · " + labels[row.target] +
        " already finds the matching shared copy at " + row.destination));
    }
    if (destinations.childElementCount) summary.append(destinations);
  }
  return summary;
}

function renderHealth(data) {
  const current = revision;
  const panel = node("div", undefined, "panel");
  const list = node("ul", undefined, "facts");
  for (const check of data.checks) {
    const label = [check.role, check.stage, states[check.status] || check.status].filter(Boolean).join(" · ").replaceAll("_", " ");
    list.append(node("li", label));
  }
  panel.append(node("h2", "Storage checks"), node("p", "Read-only inspection. Write access and lock availability were not tested."), list, jsonDetails(data));
  const trust = node("section");
  trust.append(node("h2", "Local script decisions"));
  panel.append(trust);
  results.replaceChildren(panel);
  api("trust").then(data => {
    if (current === revision) trust.append(jsonDetails(data));
  }).catch(error => {
    if (current === revision) trust.append(node("p", error.message, "bad"));
  });
}

function renderSharing() {
  const panel = node("div", undefined, "panel");
  const current = selectionRevision;
  const outcome = node("div");
  const remote = configuration.sync_remote;
  panel.append(node("h2", "Connect this collection"));
  panel.append(node("p", "On another computer, initialize a local collection, then choose the same Kitrove backend. Review what will move before confirming. This doesn’t add anything to your AI tools."));
  if (configuration.has_collection && remote) {
    const names = { folder: "Shared folder", https: "Git over HTTPS", ssh: "Git over SSH" };
    const name = remote.kind === "folder" ? "folder" : "Git";
    panel.append(node("h3", names[remote.kind]), node("pre", remote.location));
    if (remote.terminal) panel.append(node("p", "If Git asks for credentials, respond in the terminal that started Kitrove.", "muted"));
    if (remote.kind === "ssh") panel.append(node("p", "SSH uses the local agent and the known-hosts file you selected.", "muted"));
    panel.append(button("Preview " + name + " sync", () => preview("sync", outcome, "Confirm " + name + " sync", current), "primary"), outcome);
  } else {
    panel.append(node("p", "Select an existing Kitrove backend in the terminal. These options do not create a Git repository."),
      node("pre", [
        "kitrove ui --sync-folder /path/to/shared-folder",
        "kitrove ui --git https://example.com/team/kitrove.git",
        "kitrove ui --ssh ssh://git@example.com/team/kitrove.git --known-hosts ~/.ssh/known_hosts",
      ].join("\n")));
  }
  const tasks = [
    ["Review script trust", "Grant or deny trust for an exact bundle on this computer.", "kitrove trust --help"],
    ["Recover retained files", "Inspect storage before approving any recovery changes.", "kitrove doctor"],
  ];
  for (const [title, explanation, command] of tasks) panel.append(node("h2", title), node("p", explanation), node("pre", command));
  results.replaceChildren(panel);
}

for (const control of document.querySelectorAll("[data-page]")) {
  control.addEventListener("click", () => showView(control.dataset.page));
}
for (const [value, label] of Object.entries(labels)) {
  const option = node("option", label);
  option.value = value;
  byId("tool-filter").append(option);
}
for (const field of [byId("search"), byId("tool-filter"), byId("status-filter")]) {
  field.addEventListener("input", () => {
    offset = 0;
    if (field.id === "tool-filter") chosenBulk.clear();
    dismissDetail();
    if (page === "tools") renderGrid();
    else renderList();
  });
}
byId("scope-filter").addEventListener("change", () => load());
byId("refresh").addEventListener("click", () => load());
document.querySelector(".skip").addEventListener("click", event => {
  event.preventDefault();
  byId("title").focus();
});
api("session").then(data => {
  configuration = data;
  byId("version").textContent = "On this computer · " + data.version;
  return showView("overview", false);
}).catch(error => status(error.message, true));
