// Everything shown here comes from somebody's source code, so it is always added as text,
// never as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";

function h(tag, props = {}, ...kids) {
  const [name, ...classes] = tag.split(".");
  const el = document.createElement(name || "div");
  if (classes.length) el.className = classes.join(" ");
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "style") el.style.cssText = v;
    else if (v !== null && v !== undefined && v !== false) el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
  return el;
}
function s(tag, props = {}, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  el.append(...kids);
  return el;
}
// `code` in a sentence becomes <code>
const rich = (text) => text.split("`").map((part, i) => (i % 2 ? h("code", {}, part) : part));
const sentence = (words) =>
  words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`;

let report = null, jobId = null, proof = null, tab = "attack";
const PLURAL = {
  AADHAAR: "Aadhaar numbers", PAN: "PAN numbers", BANK_ACCOUNT: "bank accounts", CARD: "card numbers",
  UPI: "UPI IDs", MOBILE: "mobile numbers", EMAIL: "emails", DOB: "dates of birth", ADDRESS: "addresses",
  NAME: "names", PIN_CODE: "PIN codes", IFSC: "IFSC codes", GSTIN: "GSTINs", IP_ADDRESS: "IP addresses",
  DEVICE_ID: "device IDs",
};
const TABS = [["attack", "Attack"], ["map", "Data map"], ["findings", "Findings"], ["duties", "DPDP duties"]];

// ------------------------------------------------------------------ start

async function setup() {
  const { demos, missing } = await (await fetch("/api/setup")).json();
  $("demos").replaceChildren(...demos.map((d) =>
    h("button.demo", { type: "button", onclick: () => start(d.id, d.name) },
      h("b", {}, d.name), h("span", {}, `${d.about}, ${d.stack}`))));
  if (missing) {
    $("missing").textContent = `The database sandbox is not ready: ${missing}.`;
    $("missing").hidden = false;
  }
}

function show(id) {
  for (const x of ["start", "progress", "report"]) $(x).hidden = x !== id;
  const away = $("scene").hidden;
  $("scene").hidden = id === "report";
  $("story").hidden = id !== "start";
  if (id !== "report") goHome(away);
  $("tabs").hidden = id !== "report";
  scrollTo(0, 0);
}

async function start(source, name) {
  $("formerror").hidden = true;
  $("progresstitle").textContent = `On the case: ${name || source.replace(/^https:\/\/github\.com\//, "")}`;
  $("appname").textContent = "";
  $("log").replaceChildren();
  show("progress");
  const response = await fetch("/api/audits", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ source }),
  });
  jobId = (await response.json()).id;
  const events = new EventSource(`/api/audits/${jobId}/events`);
  // The audit often finishes in two seconds. Show one step at a time so people can read them;
  // the time in the report is the real one.
  let last = Promise.resolve();
  const inTurn = (fn, ms) => { last = last.then(fn).then(() => new Promise((ok) => setTimeout(ok, ms))); };
  events.onmessage = (e) => inTurn(() => $("log").append(h("li", {}, JSON.parse(e.data).text)), 420);
  events.addEventListener("end", (e) => { events.close(); inTurn(() => finish(JSON.parse(e.data)), 0); });

  async function finish({ state, error }) {
    if (state === "failed") {
      show("start");
      $("formerror").textContent = error;
      $("formerror").hidden = false;
      return;
    }
    report = await (await fetch(`/api/audits/${jobId}`)).json();
    proof = null;
    open("attack");
  }
}

function open(name) {
  tab = name;
  $("appname").textContent = [report.name, ...report.stack].join(" · ");
  $("tabs").replaceChildren(...TABS.map(([id, label]) =>
    h("button", { type: "button", role: "tab", "aria-selected": String(id === tab), onclick: () => open(id) },
      id === "findings" ? `${label} (${report.issues.length})` : label)));
  $("report").replaceChildren(...{ attack: attackView, map: mapView, findings: findingsView, duties: dutiesView }[tab]());
  show("report");
}

// ----------------------------------------------------------------- attack

function attackView() {
  const open = report.stores.filter((x) => x.status === "stranger");
  const inside = report.stores.filter((x) => x.status === "member");
  const x = report.exposure;
  let words;
  if (report.leaked.length) {
    const names = report.leaked.map((e) => PLURAL[e]);
    const few = names.length > 4 ? [...names.slice(0, 3), `${names.length - 3} more kinds of data`] : names;
    words = ["A stranger can read ", h("em", {}, sentence(few)), ` from ${report.name}`];
  } else if (open.length) {
    words = ["A stranger can open ", h("em", {}, "private files"), ` in ${report.name}`];
  } else if (inside.length) {
    words = ["Any signed-in user can read ", h("em", {}, "other people’s data"), ` in ${report.name}`];
  } else if (report.stores.length) {
    words = [h("em", {}, "We could not steal"), ` any personal data from ${report.name}’s database`];
  } else {
    words = [report.stack.length ? `${report.name} uses ${report.stack.join(" and ")}, but its database setup is not in this folder` : `${report.name} does not use Supabase or Firebase, so we only checked its code`];
  }
  const good = !open.length && !inside.length;
  const verdict = h(`div.verdict${good ? ".good" : ""}`, {},
    h("h1", {}, ...words),
    h("div.tally", {},
      x.columns ? h(`div${x.stranger ? ".hot" : ""}`, {}, h("b", {}, `${x.stranger} of ${x.columns}`), "personal data columns open to strangers") : null,
      x.member ? h("div", {}, h("b", {}, x.member), "more open to any signed-in user") : null,
      h("div", {}, h("b", {}, report.seconds < 1 ? "under 1s" : `${Math.round(report.seconds)}s`), "to audit this app")));

  const order = { stranger: 0, member: 1, unsure: 2, safe: 3 };
  const kinds = Object.keys(report.labels);  // worst first
  const worst = (x) => (x.elements.length ? Math.min(...x.elements.map((e) => kinds.indexOf(e))) : 99);
  const stores = [...report.stores].sort((a, b) => order[a.status] - order[b.status] || worst(a) - worst(b));
  if (!stores.length) return [verdict, limits()];
  const loot = h("div.loot", { "aria-live": "polite" });
  const LABEL = { stranger: "Open", member: "Members", unsure: "Unclear", safe: "Safe" };
  const buttons = stores.map((store) => h("button", { type: "button", "aria-pressed": "false", onclick: () => pick(store) },
    h("span.name", {}, store.name), h(`span.state.${store.status}`, {}, LABEL[store.status]),
    h("small", {}, store.kind === "files" ? "uploaded files"
      : store.elements.length ? store.elements.map((e) => report.labels[e]).slice(0, 3).join(", ") : "no personal data")));
  function pick(store) {
    buttons.forEach((b, i) => b.setAttribute("aria-pressed", String(stores[i] === store)));
    loot.replaceChildren(...lootFor(store));
  }
  pick(stores[0]);

  const after = h("div");
  const closing = h("div.closing");
  if (report.fixable) {
    const button = h("button.primary", { type: "button", onclick: () => fix(button, after) }, "Fix it and attack again");
    closing.append(button, h("p", {}, "DataTrail writes the fix, applies it to a fresh copy and repeats the same attack."));
    if (proof) { button.hidden = true; after.append(proofView()); }
  }
  return [verdict, h("div.attack", {}, h("div.targets", {}, ...buttons), loot), closing, after, limits()];
}

function lootFor(store) {
  const asked = store.engine === "sandbox" ? `GET /rest/v1/${store.name}?select=*` : `read ${store.name}/*`;
  if (store.kind === "files") {
    return [h("div.request", {}, "GET ", h("b", {}, `/storage/v1/object/public/${store.name}/…`), "  not logged in"),
      h("div.answer", {}, "Every uploaded file can be opened by anyone with its address"),
      h("p.fake", {}, "Found from the app’s storage settings. No file was opened.")];
  }
  const who = store.status === "member" ? "signed in as an ordinary user" : "not logged in";
  const out = [h("div.request", {}, h("b", {}, asked), `  ${who}`)];
  const simulated = store.engine !== "sandbox";
  if (store.status === "unsure") {
    out.push(h("div.answer", {}, "We could not tell who can read this"),
      h("p.fake", {}, "The reason is listed under “What we could not check”. Look at this one by hand."));
    return out;
  }
  if (store.status === "safe") {
    const held = store.elements.length;
    out.push(h("div.answer", {}, held ? "No one else’s data came back" : "Nothing personal in here"));
    out.push(h("p.fake", {}, !held
      ? "We checked the column names. Public tables like this are fine."
      : simulated ? "The rules refuse strangers and other members." : `Holds ${sentence(store.elements.map((e) => PLURAL[e]))}. The database refused a stranger and another signed-in user.`));
    return out;
  }
  const rows = store.status === "stranger" ? store.stranger_rows : store.member_rows;
  const can = (store.status === "stranger" ? store.stranger_write : store.member_write) ? ", and we could change or delete them" : "";
  out.push(h("div.answer", {}, simulated
    ? `The rules say yes${can ? ", to reading, changing and deleting" : ""}`
    : `${rows} people’s records came back${can}`));
  if (store.sample) {
    const { columns, personal, rows: data } = store.sample;
    out.push(h("div.scroll", {}, h("table", {},
      h("thead", {}, h("tr", {}, ...columns.map((c) => h("th", {}, c)))),
      h("tbody", {}, ...data.map((r, i) => h("tr", { style: `animation-delay:${i * 90}ms` },
        ...r.map((v, j) => h(`td${personal.includes(columns[j]) ? ".personal" : ""}`, { title: v ?? "" }, v ?? ""))))))));
  }
  out.push(h("p.fake", {}, simulated
    ? "Tested with DataTrail’s rules simulator. The records shown are invented examples."
    : "These people are invented. The app’s real users were never touched."));
  return out;
}

async function fix(button, after) {
  button.disabled = true;
  button.textContent = "Rebuilding and attacking again…";
  const response = await fetch(`/api/audits/${jobId}/fix`, { method: "POST" });
  if (!response.ok) {
    button.disabled = false;
    button.textContent = "Try the fix again";
    after.replaceChildren(h("p.error", {}, (await response.json()).detail));
    return;
  }
  proof = await response.json();
  button.hidden = true;
  after.replaceChildren(proofView());
  after.firstChild.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
}

function proofView() {
  const all = proof.closed === proof.results.length;
  const attacked = proof.results.some((r) => r.unit.startsWith("people"));
  const most = Math.max(...proof.results.map((r) => Math.max(r.before, r.after)), 1);
  const meter = (n, r) => {
    const bar = h(`i${n ? "" : ".zero"}`, { style: n ? "width:0" : "" });
    if (n) requestAnimationFrame(() => requestAnimationFrame(() => {
      bar.style.width = `${r.unit.startsWith("people") ? 8 + 62 * n / most : 40}%`;
    }));
    return h("div.meter", {}, bar, h("b", {}, r.unit.startsWith("people") ? `${n} people` : n ? "open" : "closed"));
  };
  return h("section.proof", {},
    all ? h("div.stamp", { "aria-hidden": "true" }, "Case closed") : null,
    h("h2", {}, all ? `${attacked ? "Same attack, nothing stolen" : "Same tests on the new rules"}: all ${proof.closed} holes closed`
      : `${proof.closed} of ${proof.results.length} holes closed. The rest need a person to decide.`),
    h("div.colhead", {}, h("span", {}, "Where"), h("span", {}, "Before the fix"), h("span", {}, "After the fix"), h("span", {}, "Does the app still work?")),
    ...proof.results.map((r) => h("div.hole", {},
      h("span.name", {}, r.store.replace(/^files:/, "")), meter(r.before, r), meter(r.after, r),
      h(r.owner_ok ? "span.ok" : "span", {}, r.owner_ok ? "Owners still see their own data" : r.owner_ok === false ? "Owners lost access, check this one" : r.store.startsWith("files:") ? "Use signed links from now on" : "Follows the tables under it"))),
    ...proof.errors.map((e) => h("p.error", {}, `Could not apply: ${e.statement} (${e.error})`)),
    ...proof.files.map((f) => h("div", {},
      h("div.filehead", {}, h("span.mono", {}, f.name),
        h("button.plain", { type: "button", onclick: () => save(f) }, "Download")),
      h("pre.file", { tabindex: "0" }, f.text))));
}

function save(file) {
  const url = URL.createObjectURL(new Blob([file.text], { type: "text/plain" }));
  h("a", { href: url, download: file.name.split("/").pop() }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function limits() {
  if (!report.limits.length) return "";
  return h("div.limits", {}, h("h2", {}, "What we could not check"),
    h("ul", {}, ...report.limits.map((l) => h("li", {}, ...rich(l)))));
}

// -------------------------------------------------------------------- map

function mapView() {
  const g = report.graph;
  const head = h("div.maphead", {}, h("h1", {}, "Where each person’s data goes"),
    h("div.legend", {},
      h("span", { style: "--c:var(--thread)" }, "Open to strangers"),
      h("span", { style: "--c:var(--amber)" }, "Open to members, or in a log"),
      h("span", { style: "--c:var(--outer)" }, "Another company"),
      h("span", { style: "--c:var(--safe)" }, "Protected")));
  if (!g.links.length) return [head, h("div.trail", {}, h("p", {}, "We found no personal data moving through this app’s code."))];

  const weight = { stranger: 0, member: 1, log: 2, company: 3, unsure: 4, unknown: 4, safe: 5 };
  const ends = [...g.ends].sort((a, b) => weight[a.status] - weight[b.status]);
  const endOf = Object.fromEntries(ends.map((e) => [e.id, e]));
  const files = [...g.files].sort((a, b) => mean(a) - mean(b));
  function mean(file) {
    const at = g.links.filter((l) => l.file === file).map((l) => ends.indexOf(endOf[l.end]));
    return at.reduce((x, y) => x + y, 0) / at.length;
  }
  const W = 1240, GAP = 45, H = Math.max(g.elements.length, files.length, ends.length) * GAP + 46;
  const place = (n, i) => 62 + (H - 62) * (i + 0.5) / n - 12;
  const cols = [{ x: 8, w: 190 }, { x: 420, w: 330 }, { x: 980, w: 252 }];
  const y = {};
  g.elements.forEach((e, i) => { y[`e:${e}`] = place(g.elements.length, i); });
  files.forEach((f, i) => { y[`f:${f}`] = place(files.length, i); });
  ends.forEach((e, i) => { y[`d:${e.id}`] = place(ends.length, i); });

  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "group", "aria-label": "Map of personal data from type, through code files, to where it ends up" });
  ["What the app collects", "Code that handles it", "Where it ends up"].forEach((t, i) =>
    svg.append(Object.assign(s("text", { x: cols[i].x, y: 24, class: "col" }), { textContent: t })));
  const trail = h("div.trail", { "aria-live": "polite" });
  const bend = (x1, y1, x2, y2) => `M${x1} ${y1}C${(x1 + x2) / 2} ${y1} ${(x1 + x2) / 2} ${y2} ${x2} ${y2}`;
  const drawn = [];
  for (const l of g.links) {
    const end = endOf[l.end], ye = y[`e:${l.element}`], yf = y[`f:${l.file}`], yd = y[`d:${l.end}`];
    const d = bend(cols[0].x + cols[0].w, ye, cols[1].x, yf) + `L${cols[1].x + cols[1].w} ${yf}` +
      bend(cols[1].x + cols[1].w, yf, cols[2].x, yd).replace("M", "L");
    const path = s("path", { d, class: `link ${end.status}`, onclick: () => select((k) => k === l) });
    drawn.push([l, path]);
    svg.append(path);
  }
  const nodes = [];
  function node(key, col, label, cls, sub, test) {
    const { x, w } = cols[col], top = y[key] - 18;
    const short = label.length > (col === 1 ? 37 : 26) ? "…" + label.slice(-(col === 1 ? 36 : 25)) : label;
    const g0 = s("g", { class: `node ${cls}`, tabindex: "0", role: "button", "aria-label": label,
      onclick: () => select(test), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(test); } } },
      s("rect", { x, y: top, width: w, height: 36, rx: 8 }),
      Object.assign(s("text", { x: x + 13, y: y[key] + 5 }), { textContent: short }));
    if (sub) g0.append(Object.assign(s("text", { x: x + w - 12, y: y[key] + 5, class: "sub", "text-anchor": "end" }), { textContent: sub }));
    nodes.push([g0, test]);
    svg.append(g0);
  }
  g.elements.forEach((e) => node(`e:${e}`, 0, report.labels[e], "", "", (l) => l.element === e));
  files.forEach((f) => node(`f:${f}`, 1, shortName(f), "file", f.endsWith(".sql") ? "database setup" : "", (l) => l.file === f));
  ends.forEach((e) => node(`d:${e.id}`, 2, e.label, e.status, e.kind, (l) => l.end === e.id));

  let current = null;
  function select(test) {
    const on = current && drawn.every(([l]) => test(l) === current(l)) ? null : test;
    current = on;
    const hit = on ? g.links.filter(on) : [];
    for (const [l, path] of drawn) {
      path.classList.toggle("dim", Boolean(on) && !on(l));
      path.classList.toggle("on", Boolean(on) && on(l));
    }
    for (const [el, nodeTest] of nodes) {
      const touched = !on || hit.some(nodeTest);
      el.classList.toggle("dim", !touched);
      el.classList.toggle("on", Boolean(on) && hit.length > 0 && hit.every(nodeTest));
    }
    if (!on) {
      trail.replaceChildren(h("h2", {}, "Follow one trail"), h("p", {}, "Choose any box or line to see the exact steps, file by file."));
      return;
    }
    const best = [...hit].sort((a, b) => weight[endOf[a.end].status] - weight[endOf[b.end].status] || b.path.length - a.path.length)[0];
    trail.replaceChildren(
      h("h2", {}, `${report.labels[best.element]} to ${endOf[best.end].label}${hit.length > 1 ? `, one of ${hit.length} trails here` : ""}`),
      stepList(best.path));
  }
  select(null);
  return [head, trail, h("div.map", {}, svg), limits()];
}

// "src/pages/Kyc.tsx" -> "Kyc.tsx", but keep the folder when the name alone says little
function shortName(file) {
  const parts = file.split("/");
  const name = parts.pop().replace(/^\d{8,14}_/, "");
  return /^(index|route|page|layout)\./.test(name) && parts.length ? `${parts.pop()}/${name}` : name;
}

const stepList = (path) => h("ol.steps", {}, ...path.map((p) =>
  h("li", {}, h("div", {}, h("b", {}, p.label), h("small", {}, `${p.file.split("/").pop()}:${p.line}`)))));

// --------------------------------------------------------------- findings

const SEV = { critical: "Critical", high: "High", medium: "Medium", check: "Check" };
const HOW = { proved: "Proved by attack", simulated: "Tested in our simulator", setting: "Read from the settings", traced: "Traced in code", found: "Found in code", missing: "Not found" };
let filter = null;

function findingsView() {
  const list = h("div");
  const bar = h("div.filters");
  function draw() {
    const button = (key, label) => h("button", { type: "button", "aria-pressed": String(filter === key), onclick: () => { filter = key; draw(); } }, label);
    bar.replaceChildren(button(null, `All ${report.issues.length}`),
      ...Object.keys(SEV).filter((k) => report.counts[k]).map((k) => button(k, `${SEV[k]} ${report.counts[k]}`)));
    list.replaceChildren(...report.issues.filter((i) => !filter || i.severity === filter).map(finding));
  }
  if (filter && !report.counts[filter]) filter = null;
  draw();
  return [h("div.sheet", {}, h("h1", {}, "What we found")), bar, list, limits()];
}

function finding(i) {
  return h("details.finding", {},
    h("summary", {}, h(`span.sev.${i.severity}`, {}, SEV[i.severity]), h("span", {}, ...rich(i.title)), h("span.how", {}, HOW[i.status])),
    h("div.detail", {},
      h("div", {},
        h("p", {}, ...rich(i.text)),
        i.path.length > 1 ? h("div", {}, h("h3", {}, "How it gets there"), stepList(i.path)) : null,
        ...i.where.slice(0, 2).map((w) => h("div", {}, h("div.codefile", {}, `${w.file}:${w.line}`),
          h("div.code", {}, ...w.code.map((c) => h(c.hit ? "div.hit" : "div", {}, h("i", {}, c.n), c.text)))))),
      h("div", {},
        h("div", {}, h("h3", {}, "What to do"), h("p", {}, ...rich(i.fix))),
        h("div.duty", {}, h("h3", {}, i.duty.title), h("p", {}, i.duty.says),
          h("p.cite", {}, `DPDP ${i.duty.cite}. Penalty can go up to ₹${i.duty.penalty_crore} crore.`)))));
}

// ----------------------------------------------------------------- duties

function dutiesView() {
  const groups = new Map();
  for (const i of report.issues) {
    if (!groups.has(i.rule)) groups.set(i.rule, { duty: i.duty, issues: [] });
    groups.get(i.rule).issues.push(i);
  }
  const rows = [...groups.values()].map(({ duty, issues }) => {
    const firm = issues.filter((i) => i.severity !== "check").length;
    return h("tr", {},
      h("td", {}, h("b", {}, duty.title), h("small", {}, duty.says)),
      h("td.wrap", {}, duty.cite),
      h("td", {}, firm ? h("span.risk", {}, `${firm} ${firm === 1 ? "finding" : "findings"}`) : h("span.look", {}, "Not found, please check")),
      h("td", {}, `₹${duty.penalty_crore} crore`));
  });
  for (const c of report.checks.filter((x) => x.found)) {
    rows.push(h("tr", {}, h("td", {}, h("b", {}, c.label), h("small", {}, "We found signs of this in the code. A person should still read it.")),
      h("td"), h("td", {}, h("span.ok", {}, "Seen in code")), h("td")));
  }
  return [h("div.sheet", {},
    h("h1", {}, "What this means under the DPDP Act"),
    h("p", {}, `These duties apply from ${report.in_force}. The last column is the most the Data Protection Board could impose, not a prediction. DataTrail points out risks in code; it cannot certify that an app follows the law.`),
    h("table.duties", {},
      h("thead", {}, h("tr", {}, ...["Duty", "Act and Rules", "In this app", "Highest penalty"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, ...rows))), limits()];
}

// ------------------------------------------------------------------ scene

// Made-up people for the glass. No real Aadhaar number starts with 0 or 1.
const CITY = [
  ["Ananya Reddy", "0232 0351 9203"], ["Rohan Khan", "PAN AAAPZ0000Q"], ["Priya Verma", "born 14 Mar 1998"],
  ["Arjun Naidu", "1117 7719 9639"], ["Kavya Menon", "kavya@example.com"], ["Vikram Rao", "UPI vikram@okbank"],
  ["Meera Iyer", "0986 1679 2338"], ["Imran Shaikh", "A/c 000111222333"], ["Tenzin Dorjee", "1469 7447 3546"],
  ["Zoya Das", "12, Hill Road"], ["Joseph Thomas", "0030 1594 9418"],
];
$("truth").replaceChildren(...Array.from({ length: 48 }, (_, row) =>
  h("p", { style: `--shift:${-((row * 137) % 310)}px` }, ...Array.from({ length: 11 }, (_, i) => {
    const [who, what] = CITY[(row * 4 + i) % CITY.length];
    return [`${who} `, h("b", {}, what), "   "];
  }).flat())));

// The glass has weight: it glides to the pointer, and glides back to the detective's hand.
// This runs even when the system asks for less motion: it is short and your own hand starts it.
// Everything that moves by itself (fog, stamp, footprints) does follow that setting.
const glass = { x: 0, y: 0, r: 0, turn: 0 }, speed = { x: 0, y: 0, r: 0, turn: 0 };
let goal = null, last = 0, frame = 0;

function inHand() {
  const man = $("detective"), w = man.offsetWidth;
  return w && { x: man.offsetLeft + 0.173 * w, y: man.offsetTop + 0.3295 * man.offsetHeight, r: 0.122 * w, turn: -22 };
}
function place() {
  $("truth").style.cssText = `--lx:${glass.x}px;--ly:${glass.y}px;--r:${glass.r}px`;
  $("lens").style.transform = `translate(${glass.x}px, ${glass.y}px) scale(${glass.r / 100})`;
  $("handle").setAttribute("transform", `rotate(${glass.turn})`);
}
function land() {
  Object.assign(glass, goal);
  for (const k in speed) speed[k] = 0;
  if (!$("scene").classList.contains("held")) $("scene").classList.remove("out");
  place();
}
function glide(now) {
  const held = $("scene").classList.contains("held");
  const pull = held ? 420 : 34, drag = 2 * Math.sqrt(pull) * (held ? 0.95 : 0.88);
  let time = Math.min((now - last) / 1000, 0.25);
  last = now;
  for (; time > 0; time -= 0.008) {
    const dt = Math.min(time, 0.008);
    for (const k in glass) {
      const swing = k === "turn" ? Math.max(-26, Math.min(26, speed.x * 0.022)) : 0;
      speed[k] += ((goal[k] + swing - glass[k]) * pull - speed[k] * drag) * dt;
      glass[k] += speed[k] * dt;
    }
  }
  const left = Math.hypot(goal.x - glass.x, goal.y - glass.y), pace = Math.hypot(speed.x, speed.y);
  if (!held && left < 12) $("scene").classList.remove("out"); // his fingers close over the handle
  if (left < 0.6 && pace < 8 && Math.abs(goal.turn - glass.turn) < 0.6) {
    frame = 0;
    return land();
  }
  place();
  frame = requestAnimationFrame(glide);
}
function moveTo(to, jump) {
  if (!to) return;
  goal = to;
  if (jump) return land();
  if (frame) return;
  last = performance.now();
  frame = requestAnimationFrame(glide);
}
function goHome(jump) {
  $("scene").classList.remove("held");
  moveTo(inHand(), jump === true);
}
$("scene").addEventListener("pointermove", (e) => {
  const box = $("truth").getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
  // he takes it back only where you need your own pointer: the box and the buttons
  if (y < 0 || e.target.closest("input, button")) return goHome();
  $("scene").classList.add("held", "out", "used");
  moveTo({ x, y, r: 104, turn: -32 });
});
$("scene").addEventListener("pointerleave", goHome);
const settle = () => goHome(!$("scene").classList.contains("out"));
$("detective").addEventListener("load", settle);
addEventListener("resize", settle);
goHome(true);

// 21 front doors. Five swing open when the street comes into view.
const OPEN = new Set([3, 8, 12, 15, 19]), PAINT = ["#2f2f30", "#69482b", "#565d64", "#4f7089"];
$("doors").append(...Array.from({ length: 21 }, (_, i) => {
  const open = OPEN.has(i), line = { stroke: "#2f2f30", "stroke-width": 1.6, "stroke-linejoin": "round" };
  const path = (d, fill, more = line) => s("path", { d, fill, ...more });
  const frame = s("svg", { viewBox: "0 0 60 112" },
    path("M4 112V30a26 26 0 0 1 52 0v82z", "#fafaf6"),
    path("M11 31a19 19 0 0 1 38 0z", open ? "#e9a9a0" : i % 3 ? "#b2c8d8" : "#f1dcb6"),
    path("M30 31V12M30 31L16.500 17.500M30 31L43.500 17.500", "none", { ...line, "stroke-width": 1.2 }),
    path("M11 35h38v71H11z", "#8d1420"));
  if (open) frame.append( // a lit hallway: ceiling, far wall, floor
    path("M11 35h38L41 46H24z", "#6f0f19", {}), path("M24 46h17v46H24z", "#c93a42", {}),
    path("M41 46l8-11v71l-8-14z", "#a31b27", {}), path("M24 92h17l8 14H11z", "#e58a80", {}),
    path("M11 35h38v71H11z", "none"));
  frame.append(path("M2 106h56v6H2z", open ? "#f0b9b0" : "#d9dcd9"));
  const leaf = s("svg", { viewBox: "0 0 38 71" },
    path("M0 0h38v71H0z", PAINT[i % 4]),
    path("M5 5h11.500v24H5zM21.500 5H33v24H21.500zM5 41h11.500v24H5zM21.500 41H33v24H21.500z", "#ffffff14", { stroke: "#ffffff80", "stroke-width": 1.1 }),
    path("M13 33.500h12v3H13z", "#e2bf98", { stroke: "#2f2f30", "stroke-width": 0.7 }),
    s("circle", { cx: 34, cy: 36, r: 1.8, fill: "#e2bf98" }));
  return h(`div.door${open ? ".open" : ""}`, {}, frame,
    h("div.leaf", { style: `transition-delay:${0.25 + [...OPEN].indexOf(i) * 0.16}s` }, leaf));
}));
new IntersectionObserver(([seen]) => $("doors").classList.toggle("in", seen.isIntersecting), { threshold: 0.45 }).observe($("doors"));

// ----------------------------------------------------------------- wiring

$("form").addEventListener("submit", (e) => {
  e.preventDefault();
  const source = $("source").value.trim();
  if (source) start(source);
  else $("source").focus();
});
$("home").addEventListener("click", () => { $("appname").textContent = ""; show("start"); });
addEventListener("keydown", (e) => {
  if ($("report").hidden || e.ctrlKey || e.metaKey || e.altKey || e.target.matches("input")) return;
  const n = Number(e.key);
  if (n >= 1 && n <= TABS.length) open(TABS[n - 1][0]);
});
setup();
