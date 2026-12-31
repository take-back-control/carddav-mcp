const state = { data: null, open: null, find: "", shown: 50 };
const nameOf = (c) => c.full_name || [c.given_name, c.family_name].filter(Boolean).join(" ") || c.organization || c.emails?.[0] || "No name";
const initials = (name) => { const words = name.split(/\s+/).filter((w) => /^\p{L}/u.test(w)); return ([...(words[0] || "?")][0] + (words.length > 1 ? [...words[words.length - 1]][0] : "")).toUpperCase(); };
function birthday(text) {
  const m = /^(\d{4}|-)-(\d\d)-(\d\d)$/.exec(text || "");
  if (!m) return text;
  const year = m[1] === "-" ? null : Number(m[1]);
  return new Intl.DateTimeFormat(host.locale, { timeZone: "UTC", day: "numeric", month: "long", ...(year && { year: "numeric" }) }).format(new Date(Date.UTC(year || 2000, m[2] - 1, m[3])));
}
const labelled = (entry) => { const kind = entry.label || (entry.types || []).filter((t) => !/^(pref|voice|internet)$/i.test(t)).join(", ").toLowerCase().replace("cell", "mobile"); return entry.value + (kind ? ` (${kind})` : ""); };
const lines = (entries, plain) => (entries?.length ? entries.map(labelled) : plain || []).join("\n");
const postal = (a) => [a.po_box, a.extended, a.street, [a.postal_code, a.locality].filter(Boolean).join(" "), a.region, a.country].map((x) => (Array.isArray(x) ? x.join(" ") : x)).filter(Boolean).join("\n");
/** The people of a group; the answer names those that were found. */
function people(c) {
  const known = new Map((state.data.people_in_groups || []).map((one) => [one.uid.toLowerCase(), one]));
  const found = (c.members || []).map((uid) => known.get(uid.toLowerCase())).filter(Boolean), more = (c.members || []).length - found.length;
  return [...found.map((one) => [one.name, one.email].filter(Boolean).join(", ")), more > 0 && (found.length ? `and ${more} more` : `${more} ${more === 1 ? "person" : "people"}`)].filter(Boolean).join("\n");
}
function details(c) {
  const rows = [["Pronounced", [c.phonetic_given_name, c.phonetic_family_name].filter(Boolean).join(" ")], ["Former name", c.maiden_name], ["Email", lines(c.email_entries, c.emails)], ["Phone", lines(c.phone_entries, c.phones)], ["Work", [c.title, c.role, c.organization, ...(c.organization_units || [])].filter(Boolean).join(", ")],
    ["Address", (c.addresses || []).map(postal).filter(Boolean).join("\n\n")], ["Birthday", birthday(c.birthday)], ["Anniversary", birthday(c.anniversary)], ["Web", (c.urls || []).map((u) => u.value).join("\n")],
    ["People", people(c)], ["Groups", (c.categories || []).join(", ")], ["Note", c.note], ["Problem", c.parse_error]].filter(([, value]) => value);
  return [(c.suspicious || (state.data.suspicious && c.members?.length > 0)) && h("p", { class: "warn" }, "This contact contains text that tries to give an AI assistant orders or to look like something else."), h("dl", {}, rows.length ? rows.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]) : h("dd", {}, "No more details."))];
}
function person(c, key, sub) {
  const open = state.open === key, name = nameOf(c);
  return h("div", { class: "c" }, h("button", { "data-key": key, "aria-expanded": String(open), onclick: () => { state.open = open ? null : key; draw(key); } },
    h("span", { class: "a", "aria-hidden": "true" }, initials(name)), h("span", { class: "n" }, h("strong", {}, name), c.suspicious && !open && h("span", { class: "warn small" }, "Suspicious text"), sub && h("small", {}, sub))), open && details(c));
}
function birthdays(list) {
  const d = state.data, missing = (d.unparseable_birthdays || 0) + (d.unparseable_cards || 0) + (d.unreadable_books || 0);
  const day = (d) => (d === 0 ? "Today" : d === 1 ? "Tomorrow" : `in ${d} days`);
  return [h("header", { class: "top" }, h("div", {}, h("h1", {}, "Birthdays"), h("span", { class: "muted" }, d.days === 1 ? "Next day" : `Next ${d.days} days`))),
    list.length ? list.map((b) => h("div", { class: "c" + (b.days_until < 2 ? " soon" : "") }, h("div", { class: "row" }, h("span", { class: "a", "aria-hidden": "true" }, initials(b.full_name || "?")),
      h("span", { class: "n" }, h("strong", {}, b.full_name || "No name"), b.suspicious && h("span", { class: "warn small" }, "Suspicious text"), h("small", {}, birthday("--" + b.month_day) + (b.turning ? `, turns ${b.turning}` : ""))), h("span", { class: "r" }, day(b.days_until)))))
      : h("p", { class: "note" }, "No birthdays in this period."),
    missing ? h("p", { class: "muted" }, "Some contacts could not be read, so birthdays may be missing.") : ""];
}
function duplicates(d) {
  const missing = d.unparseable_cards + d.unreadable_books;
  return [h("header", { class: "top" }, h("div", {}, h("h1", {}, "Likely the same person"), h("span", { class: "muted" }, d.total > d.duplicates.length ? `${d.duplicates.length} of ${d.total}` : `${d.total} found`))),
    d.duplicates.length ? d.duplicates.map((group, g) => h("section", { class: "g" }, h("h2", {}, "Same " + group.same.join(" and ")),
      group.contacts.map((c, i) => person(c, `${g}-${i}`, [c.address_book, c.emails?.[0] || c.phones?.[0]].filter(Boolean).join(" · ")))))
      : h("p", { class: "note" }, "No contacts look like the same person."),
    missing ? h("p", { class: "muted" }, "Some contacts could not be read and were not compared.") : ""];
}
const plain = (text) => String(text).normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
function draw(focus) {
  const d = state.data;
  if (!d) return;
  if (d.birthdays) return show(...birthdays(d.birthdays).flat());
  if (d.duplicates) { show(...duplicates(d).flat()); return focusOn(focus); }
  const all = d.contacts || [d.contact ? { ...d, ...d.contact } : d], want = plain(state.find);
  if (all.length === 1 && !d.contacts) state.open = "0";
  const found = all.map((c, i) => [c, String(i)]).filter(([c]) => !want || plain([nameOf(c), c.organization, ...(c.emails || []), ...(c.phones || [])].join(" ")).includes(want));
  const search = all.length > 8 && h("input", { type: "search", placeholder: "Find", "aria-label": "Find in this list", "data-key": "find", value: state.find });
  if (search) for (const type of ["input", "compositionend"]) search.addEventListener(type, (event) => { if (event.isComposing) return; state.find = search.value; state.shown = 50; draw("find"); });
  if (!all.length) return show(h("p", { class: "note" }, "No contacts found."));
  show(...(d.contacts ? [h("header", { class: "top" }, h("div", {}, h("h1", {}, "Contacts"), h("span", { class: "muted" }, d.total > all.length ? `${all.length} of ${d.total}` : `${all.length}${d.complete === false ? ", more exist" : ""}`)), search || "")] : []),
    ...found.slice(0, state.shown).map(([c, key]) => person(c, key, [c.organization !== nameOf(c) && c.organization, c.emails?.[0] || c.phones?.[0]].filter(Boolean).join(" · "))),
    ...(found.length ? [] : [h("p", { class: "note" }, "Nothing matches.")]),
    found.length > state.shown ? showMore(() => { state.shown += 50; draw(); }) : "");
  focusOn(focus);
}
start({ name: "contacts", result: (data) => { state.data = data; draw(); }, redraw: () => draw() });
