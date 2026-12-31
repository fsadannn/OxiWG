"use strict";

const REFRESH_MS = 5000;
const KEY = "oxiwg-server-key";

const $ = (id) => document.getElementById(id);
const dialog = $("dialog");
const toastBox = $("toast");

let state = null;
let tab = "devices";
let busy = false;
let toastTimer = 0;

// The key arrives after `#`. Out of the address bar at once, so it isn't left in the history.
if (location.hash.length > 1) {
  sessionStorage.setItem(KEY, location.hash.slice(1));
  history.replaceState(null, "", "/");
}

/** Makes an element. Text always goes in as text, never as HTML. */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (name in node && name !== "list") node[name] = value;
    else node.setAttribute(name, value);
  }
  node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

function button(text, className, onclick) {
  return el("button", { type: "button", className, onclick }, text);
}

class Failed extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function call(method, action, body) {
  let response;
  try {
    response = await fetch(`/api/${action}`, {
      method,
      headers: { Authorization: `Bearer ${sessionStorage.getItem(KEY) || ""}` },
      body: body && JSON.stringify(body),
    });
  } catch {
    throw new Failed("No answer from the server. Is the SSH connection still open?", 0);
  }
  const answer = await response.json();
  if (!response.ok) throw new Failed(answer.error, response.status);
  return answer;
}

async function refresh() {
  if (busy || document.hidden) return;
  try {
    const answer = await call("GET", "state");
    // A change made meanwhile has newer data.
    if (busy) return;
    state = answer.state;
    render();
  } catch (e) {
    if (e.status === 401) return showLogin();
    showNotices([e.message]);
  }
}

/** Makes a change and shows the result. Throws if it fails. */
async function change(action, body = {}) {
  busy = true;
  try {
    const answer = await call("POST", action, body);
    state = answer.state;
    render();
    if (answer.done && answer.done.note) toast(answer.done.note);
    return answer.done;
  } finally {
    busy = false;
  }
}

function toast(text) {
  clearTimeout(toastTimer);
  toastBox.textContent = text;
  // An open dialog covers everything outside of it.
  (dialog.open ? dialog : document.body).append(toastBox);
  toastTimer = setTimeout(() => (toastBox.textContent = ""), 4000);
}

// Text

function ago(seconds) {
  const units = [
    [86400, "day"],
    [3600, "hour"],
    [60, "minute"],
  ];
  for (const [size, name] of units) {
    const n = Math.floor(seconds / size);
    if (n >= 1) return `${n} ${name}${n === 1 ? "" : "s"} ago`;
  }
  return "just now";
}

function bytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i += 1;
  }
  return `${n.toFixed(i === 0 || n >= 100 ? 0 : 1)} ${units[i]}`;
}

const when = (seconds) =>
  new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

const nameOf = (device) => device.name || `(${device.key.slice(0, 8)}…)`;

/** What a device is doing: text and color. */
function status(device) {
  switch (device.status) {
    case "paused":
      return [device.expired ? "Expired" : "Paused", "paused"];
    case "not-running":
      return ["Not running yet", "warn"];
    case "only-running":
      return ["Not in the file", "warn"];
  }
  if (device.connected) return ["Connected", "on"];
  if (device.seen !== null) return [ago(device.seen), ""];
  return [state.up ? "Not seen yet" : "–", ""];
}

// Pages

function render() {
  const up = { true: "up", false: "down", null: "file only" }[state.up];
  const port = state.port ? ` · port ${state.port}` : "";
  $("summary").textContent = `${state.interface} is ${up} · ${state.addresses.join(", ")}${port}`;
  $("tabs").hidden = false;
  for (const b of $("tabs").children) b.setAttribute("aria-current", b.dataset.tab === tab);

  const notices = [];
  if (state.savesConfig) {
    notices.push([
      "SaveConfig is on: wg-quick rewrites the file when it stops, and would erase names and paused devices. " +
        "Nothing can be changed until it is off.",
      button("Turn SaveConfig off", "primary", () => attempt(() => change("stop-saving"))),
    ]);
  }
  if (state.isolationMissing) {
    notices.push([
      "The devices are NOT isolated: the firewall doesn't have the rules. To know why, run this on the server: " +
        "oxiwg-server isolate",
    ]);
  }
  if (state.unattended) {
    notices.push([
      "Nothing is running to switch devices to their new keys, pause the ones that expire and keep them isolated. " +
        "Leave this running on the server: oxiwg-server watch",
    ]);
  }
  if (!state.settings.endpoint && tab !== "settings") {
    notices.push([
      "Before adding devices, set the public name or address of this server.",
      button("Open settings", "primary", () => show("settings")),
    ]);
  }
  showNotices(notices);
  // Don't take away what someone is typing.
  if (tab === "settings" && $("main").querySelector("form")) return;
  $("main").replaceChildren(...{ devices, backups, settings }[tab]());
}

function show(name) {
  tab = name;
  $("main").replaceChildren();
  render();
  scrollTo(0, 0);
}

function showNotices(list) {
  $("notices").replaceChildren(...list.map((content) => el("div", { className: "notice" }, content)));
}

function devices() {
  const item = (d) => {
    const [text, kind] = status(d);
    const traffic = d.down + d.up > 0 ? `↓ ${bytes(d.down)}  ↑ ${bytes(d.up)}` : "";
    return el(
      "li",
      {},
      el(
        "button",
        { type: "button", className: "card", onclick: () => deviceDialog(d.key) },
        el("span", { className: `dot ${kind}` }),
        el(
          "span",
          { className: "name" },
          nameOf(d),
          d.thisSession && el("span", { className: "tag" }, "this SSH session"),
          d.newKeys !== null && el("span", { className: "tag" }, "new keys not used yet"),
          d.unused !== null && el("span", { className: "tag" }, `unused for ${d.unused} days`),
          d.oldKeys !== null && d.newKeys === null && el("span", { className: "tag" }, "old keys"),
        ),
        el("span", { className: `state ${kind}` }, text),
        el(
          "span",
          { className: "second row muted" },
          el("span", { className: "mono" }, d.ips[0] || "no address"),
          el("span", {}, traffic),
        ),
      ),
    );
  };
  // By person, in the order of the file; first the ones of nobody.
  const people = [...new Set([null, ...state.devices.map((d) => d.person)])];
  const groups = people.map((person) => {
    const theirs = state.devices.filter((d) => d.person === person);
    if (theirs.length === 0) return null;
    return [
      person !== null &&
        el(
          "div",
          { className: "row person" },
          el("h2", {}, person),
          button("Manage", "small", () => personDialog(person)),
        ),
      el("ul", { className: "list" }, theirs.map(item)),
    ];
  });
  const add = button("Add device", "primary", addDialog);
  add.disabled = !state.settings.endpoint || state.savesConfig;
  return [
    state.devices.length
      ? el("div", { className: "stack" }, groups)
      : el("p", { className: "empty muted" }, "No devices yet. Add the first one."),
    el("div", { className: "bar" }, add),
  ];
}

function backups() {
  const saved = state.backups.filter((b) => b.before === null).reverse();
  const automatic = state.backups.filter((b) => b.before !== null).reverse();
  const item = (b, text) =>
    el(
      "li",
      { className: "card row" },
      el("div", {}, el("p", { className: "name" }, text), el("p", { className: "muted" }, when(b.time))),
      button("Restore", "", () => restoreDialog(b, text)),
    );
  const sections = [
    el(
      "div",
      { className: "stack" },
      el("p", { className: "muted" }, "A backup is taken before every change. The last 50 are kept."),
      automatic.length > 0 && button(`Undo: ${automatic[0].before}`, "", () => undoDialog(automatic[0])),
      saved.length > 0 && el("h2", {}, "Saved by you"),
      saved.length > 0 &&
        el(
          "ul",
          { className: "list" },
          saved.map((b) => item(b, b.id)),
        ),
      automatic.length > 0 && el("h2", {}, "Automatic"),
      automatic.length > 0 &&
        el(
          "ul",
          { className: "list" },
          automatic.map((b) => item(b, `Before: ${b.before}`)),
        ),
    ),
    el("div", { className: "bar" }, button("Save a backup", "primary", backupDialog)),
  ];
  return sections;
}

const SETTINGS = [
  ["endpoint", "Public name or address of this server", "vpn.example.com"],
  ["dns", "DNS servers, or none", "1.1.1.1"],
  ["allowed-ips", "What goes through the VPN", "0.0.0.0/0, ::/0"],
  ["mtu", "MTU, or auto", "auto"],
  ["keepalive", "Keepalive in seconds, or off", "25"],
  [
    "isolate",
    "Which devices can reach each other",
    [
      ["off", "All of them"],
      ["people", "Only the ones of the same person"],
      ["devices", "None"],
    ],
  ],
  ["warn-unused", "Warn about devices unused for these days, or off", "60"],
  ["warn-keys", "Warn about keys older than these days, or off", "365"],
];

function settings() {
  const inputs = SETTINGS.map(([name, , kind]) =>
    Array.isArray(kind)
      ? select(state.settings[name], kind, name)
      : field(state.settings[name] || "", kind, name),
  );
  const error = el("p", { className: "error", role: "alert" });
  const save = el("button", { type: "submit", className: "primary" }, "Save");
  return [
    el(
      "form",
      {
        className: "stack",
        onsubmit: (event) => {
          event.preventDefault();
          submit(save, error, async () => {
            await change("settings", { settings: inputs.map((i) => [i.name, i.value]) });
            toast("Saved");
          });
        },
      },
      el(
        "p",
        { className: "muted" },
        "New and rotated devices get this. The ones you already have don't change, except for the warnings and which ones reach each other.",
      ),
      SETTINGS.map(([, label], i) => el("label", {}, label, inputs[i])),
      error,
      save,
    ),
  ];
}

function select(value, options, name) {
  const node = el(
    "select",
    { name },
    options.map(([value, text]) => el("option", { value }, text)),
  );
  node.value = value;
  return node;
}

function field(value, placeholder, name) {
  return el("input", {
    value,
    placeholder,
    name,
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: false,
  });
}

function showLogin() {
  state = null;
  if (dialog.open) dialog.close();
  $("tabs").hidden = true;
  $("summary").textContent = "Locked";
  showNotices([]);
  if ($("main").querySelector("form.login")) return;
  const key = field("", "Key", "key");
  $("main").replaceChildren(
    el(
      "form",
      {
        className: "stack login",
        onsubmit: (event) => {
          event.preventDefault();
          // The whole link works too.
          sessionStorage.setItem(KEY, key.value.trim().split("#").pop());
          $("main").replaceChildren();
          refresh();
        },
      },
      el(
        "p",
        {},
        "Open the link that ",
        el("span", { className: "mono" }, "oxiwg-server panel"),
        " printed, or paste it here. Each time it starts, the link is a new one.",
      ),
      key,
      el("button", { type: "submit", className: "primary" }, "Open"),
    ),
  );
}

// Dialogs

/** Runs something that can fail with the button off, and shows the error next to it. */
async function submit(control, error, action) {
  if (control.disabled) return;
  control.disabled = true;
  error.textContent = "";
  try {
    await action();
  } catch (e) {
    if (e.status === 401) showLogin();
    else error.textContent = e.message;
  } finally {
    control.disabled = false;
  }
}

/** For buttons outside of dialogs. */
async function attempt(action) {
  try {
    await action();
  } catch (e) {
    toast(e.message);
  }
}

function openDialog(...content) {
  dialog.dataset.sticky = "";
  dialog.replaceChildren(el("div", { className: "stack" }, ...content));
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}

/** Asks and then does it. `action` may open another dialog; otherwise this one closes. */
function ask({ title, text, warning, confirm, danger, fields = [], action }) {
  const error = el("p", { className: "error", role: "alert" });
  const go = el("button", { type: "submit", className: danger ? "primary danger" : "primary" }, confirm);
  openDialog(
    el(
      "form",
      {
        className: "stack",
        onsubmit: (event) => {
          event.preventDefault();
          submit(go, error, async () => {
            if (!(await action())) dialog.close();
          });
        },
      },
      el("h2", {}, title),
      text && el("p", {}, text),
      warning && el("p", { className: "notice" }, warning),
      fields,
      error,
      el(
        "div",
        { className: "buttons" },
        button("Cancel", "", () => dialog.close()),
        go,
      ),
    ),
  );
  const first = dialog.querySelector("input");
  if (first) first.focus();
}

const cutWarning = (device) =>
  device.thisSession &&
  "You are connected to this server through this device: this will cut your SSH session and close the panel.";

function deviceDialog(key) {
  const d = state.devices.find((d) => d.key === key);
  if (!d) return;
  const [text] = status(d);
  const facts = [
    ["Status", d.status === "active" && d.seen !== null && !d.connected ? `Seen ${text}` : text],
    ["Address", d.ips.join(", ") || "none"],
    d.endpoint && ["Connects from", d.endpoint],
    d.down + d.up > 0 && ["Traffic", `↓ ${bytes(d.down)}  ↑ ${bytes(d.up)}`],
    d.person !== null && ["Person", d.person],
    d.expires !== null && [d.expired ? "Expired" : "Expires", `after ${d.expires}`],
    ["Keys made", d.keysSince || "unknown"],
    d.newKeys !== null && ["New keys", `made ${d.newKeys}, not used yet`],
    d.presharedKey !== null && ["Preshared key", d.presharedKey ? "yes" : "no: rotate it to add one"],
    ["Public key", d.key],
  ].filter(Boolean);
  const inFile = d.status !== "only-running";
  const locked = state.savesConfig;
  const act = (label, className, onclick) => {
    const b = button(label, className, onclick);
    b.disabled = locked;
    return b;
  };
  const error = el("p", { className: "error", role: "alert" });
  const resume = act("Resume", "", () =>
    submit(resume, error, async () => {
      await change("resume", { device: key });
      dialog.close();
      toast(`${nameOf(d)} can connect again. It may take 15 seconds.`);
    }),
  );
  openDialog(
    el("h2", {}, nameOf(d)),
    el(
      "dl",
      {},
      facts.map(([name, value]) => [
        el("dt", {}, name),
        el(
          "dd",
          { className: ["Address", "Connects from", "Public key"].includes(name) ? "mono" : "" },
          value,
        ),
      ]),
    ),
    error,
    d.unused !== null &&
      el(
        "p",
        { className: "notice" },
        `It hasn't connected in ${d.unused} days. If nobody needs it, pause or remove it: its keys still open the VPN.`,
      ),
    d.oldKeys !== null &&
      d.newKeys === null &&
      el(
        "p",
        { className: "notice" },
        `Its keys are ${d.oldKeys} days old. You can change them with New keys, without cutting it.`,
      ),
    d.newKeys !== null &&
      el(
        "p",
        { className: "notice" },
        "The keys it has work until it connects with the new ones. If those got lost, make others with New keys.",
        act("Discard the new keys", "", () => cancelDialog(d)),
      ),
    inFile
      ? el(
          "div",
          { className: "buttons" },
          d.status === "paused" ? (d.expired ? null : resume) : act("Pause", "", () => pauseDialog(d)),
          act("Edit", "", () => editDialog(d)),
          act("New keys", "", () => rotateDialog(d)),
          act("Remove", "danger", () => removeDialog(d)),
        )
      : el(
          "p",
          { className: "muted" },
          "It is running but not in the file, so it will be gone after a restart. It can only be changed by hand.",
        ),
    button("Close", "", () => dialog.close()),
  );
}

/** Whose it is and until when, for a new device or one that is there. */
function detailFields(d = { person: null, expires: null }) {
  const person = field(d.person || "", "Nobody", "person");
  person.maxLength = 64;
  person.setAttribute("list", "people");
  const people = [...new Set(state.devices.map((d) => d.person).filter(Boolean))];
  const known = el(
    "datalist",
    { id: "people" },
    people.map((name) => el("option", { value: name })),
  );
  // The server's date, which is in UTC.
  const today = new Date().toISOString().slice(0, 10);
  const expires = el("input", { type: "date", name: "expires", value: d.expires || "" });
  if (!d.expired) expires.min = today;
  const hint = el("p", { className: "muted" }, "On the next day (UTC) it is paused, not removed.");
  return {
    person,
    expires,
    fields: [
      el("label", {}, "Person (optional)", person, known),
      el("label", {}, "Last day it can connect (optional)", expires),
      hint,
    ],
  };
}

function addDialog() {
  const name = field("", "ana-phone", "name");
  const ip = field("", "Next free one", "ip");
  const more = detailFields();
  name.required = true;
  name.maxLength = 64;
  ask({
    title: "Add device",
    confirm: "Add",
    fields: [el("label", {}, "Name", name), more.fields, el("label", {}, "Address (optional)", ip)],
    action: async () =>
      clientDialog(
        await change("add", {
          name: name.value,
          ip: ip.value,
          person: more.person.value,
          expires: more.expires.value,
        }),
      ),
  });
}

function pauseDialog(d) {
  ask({
    title: `Pause ${nameOf(d)}?`,
    text: "It is disconnected and can't connect until you resume it. It keeps its address and its keys.",
    warning: cutWarning(d),
    confirm: "Pause",
    action: async () => void (await change("pause", { device: d.key })),
  });
}

function editDialog(d) {
  const name = field(d.name || "", "ana-phone", "name");
  const more = detailFields(d);
  name.required = true;
  name.maxLength = 64;
  ask({
    title: `Edit ${nameOf(d)}`,
    confirm: "Save",
    fields: [el("label", {}, "Name", name), more.fields],
    action: async () => {
      const input = { device: d.key };
      if (name.value !== d.name) input.name = name.value;
      if (more.person.value !== (d.person || "")) input.person = more.person.value;
      if (more.expires.value !== (d.expires || "")) input.expires = more.expires.value;
      if (Object.keys(input).length === 1) return;
      await change("edit", input);
      if (d.expired && input.expires !== undefined)
        toast(`${nameOf(d)} is still paused: open it to resume it`);
    },
  });
}

function personDialog(person) {
  const theirs = state.devices.filter((d) => d.person === person);
  const you = theirs.find((d) => d.thisSession);
  const all = (title, text, confirm, action, danger) => () =>
    ask({
      title,
      text,
      warning: you && action !== "resume-person" && cutWarning(you),
      confirm,
      danger,
      action: async () => void (await change(action, { person })),
    });
  const can = (label, className, possible, onclick) => {
    const b = button(label, className, onclick);
    b.disabled = state.savesConfig || !possible;
    return b;
  };
  const names = theirs.map(nameOf).join(", ");
  openDialog(
    el("h2", {}, person),
    el("p", {}, names),
    el(
      "div",
      { className: "buttons" },
      can(
        "Pause all",
        "",
        theirs.some((d) => d.status !== "paused"),
        all(
          `Pause all of ${person}?`,
          `${names}. They can't connect until you resume them.`,
          "Pause",
          "pause-person",
        ),
      ),
      can(
        "Resume all",
        "",
        theirs.some((d) => d.status === "paused" && !d.expired),
        all(`Resume all of ${person}?`, "The ones that expired stay paused.", "Resume", "resume-person"),
      ),
      can(
        "Remove all",
        "danger wide",
        true,
        all(
          `Remove all of ${person}?`,
          `${names}. They won't be able to connect any more. You can undo it from Backups.`,
          "Remove",
          "remove-person",
          true,
        ),
      ),
    ),
    button("Close", "", () => dialog.close()),
  );
}

function rotateDialog(d) {
  // A paused device has no connection to keep.
  const canKeep = d.status !== "paused";
  const option = (value, title, text) =>
    el(
      "label",
      { className: "option" },
      el("input", { type: "radio", name: "old", value, checked: value === "keep" }),
      el("span", {}, el("strong", {}, title), text),
    );
  const options = [
    option(
      "keep",
      "Switch without cutting it",
      "The keys it has work until it connects with the new ones. It keeps its address.",
    ),
    option("cut", "Stop the old keys now", "For a lost or stolen device. It is disconnected at once."),
  ];
  const keeps = () => canKeep && options[0].querySelector("input").checked;
  ask({
    title: `New keys for ${nameOf(d)}?`,
    text: !canKeep && "The keys it has now stop working.",
    fields: canKeep ? options : [],
    warning:
      d.thisSession &&
      "You are connected to this server through this device: if you stop the old keys now, your SSH session is cut and the panel closes.",
    confirm: "Make new keys",
    action: async () => {
      const keepOld = keeps();
      return clientDialog(await change("rotate", { device: d.key, keep_old: keepOld }), keepOld);
    },
  });
}

function cancelDialog(d) {
  ask({
    title: `Discard the new keys of ${nameOf(d)}?`,
    text: "The configuration you made last stops being valid. The device goes on with the keys it has.",
    confirm: "Discard",
    action: async () => void (await change("cancel-rotation", { device: d.key })),
  });
}

function removeDialog(d) {
  ask({
    title: `Remove ${nameOf(d)}?`,
    text: "It won't be able to connect any more. You can undo it from Backups.",
    warning: cutWarning(d),
    confirm: "Remove",
    danger: true,
    action: async () => void (await change("remove", { device: d.key })),
  });
}

function backupDialog() {
  const name = field("", "before-trip", "backup");
  name.required = true;
  ask({
    title: "Save a backup",
    text: "It is kept until you delete it.",
    confirm: "Save",
    fields: [el("label", {}, "Name, without spaces", name)],
    action: async () => {
      await change("backup", { backup: name.value.trim() });
      toast("Saved");
    },
  });
}

function restoreDialog(b, text) {
  const error = el("p", { className: "error", role: "alert" });
  const go = button("Restore", "primary", () =>
    submit(go, error, async () => {
      await change("restore", { backup: b.id });
      dialog.close();
      toast("Restored");
    }),
  );
  const erase = button("Delete this backup", "danger", () =>
    ask({
      title: `Delete backup ${b.id}?`,
      text: "It can't be recovered.",
      confirm: "Delete",
      danger: true,
      action: async () => void (await change("delete-backup", { backup: b.id })),
    }),
  );
  const you = state.devices.find((d) => d.thisSession);
  openDialog(
    el("h2", {}, "Restore this backup?"),
    el("p", {}, `${text} (${when(b.time)})`),
    el(
      "p",
      { className: "muted" },
      "Devices go back to how they were then: the ones added later are gone and the ones with new keys go " +
        "back to the old ones. You can undo it.",
    ),
    you &&
      el(
        "p",
        { className: "notice" },
        `You are connected through ${nameOf(you)}: if it isn't in this backup, your SSH session is cut.`,
      ),
    error,
    el(
      "div",
      { className: "buttons" },
      button("Cancel", "", () => dialog.close()),
      go,
    ),
    b.before === null && erase,
  );
}

function undoDialog(last) {
  let force = false;
  ask({
    title: "Undo the last change?",
    text: `${last.before} (${when(last.time)})`,
    confirm: "Undo",
    action: async () => {
      try {
        await change("undo", { force });
      } catch (e) {
        if (e.status !== 409) throw e;
        force = true;
        throw new Failed(
          `${e.message}. Press Undo again to do it anyway: the file goes to ${state.undone}`,
          409,
        );
      }
      toast("Undone");
    },
  });
}

/** Shows a new configuration, once. Returns true: this dialog stays. */
function clientDialog({ client }, keepsOld = false) {
  // WireGuard uses the file's name for the tunnel, with these characters and up to 15.
  const base = client.name.replace(/[^a-zA-Z0-9_=+.-]+/g, "-").slice(0, 15) || "wg";
  const image = `data:image/svg+xml,${encodeURIComponent(client.qr || "")}`;
  const file = URL.createObjectURL(new Blob([client.conf], { type: "application/octet-stream" }));
  const text = el("pre", { hidden: true }, client.conf);
  const share = button("Share QR", "", () => attempt(() => shareImage(image, base)));
  const done = () => {
    URL.revokeObjectURL(file);
    dialog.close();
  };
  openDialog(
    el("h2", {}, client.name),
    el(
      "p",
      { className: "notice" },
      "This is the only time you see it: it has the device's private key, and the server doesn't keep it.",
    ),
    keepsOld && el("p", {}, "The old configuration works until the device connects with this one."),
    client.qr && el("img", { className: "qr", src: image, alt: "QR code with the configuration" }),
    el(
      "p",
      { className: "muted" },
      "Scan it with the WireGuard app. If the device is this one, download the file and import it.",
    ),
    el(
      "div",
      { className: "buttons" },
      el("a", { className: "button", href: file, download: `${base}.conf` }, "Download file"),
      client.qr && navigator.canShare && share,
      button("Copy text", "", () =>
        attempt(async () => {
          await navigator.clipboard.writeText(client.conf);
          toast("Copied. It has the private key: be careful where you paste it.");
        }),
      ),
      button("Show text", client.qr && navigator.canShare ? "" : "wide", () => (text.hidden = !text.hidden)),
    ),
    text,
    button("Done, I saved it", "primary", done),
  );
  // Not closed by accident: there is no way to see it again.
  dialog.dataset.sticky = "yes";
  return true;
}

async function shareImage(source, name) {
  const image = new Image();
  image.src = source;
  await image.decode();
  const canvas = el("canvas", { width: image.width, height: image.height });
  canvas.getContext("2d").drawImage(image, 0, 0);
  const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
  const files = [new File([blob], `${name}.png`, { type: "image/png" })];
  if (!navigator.canShare({ files })) throw new Error("This browser can't share images");
  try {
    await navigator.share({ files });
  } catch (e) {
    if (e.name !== "AbortError") throw e;
  }
}

dialog.addEventListener("cancel", (event) => {
  if (dialog.dataset.sticky) event.preventDefault();
});
dialog.addEventListener("click", (event) => {
  if (event.target === dialog && !dialog.dataset.sticky) dialog.close();
});
// Nothing secret stays in the page.
dialog.addEventListener("close", () => {
  document.body.append(toastBox);
  dialog.replaceChildren();
});

for (const b of $("tabs").children) b.addEventListener("click", () => show(b.dataset.tab));
document.addEventListener("visibilitychange", refresh);
setInterval(refresh, REFRESH_MS);
refresh();
