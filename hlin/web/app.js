"use strict";
// Every value from the watcher goes on the page through textContent. Paths
// and User-Agents are the attacker's own text and must never be read as HTML.

const token = location.hash.slice(1);
const byId = (id) => document.getElementById(id);

function el(tag, text, className) {
  const made = document.createElement(tag);
  if (text !== undefined) made.textContent = text;
  if (className) made.className = className;
  return made;
}

function counted(count, unit) {
  return count + " " + unit + (count === 1 ? "" : "s");
}

// "12 requests", "40 connections", or both for an address the sensor and the proxy have both seen.
function seen(of) {
  const parts = [];
  if (of.requests || !of.connections) parts.push(counted(of.requests, "request"));
  if (of.connections) parts.push(counted(of.connections, "connection"));
  return parts.join(", ");
}

function time(seconds) {
  return new Date(seconds * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

async function call(path, body) {
  const headers = {"Authorization": "Bearer " + token};
  if (body) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const answer = await response.json();
  if (!response.ok) throw new Error(answer.error || "the watcher answered " + response.status);
  return answer;
}

const MODES = {
  report: "Findings are reported. Nothing acts on them.",
  shadow: "Shadow mode: actions are recorded and not carried out.",
  on: "Actions are on.",
};
const STATES = {
  active: "in force",
  shadow: "shadow, not carried out",
  undone: "undone",
  expired: "expired",
  replaced: "replaced by a stronger one",
};
const OPEN = ["active", "shadow"];

function renderActions(state) {
  const table = byId("actions");
  const rows = table.querySelector("tbody");
  rows.replaceChildren();
  for (const action of state.actions) {
    const open = OPEN.includes(action.state);
    const row = el("tr", undefined, open ? "" : "over");
    row.append(
      el("td", String(action.id)),
      el("td", action.kind),
      el("td", action.src, "address"),
      el("td", STATES[action.state] || action.state),
      el("td", action.why),
      el("td", open ? "until " + time(action.expires) : "ended " + time(action.ended)),
    );
    const cell = el("td");
    if (open) {
      const button = el("button", "Undo");
      button.type = "button";
      button.setAttribute("aria-label", "Undo action " + action.id + " on " + action.src);
      button.addEventListener("click", async () => {
        button.disabled = true;
        try {
          await call("/undo", {id: action.id});
        } catch (error) {
          byId("status").textContent = "Undo failed: " + error.message;
        }
        refresh();
      });
      cell.append(button);
    }
    row.append(cell);
    rows.append(row);
  }
  table.hidden = state.actions.length === 0;
  byId("actions-note").textContent =
    state.mode === "report" ? "The watcher was started without a profile, so it takes no actions." :
    state.actions.length === 0 ? "None in the last day." : "";
}

function renderFlagged(state) {
  const list = byId("flagged");
  list.replaceChildren();
  for (const session of state.flagged) {
    const card = el("article");
    const head = el("h3");
    head.append(el("span", session.src, "address"),
                el("span", " " + seen(session) + ", " + time(session.first) + " to " + time(session.last)));
    card.append(head);
    for (const finding of session.findings) {
      const line = el("p");
      line.append(el("strong", finding.confidence.toUpperCase(), "confidence " + finding.confidence),
                  el("span", " " + finding.summary + " (" + counted(finding.count, finding.unit) + ", first at " +
                             time(finding.first) + ")"));
      card.append(line);
      const examples = el("ul");
      for (const example of finding.examples) examples.append(el("li", example));
      card.append(examples);
    }
    list.append(card);
  }
  byId("flagged-note").textContent =
    state.flagged_count === 0 ? "None." :
    state.flagged_count > state.flagged.length ?
      "Showing the latest " + state.flagged.length + " of " + state.flagged_count + "." : "";
}

let shown = "";

function render(state) {
  byId("status").textContent = MODES[state.mode] + " " + seen(state) + " from " +
    state.addresses + " addresses in the last day, " + state.flagged_count + " flagged. Updated " + time(state.now) + ".";
  const problem = byId("problem");
  problem.hidden = !state.problem;
  problem.textContent = state.problem || "";

  // Rebuild the lists only when something in them changed, so a selection
  // or a focused button is not lost every two seconds.
  const lists = JSON.stringify([state.mode, state.actions, state.flagged, state.flagged_count]);
  if (lists === shown) return;
  shown = lists;
  renderActions(state);
  renderFlagged(state);
}

async function refresh() {
  try {
    render(await call("/state"));
  } catch (error) {
    byId("status").textContent = "No answer from the watcher: " + error.message;
  }
}

if (token) {
  refresh();
  setInterval(refresh, 2000);
} else {
  byId("status").textContent = "Open the address the watch command printed. It ends in a token this page needs.";
}
