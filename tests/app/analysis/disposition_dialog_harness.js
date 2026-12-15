// Runs the disposition dialog's Save and Remediate scripts in node, for
// test_disposition_dialog_script.py.
//
// It loads the real app/static/js/selection_guard.js and remediation.js over a fake page: the DOM
// the guard builds its nodes in, the dialog's Save and Save and Remediate buttons and checked
// disposition, the manage page's alert rows, and an aceApi whose replies the scenario controls.
// The scenario is JSON on stdin:
//
//     {"guard": {"user_id": 1, "alerts": [...]},      // optional, else no alerts
//      "remediable": ["uuid", ...],                    // the rows with email to remediate
//      "steps": [...]}
//
// and the steps, run in order:
//
//     {"disposition": "tp"}                 the checked disposition's class ("fp", null, or none checked)
//     {"save_disabled": true}               the selection guard disables Save
//     {"load": ["uuid", ...], "remediable": true}     the alert page opens the dialog
//     {"load_selection": true, "force": true}         the manage page opens the dialog (force) or
//                                                     the guard changed (no force)
//     {"take": owner_id}                    the analyst agrees to take that owner's alerts
//     {"answer": n, "emails": 3}            the API answers the n-th count request (0-based)
//     {"fail": n}                           the n-th count request fails
//
// It prints the count requests and the button's state as JSON.

"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const STATIC = path.join(__dirname, "..", "..", "..", "app", "static", "js");
const scenario = JSON.parse(fs.readFileSync(0, "utf8"));

const by_id = new Map();

class Text {
    constructor(text) {
        this.textContent = String(text);
        this.children = [];
    }
}

class Element {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.dataset = {};
        this.listeners = {};
        this.style = {};
        this.className = "";
        this.value = "";
    }

    set id(value) {
        this._id = value;
        by_id.set(value, this);
    }

    get id() {
        return this._id;
    }

    get textContent() {
        return this.children.map(function(child) { return child.textContent; }).join("");
    }

    set textContent(value) {
        this.children = [new Text(value)];
    }

    appendChild(child) {
        this.children.push(child);
        if (child instanceof Element && child.id) {
            by_id.set(child.id, child);
        }
        return child;
    }

    replaceChildren() {
        this.children = [];
    }

    contains() {
        return false;
    }

    addEventListener(type, listener) {
        (this.listeners[type] = this.listeners[type] || []).push(listener);
    }
}

// the checked disposition radio, which sync_save_and_remediate() looks up
let checked_disposition = null;

const document = {
    activeElement: null,
    createElement: function(tag) { return new Element(tag); },
    createTextNode: function(text) { return new Text(text); },
    getElementById: function(id) { return by_id.get(id) || null; },
    querySelector: function(selector) {
        if (selector !== "#disposition_modal input[name=disposition]:checked") {
            throw new Error("unexpected selector " + selector);
        }
        return checked_disposition;
    },
};

const guard = new Element("div");
guard.id = "disposition_selection_guard";
guard.dataset.currentUserId = String(scenario.guard ? scenario.guard.user_id : 1);

const save = new Element("button");
save.id = "btn-disposition";

const button = new Element("button");
button.id = "btn-disposition-and-remediate";
button.style.display = "none";
button.dataset.remediable = "0";
const count = new Element("span");
count.id = "save_and_remediate_count";
button.appendChild(count);

(scenario.remediable || []).forEach(function(uuid) {
    const row = new Element("tr");
    row.id = "alert_row_" + uuid;
    row.dataset.remediable = "1";
});

// each count request, and the promise the scenario answers it through
const requests = [];

const context = {
    document: document,
    console: console,
    aceApi: {post: function(url, body) {
        return new Promise(function(resolve, reject) {
            requests.push({url: url, alert_uuids: body.alert_uuids, resolve: resolve, reject: reject});
        });
    }},
};
vm.createContext(context);
["selection_guard.js", "remediation.js"].forEach(function(name) {
    vm.runInContext(fs.readFileSync(path.join(STATIC, name), "utf8"), context, {filename: name});
});
context.dispatch = {guard: guard, save: save};

function settle() {
    return new Promise(function(resolve) { setImmediate(resolve); });
}

async function main() {
    vm.runInContext("SelectionGuard.render(dispatch.guard, " + JSON.stringify(scenario.guard ? scenario.guard.alerts : []) +
                    ", {action: 'disposition', submit: dispatch.save});", context);

    for (const step of scenario.steps || []) {
        if ("disposition" in step) {
            checked_disposition = step.disposition === undefined ? null : new Element("input");
            if (checked_disposition !== null && step.disposition !== null) {
                checked_disposition.dataset.dispositionClass = step.disposition;
            }
            vm.runInContext("sync_save_and_remediate();", context);
        } else if ("save_disabled" in step) {
            save.disabled = step.save_disabled;
            vm.runInContext("sync_save_and_remediate();", context);
        } else if ("load" in step) {
            context.step = step;
            vm.runInContext("load_save_and_remediate(step.load, step.remediable);", context);
        } else if ("load_selection" in step) {
            context.step = step;
            vm.runInContext("load_save_and_remediate_selection(dispatch.guard, step.force);", context);
        } else if ("take" in step) {
            const box = by_id.get("disposition_selection_guard_take_" + step.take);
            box.checked = true;
            box.listeners.change.forEach(function(listener) { listener(); });
        } else if ("answer" in step) {
            requests[step.answer].resolve({emails: step.emails, skipped: 0, unsupported: 0});
        } else if ("fail" in step) {
            requests[step.fail].reject(new Error("the API is down"));
        }
        await settle();
    }

    process.stdout.write(JSON.stringify({
        requests: requests.map(function(request) { return {url: request.url, alert_uuids: request.alert_uuids}; }),
        applied: vm.runInContext("SelectionGuard.applied(dispatch.guard)", context),
        visible: button.style.display !== "none",
        disabled: Boolean(button.disabled),
        count: count.textContent,
    }));
}

main().catch(function(error) {
    process.stderr.write(String(error && error.stack || error));
    process.exit(1);
});
