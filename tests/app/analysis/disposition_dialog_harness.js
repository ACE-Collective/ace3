// Runs the disposition dialog's scripts in node, for test_disposition_dialog_script.py.
//
// It loads the real app/static/js/selection_guard.js and remediation.js over a fake page: the
// DOM the guard builds its nodes in, the dialog's form, a jQuery that records what the scripts
// ask of the remediation dialogs, a fetch that answers from the scenario and an aceApi that
// records the remediation target lookup. The scenario is JSON on stdin:
//
//     {"guard": {"user_id": 1, "alerts": [...], "take": [owner_id, ...]},   // optional, else no alerts
//      "form": [[name, value], ...],         // the dialog's fields besides the guard's take_owned
//      "remediate": {"alert_uuids": [...], "extra": {...}},     // optional, or
//      "remediate": {"selection": [...]},       // the manage page's checked alerts
//      "response": {"type": "opaqueredirect", "ok": false, "status": 0, "body": ""},
//      "events": ["#remediation-modal show.bs.modal", ...]}    // fired once the fetch answered
//
// "selection" runs the manage page's Save and Remediate over its checked alerts, through
// disposition_and_remediate_selection(). It prints what the guard and the scripts did, as JSON.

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

    // every element under this one, in document order
    descendants() {
        const found = [];
        (function walk(node) {
            node.children.forEach(function(child) {
                if (child instanceof Element) {
                    found.push(child);
                    walk(child);
                }
            });
        })(this);
        return found;
    }
}

const document = {
    activeElement: null,
    createElement: function(tag) { return new Element(tag); },
    createTextNode: function(text) { return new Text(text); },
    getElementById: function(id) { return by_id.get(id) || null; },
};

// the dialog's form: its fields, then the guard's hidden take_owned, as FormData would read them
const form = new Element("form");
form.id = "disposition-form";
form.action = "/ace/analysis/set_disposition";
form.fields = scenario.form || [];

const guard = new Element("div");
guard.id = "disposition_selection_guard";
guard.dataset.currentUserId = String(scenario.guard ? scenario.guard.user_id : 1);

const save = new Element("button");
save.id = "btn-disposition";

class FormData {
    constructor(element) {
        const fields = element.fields.slice();
        guard.descendants().forEach(function(input) {
            if (input.type === "hidden" && input.name) {
                fields.push([input.name, input.value]);
            }
        });
        this.fields = fields;
    }

    [Symbol.iterator]() {
        return this.fields[Symbol.iterator]();
    }
}

// jQuery, for what remediation.js asks of the remediation dialogs: one-shot event handlers
// that the scenario's events fire, and modal() and text() calls it records
const handlers = [];
const modals = [];

function jquery(selector) {
    return {
        one: function(event, handler) { handlers.push({selector: selector, event: event, handler: handler}); return this; },
        modal: function(command) { modals.push([selector, command]); return this; },
        text: function() { return this; },
    };
}

function fire(selector, event) {
    const index = handlers.findIndex(function(entry) { return entry.selector === selector && entry.event === event; });
    if (index >= 0) {
        handlers.splice(index, 1)[0].handler();
    }
}

const fetches = [];
const lookups = [];
const alerts = [];
let reloads = 0;

const response = scenario.response || {type: "opaqueredirect", ok: false, status: 0, body: ""};

const context = {
    document: document,
    console: console,
    FormData: FormData,
    URLSearchParams: URLSearchParams,
    $: jquery,
    alert: function(message) { alerts.push(message); },
    window: {location: {reload: function() { reloads += 1; }}},
    fetch: function(url, options) {
        fetches.push({url: url, method: options.method, redirect: options.redirect,
                      body: Array.from(options.body.entries())});
        return Promise.resolve({type: response.type, ok: response.ok, status: response.status,
                                statusText: "", text: function() { return Promise.resolve(response.body); }});
    },
    // the lookup never answers: what the dialog renders is not what these tests are about
    aceApi: {post: function(url, body) { lookups.push({url: url, alert_uuids: body.alert_uuids}); return new Promise(function() {}); }},
};
vm.createContext(context);
["selection_guard.js", "remediation.js"].forEach(function(name) {
    vm.runInContext(fs.readFileSync(path.join(STATIC, name), "utf8"), context, {filename: name});
});
context.dispatch = {guard: guard, save: save, form: form};

const output = {};

// the pages render the guard as the dialog opens, so the form always carries its take_owned
vm.runInContext("SelectionGuard.render(dispatch.guard, " + JSON.stringify(scenario.guard ? scenario.guard.alerts : []) +
                ", {action: 'disposition', submit: dispatch.save});", context);
if (scenario.guard) {
    (scenario.guard.take || []).forEach(function(owner_id) {
        const box = by_id.get("disposition_selection_guard_take_" + owner_id);
        box.checked = true;
        box.listeners.change.forEach(function(listener) { listener(); });
    });
    output.applied = vm.runInContext("SelectionGuard.applied(dispatch.guard)", context);
    output.save_disabled = save.disabled;
}

async function main() {
    if (scenario.remediate) {
        if (scenario.remediate.selection) {
            context.remediate_selection = scenario.remediate.selection;
            vm.runInContext("disposition_and_remediate_selection(remediate_selection);", context);
        } else {
            context.remediate_uuids = scenario.remediate.alert_uuids;
            context.remediate_extra = scenario.remediate.extra;
            vm.runInContext("disposition_and_remediate(remediate_uuids, remediate_extra);", context);
        }
        // let the fetch and its handlers run
        await new Promise(function(resolve) { setImmediate(resolve); });
        (scenario.events || []).forEach(function(spec) {
            const [selector, event] = spec.split(" ");
            fire(selector, event);
        });
    }
    output.fetches = fetches;
    output.lookups = lookups;
    output.alerts = alerts;
    output.modals = modals;
    output.reloads = reloads;
    process.stdout.write(JSON.stringify(output));
}

main().catch(function(error) {
    process.stderr.write(String(error && error.stack || error));
    process.exit(1);
});
