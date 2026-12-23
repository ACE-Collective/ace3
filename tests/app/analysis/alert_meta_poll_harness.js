// Runs the alert page's poll, check_alert_meta(), in node, for test_alert_meta_poll_script.py.
//
// It loads the real app/static/js/saq_analysis.js over a fake page: a jQuery with the few methods
// the poll uses, the header cells analysis/alert.html renders (only on the root alert view), the
// banner and ownership dialog analysis/index.html renders on every view, and an aceApi whose
// /meta replies the scenario gives. The scenario is JSON on stdin:
//
//     {"root_view": true,             // false: a sub-analysis view, with no header table
//      "page": {...},                 // what the page was rendered with (version, status, owner, ...)
//      "polls": [{...}, ...]}         // one /meta reply per poll, in order
//
// It prints the header rows, the banner, the dialog, the page globals and anything the poll
// logged, as JSON.

"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const STATIC = path.join(__dirname, "..", "..", "..", "app", "static", "js");
const scenario = JSON.parse(fs.readFileSync(0, "utf8"));
const page = scenario.page;

function escape(text) {
    return String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// an element is its tag, its classes and its inner HTML, which is all the poll reads or writes
class Element {
    constructor(tag, classes) {
        this.tag = tag;
        this.classes = new Set(classes || []);
        this.html = "";
        this.offsetWidth = 0;
        this.modal = null;
    }

    get outer() {
        return "<" + this.tag + ">" + this.html + "</" + this.tag + ">";
    }
}

const by_id = new Map();

function element(id, tag, classes) {
    const el = new Element(tag, classes);
    by_id.set(id, el);
    return el;
}

element("alert_updated_banner", "div", ["d-none"]);
element("ownership_check_warning", "div", ["d-none"]);
element("alert_ownership_changed_modal", "div");
element("alert_thief", "span");
element("alert_ownership_time", "span");
if (scenario.root_view) {
    element("alert-status-value", "td").html = escape(page.status);
    element("alert-owner-row", "tr", page.owner_id == null ? ["d-none"] : []);
    element("alert-owner-value", "td").html = page.owner_id == null ? "" : escape(page.owner_text);
    element("alert-disposition-row", "tr", page.disposition === "OPEN" ? ["d-none"] : []);
    element("alert-disposition-value", "td").html = page.disposition === "OPEN" ? "" : escape(page.disposition_text);
}

class Query {
    constructor(elements) {
        this.elements = elements;
        this.length = elements.length;
        elements.forEach((el, i) => { this[i] = el; });
    }

    text(value) {
        if (value === undefined) {
            return this.length ? this[0].html : "";
        }
        this.elements.forEach(el => { el.html = escape(value); });
        return this;
    }

    html(value) {
        if (value === undefined) {
            return this.length ? this[0].html : "";
        }
        this.elements.forEach(el => { el.html = value; });
        return this;
    }

    empty() {
        return this.html("");
    }

    append(child) {
        const html = child instanceof Query ? child.elements.map(el => el.outer).join("") : escape(child.text);
        this.elements.forEach(el => { el.html += html; });
        return this;
    }

    addClass(name) {
        this.elements.forEach(el => el.classes.add(name));
        return this;
    }

    removeClass(name) {
        this.elements.forEach(el => el.classes.delete(name));
        return this;
    }

    toggleClass(name, state) {
        this.elements.forEach(el => (state ? el.classes.add(name) : el.classes.delete(name)));
        return this;
    }

    modal(command) {
        this.elements.forEach(el => { el.modal = command; });
        return this;
    }

    each() {
        // only .lock-dependent is iterated, and the fake page has none
        return this;
    }
}

const document = {
    addEventListener: function() {},
    createTextNode: function(text) { return {text: text}; },
};

function $(selector) {
    if (typeof selector === "function" || selector === document) {
        // page setup the poll does not need
        return {ready: function() {}};
    }
    if (selector.startsWith("<")) {
        return new Query([new Element(selector.slice(1, -1))]);
    }
    if (selector.startsWith("#")) {
        const el = by_id.get(selector.slice(1));
        return new Query(el ? [el] : []);
    }
    return new Query([]);
}

const logged = [];
let reply = null;

const context = {
    $: $,
    jQuery: $,
    document: document,
    console: {log: function(message) { logged.push(String(message)); }},
    setTimeout: function() {},  // each poll is run by the scenario, not by the timer
    aceApi: {get: function() { return Promise.resolve(reply); }},
};
vm.createContext(context);

// what analysis/index.html renders on every view, and analysis/alert.html only on the root view
let globals = "var current_alert_version = " + JSON.stringify(page.version) + ";" +
    "var current_alert_owner_id = " + JSON.stringify(page.owner_id) + ";" +
    "var current_alert_owner_name = " + JSON.stringify(page.owner_name || null) + ";" +
    "var current_alert_owner_enabled = " + JSON.stringify(page.owner_id != null) + ";" +
    "var current_alert_disposition = " + JSON.stringify(page.disposition) + ";";
if (scenario.root_view) {
    globals += "var current_alert_is_locked = " + JSON.stringify(page.is_locked) + ";" +
        "var current_alert_status = " + JSON.stringify(page.status) + ";";
}
vm.runInContext(globals, context);
vm.runInContext(fs.readFileSync(path.join(STATIC, "saq_analysis.js"), "utf8"), context, {filename: "saq_analysis.js"});
vm.runInContext("current_alert_uuid = 'a1';", context);

function settle() {
    return new Promise(function(resolve) { setImmediate(resolve); });
}

function shown(id) {
    const el = by_id.get(id);
    if (!el) {
        return null;
    }
    return {html: el.html, hidden: el.classes.has("d-none"), flashed: el.classes.has("live-field-updated")};
}

async function main() {
    for (const poll of scenario.polls) {
        reply = poll;
        for (const el of by_id.values()) {
            el.classes.delete("live-field-updated");
        }
        vm.runInContext("check_alert_meta();", context);
        await settle();
    }

    process.stdout.write(JSON.stringify({
        status: shown("alert-status-value"),
        owner_row: shown("alert-owner-row"),
        owner: shown("alert-owner-value"),
        disposition_row: shown("alert-disposition-row"),
        disposition: shown("alert-disposition-value"),
        banner_hidden: by_id.get("alert_updated_banner").classes.has("d-none"),
        modal: by_id.get("alert_ownership_changed_modal").modal,
        owner_id: vm.runInContext("current_alert_owner_id", context),
        disposition_global: vm.runInContext("current_alert_disposition", context),
        logged: logged,
    }));
}

main().catch(function(error) {
    process.stderr.write(String(error && error.stack || error));
    process.exit(1);
});
