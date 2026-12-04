// Runs the Signatures -> Tuning page's script in node, for test_tuning_page_script.py.
//
// It loads the real app/static/js/ace_api.js and signatures_tuning.js over a fake page: just
// enough of the DOM for the script to build its nodes, an element for each id in the page's
// template (app/templates/signatures/tuning.html), a FilterListPage that records what the page
// gave it, and a fetch that answers from the scenario. The scenario is JSON on stdin:
//
//     {"dataset": {...},                // the page element's data attributes
//      "item": {...},                   // the list row that is opened
//      "responses": [{"method", "url", "status", "body"}, ...],    // each answers one call
//      "actions": ["open", "withdraw <alert uuid>", "more"]}
//
// It prints what the page shows after the last action, and every call the script made, as JSON.
// A call the scenario has no answer for, or an assignment to innerHTML, fails the run.

"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const APP = path.join(__dirname, "..", "..", "..", "app");
const STATIC = path.join(APP, "static", "js");
const TEMPLATE = path.join(APP, "templates", "signatures", "tuning.html");
const scenario = JSON.parse(fs.readFileSync(0, "utf8"));

class Node {
    constructor() {
        this.children = [];
    }
}

class Text extends Node {
    constructor(text) {
        super();
        this.textContent = String(text);
    }
}

class Element extends Node {
    constructor(tag) {
        super();
        this.tagName = tag.toUpperCase();
        this.className = "";
        this.dataset = {};
        this.listeners = {};
    }

    get textContent() {
        return this.children.map(function(child) { return child.textContent; }).join("");
    }

    set textContent(value) {
        this.children = [new Text(value)];
    }

    set innerHTML(value) {
        throw new Error("the page set innerHTML: " + value);
    }

    appendChild(child) {
        this.children.push(child);
        return child;
    }

    append(...children) {
        children.forEach((child) => this.children.push(child instanceof Node ? child : new Text(child)));
    }

    replaceChildren(...children) {
        this.children = [];
        this.append(...children);
    }

    setAttribute() {}

    addEventListener(type, listener) {
        (this.listeners[type] = this.listeners[type] || []).push(listener);
    }

    click() {
        if (!this.disabled) {
            (this.listeners.click || []).forEach(function(listener) { listener({preventDefault: function() {}}); });
        }
    }

    get classList() {
        const element = this;
        return {
            toggle: function(name, force) {
                const names = element.className.split(" ").filter(function(item) { return item && item !== name; });
                if (force) {
                    names.push(name);
                }
                element.className = names.join(" ");
            },
        };
    }

    has_class(name) {
        return this.className.split(" ").indexOf(name) >= 0;
    }

    // every element under this one that test() accepts, in document order
    find(test) {
        const found = [];
        (function walk(node) {
            node.children.forEach(function(child) {
                if (child instanceof Element && test(child)) {
                    found.push(child);
                }
                walk(child);
            });
        })(this);
        return found;
    }
}

function tagged(tag) {
    return function(element) { return element.tagName === tag; };
}

function button_named(text) {
    return function(element) { return element.tagName === "BUTTON" && element.textContent === text; };
}

// The page has the elements the template gives an id, and no others. An id the script looks up
// that the template does not have is null here, as it is in the browser.
const elements = {};
for (const match of fs.readFileSync(TEMPLATE, "utf8").matchAll(/\sid="([^"]+)"/g)) {
    elements[match[1]] = new Element("div");
}

// an element the harness reads; a run on a template without it says which one is missing
function page_element(id) {
    if (!elements[id]) {
        throw new Error(TEMPLATE + " has no element with id " + id);
    }
    return elements[id];
}

page_element("tuning_page").dataset = scenario.dataset;

const ready = [];
const calls = [];
const shown = {modal: false, refreshes: 0, list: null};

globalThis.Node = Node;
globalThis.document = {
    createElement: function(tag) { return new Element(tag); },
    getElementById: function(id) { return elements[id] || null; },
    addEventListener: function(type, listener) { ready.push(listener); },
};
globalThis.bootstrap = {Modal: {getOrCreateInstance: function(element) {
    // bootstrap shows nothing for an element the page does not have
    if (!(element instanceof Element)) {
        throw new Error("the page asked for a modal on " + element);
    }
    return {show: function() { shown.modal = true; }};
}}};
globalThis.FilterListPage = {create: function(options) {
    shown.list = options;
    return {refresh: function() { shown.refreshes += 1; }};
}};
globalThis.fetch = function(url, options) {
    calls.push([options.method, url]);
    const index = scenario.responses.findIndex(function(response) {
        return response.method === options.method && response.url === url;
    });
    if (index < 0) {
        // the script would show this as a failed call, so the run fails by itself
        process.stderr.write("the scenario has no answer for " + options.method + " " + url + "\n");
        process.exit(1);
    }
    const response = scenario.responses.splice(index, 1)[0];
    return Promise.resolve({
        ok: response.status < 400,
        status: response.status,
        statusText: "",
        text: function() { return Promise.resolve(JSON.stringify(response.body)); },
    });
};

["ace_api.js", "signatures_tuning.js"].forEach(function(name) {
    vm.runInThisContext(fs.readFileSync(path.join(STATIC, name), "utf8"), {filename: name});
});
ready.forEach(function(listener) { listener(); });

const body = page_element("tuning_requests_body");

function request_rows() {
    return body.find(tagged("TBODY")).flatMap(function(tbody) { return tbody.find(tagged("TR")); });
}

function act(action) {
    const [verb, argument] = action.split(" ");
    if (verb === "open") {
        // the Signature column's cell is what opens an item
        shown.list.columns[0].render(scenario.item).click();
    } else if (verb === "withdraw") {
        const row = request_rows().find(function(tr) { return tr.children[0].textContent === argument; });
        row.find(button_named("Withdraw"))[0].click();
    } else if (verb === "more") {
        body.find(button_named("More"))[0].click();
    } else {
        throw new Error("unknown action " + action);
    }
    // the fake fetch resolves in microtasks, which all run before the next macrotask
    return new Promise(function(resolve) { setImmediate(resolve); });
}

function text_of(node) {
    return node instanceof Node ? node.textContent : String(node === null || node === undefined ? "" : node);
}

function report() {
    const terms = body.find(tagged("DT"));
    const values = body.find(tagged("DD"));
    const summary = {};
    terms.forEach(function(term, index) { summary[term.textContent] = values[index].textContent; });

    const row = {};
    shown.list.columns.forEach(function(column) { row[column.label] = text_of(column.render(scenario.item)); });

    return {
        list: {api: shown.list.api, screen: shown.list.screen, tz: shown.list.tz, exports: shown.list.exports, row: row,
               root_is_list: shown.list.root === page_element("tuning_list")},
        modal_shown: shown.modal,
        title: page_element("tuning_requests_title").textContent,
        summary: summary,
        requests: request_rows().map(function(tr) {
            const links = tr.find(tagged("A"));
            const withdraw = tr.find(button_named("Withdraw"));
            return {
                cells: tr.children.map(function(cell) { return cell.textContent; }),
                // the first cell's parts: the alert link, or a monitor's name and reference
                source: tr.children[0].children.map(function(part) { return part.textContent; }),
                comment_class: tr.children[4].className,
                alert_href: links.length ? links[0].href : null,
                withdraw: withdraw.length > 0,
                withdraw_disabled: withdraw.length > 0 && !!withdraw[0].disabled,
            };
        }),
        notes: body.find(function(element) { return element.has_class("alert-info"); })
            .map(function(element) { return element.textContent; }),
        errors: body.find(function(element) { return element.has_class("alert-danger") && !element.has_class("d-none"); })
            .map(function(element) { return element.textContent; }),
        more: body.find(button_named("More")).length > 0,
        tags: Array.from(new Set(body.find(function() { return true; }).map(function(element) { return element.tagName; }))).sort(),
        refreshes: shown.refreshes,
        calls: calls,
    };
}

scenario.actions.reduce(function(done, action) { return done.then(function() { return act(action); }); }, Promise.resolve())
    .then(function() { process.stdout.write(JSON.stringify(report())); })
    .catch(function(err) {
        process.stderr.write(String(err && err.stack || err) + "\n");
        process.exit(1);
    });
