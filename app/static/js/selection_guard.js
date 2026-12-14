// The selection guard of the bulk alert actions (set disposition, take or assign ownership).
//
// Before an action runs, it shows what the selection actually holds -- how many alerts, in
// which queues, owned by whom -- so a select-all that swept in someone else's alerts is
// visible before it lands rather than after. Each group can be unchecked in one click.
//
// It also asks before touching another analyst's alerts. The server enforces that rule
// (check_alert_ownership in saq/database/util/alert.py): an alert owned by another active
// analyst changes only when the request names it in the take_owned field, as
// alert_uuid:owner_id pairs, the owner being who had the alert when the analyst looked.
// Each such owner gets a checkbox here, unchecked, so the safe default is to leave their
// alerts alone. A selection spanning more than one queue must be acknowledged before a
// disposition can be saved.
//
// A frozen alert (its disposition, SIMULATED, is one only ACE sets) never has its disposition
// changed by hand: the server leaves it alone, so the guard says so up front, with the page's
// note on what to do instead, and doesn't count it as anyone's alert to take.
//
// Pages describe each selected alert as
//   {uuid, queue, owner_id, owner_name, owner_enabled, disposition, frozen, frozen_note}
// (frozen_note optional) and call render() when the dialog opens. The container carries
// data-current-user-id.

var SelectionGuard = (function() {
    "use strict";

    const ACTIONS = {
        disposition: {
            verb_many: function(n) { return "set the disposition of " + n + " " + plural(n, "alert"); },
            take_many: function(n, name) { return "Take " + n + " " + plural(n, "alert") + " from " + name + " and set " + (n == 1 ? "its" : "their") + " disposition"; },
            take_one: function(name) { return "Take this alert from " + name + " and set its disposition"; },
            confirm_verb: function() { return "take"; },
            check_queues: true,
            leaves_frozen: true,
        },
        take: {
            verb_many: function(n) { return "take ownership of " + n + " " + plural(n, "alert"); },
            take_many: function(n, name) { return "Take " + n + " " + plural(n, "alert") + " from " + name; },
            take_one: function(name) { return "Take this alert from " + name; },
            confirm_verb: function() { return "take"; },
            check_queues: false,
            leaves_frozen: false,
        },
        // giving the alerts to options.new_owner_id (options.new_owner_name), or unassigning them
        // when it is null
        assign: {
            verb_many: function(n, options) {
                return options.new_owner_id == null
                    ? "unassign " + n + " " + plural(n, "alert")
                    : "assign " + n + " " + plural(n, "alert") + " to " + options.new_owner_name;
            },
            take_many: function(n, name, options) {
                return (options.new_owner_id == null ? "Unassign " : "Reassign ") + n + " " + plural(n, "alert") + " from " + name;
            },
            take_one: function(name, options) {
                return (options.new_owner_id == null ? "Unassign" : "Reassign") + " this alert from " + name;
            },
            confirm_verb: function(options) { return options.new_owner_id == null ? "unassign" : "reassign"; },
            check_queues: false,
            leaves_frozen: false,
        },
    };

    function plural(n, word) {
        return n == 1 ? word : word + "s";
    }

    function current_user_id(container) {
        return Number(container.dataset.currentUserId);
    }

    // true when changing the alert needs its owner's alerts to be taken first: it belongs to an
    // active analyst other than the user and other than new_owner_id, who an assignment gives
    // it to (it is theirs either way). A frozen alert belongs to ACE's automation user, and its
    // disposition isn't changed whoever takes it.
    function owned_by_another(alert, user_id, new_owner_id) {
        return !alert.frozen && alert.owner_id != null && alert.owner_id !== user_id && alert.owner_enabled
            && (new_owner_id == null || alert.owner_id !== new_owner_id);
    }

    // true when any of these alerts belongs to another active analyst
    function needs_confirmation(alerts, user_id, new_owner_id) {
        return alerts.some(function(alert) { return owned_by_another(alert, user_id, new_owner_id); });
    }

    // groups alerts by key_of(alert), keeping first-seen order; each group is
    // {key, label, uuids}
    function group_by(alerts, key_of, label_of) {
        const groups = new Map();
        alerts.forEach(function(alert) {
            const key = key_of(alert);
            if (!groups.has(key)) {
                groups.set(key, { key: key, label: label_of(alert), uuids: [] });
            }
            groups.get(key).uuids.push(alert.uuid);
        });
        return Array.from(groups.values());
    }

    function owner_label(alert, user_id) {
        if (alert.owner_id == null) return "unowned";
        if (alert.owner_id === user_id) return "you";
        return alert.owner_enabled ? alert.owner_name : alert.owner_name + " (disabled)";
    }

    function element(tag, class_name, text) {
        const node = document.createElement(tag);
        if (class_name) node.className = class_name;
        if (text != null) node.textContent = text;
        return node;
    }

    // one line of the breakdown: "Queues  default 20  jdoe 3". With more than one group and
    // a way to deselect, each group is a button that unchecks its alerts.
    function breakdown_row(label, groups, state) {
        const row = element("div", "d-flex flex-wrap align-items-center gap-1 mb-1");
        row.appendChild(element("span", "text-muted me-1", label));
        const removable = groups.length > 1 && state.options.on_deselect;
        groups.forEach(function(group) {
            const text = group.label + " " + group.uuids.length;
            if (!removable) {
                row.appendChild(element("span", "badge bg-body-secondary text-body-emphasis border", text));
                return;
            }

            const chip = element("button", "btn btn-sm btn-outline-secondary py-0");
            chip.type = "button";
            chip.title = "Uncheck these " + group.uuids.length + " " + plural(group.uuids.length, "alert");
            chip.appendChild(document.createTextNode(text + " "));
            chip.appendChild(element("span", "bi bi-x"));
            chip.addEventListener("click", function() {
                const removed = new Set(group.uuids);
                state.options.on_deselect(group.uuids);
                state.alerts = state.alerts.filter(function(alert) { return !removed.has(alert.uuid); });
                draw(state);
            });
            row.appendChild(chip);
        });
        return row;
    }

    function checkbox(id, text, checked, on_change) {
        const wrapper = element("div", "form-check mt-1");
        const input = element("input", "form-check-input");
        input.type = "checkbox";
        input.id = id;
        input.checked = checked;
        input.addEventListener("change", function() { on_change(input.checked); });
        const label = element("label", "form-check-label", text);
        label.htmlFor = id;
        wrapper.appendChild(input);
        wrapper.appendChild(label);
        return wrapper;
    }

    function draw(state) {
        const container = state.container;
        const action = ACTIONS[state.options.action];
        const user_id = current_user_id(container);
        const new_owner_id = state.options.new_owner_id;
        const alerts = state.alerts;
        const id_prefix = (container.id || "selection_guard") + "_";
        // redrawing replaces the checkbox the analyst just used; keep keyboard focus on it
        const focused_id = container.contains(document.activeElement) ? document.activeElement.id : null;
        container.replaceChildren();

        // the other analysts whose alerts are selected, and which of them the analyst
        // agreed to take alerts from
        const other_owners = group_by(
            alerts.filter(function(alert) { return owned_by_another(alert, user_id, new_owner_id); }),
            function(alert) { return alert.owner_id; },
            function(alert) { return alert.owner_name; });
        const queues = group_by(alerts, function(alert) { return alert.queue; }, function(alert) { return alert.queue; });
        const queue_check_needed = action.check_queues && queues.length > 1;

        const left_alone = other_owners
            .filter(function(owner) { return !state.taken.has(owner.key); })
            .reduce(function(total, owner) { return total + owner.uuids.length; }, 0);
        const frozen = action.leaves_frozen ? alerts.filter(function(alert) { return alert.frozen; }) : [];
        state.applied = alerts.filter(function(alert) {
            return !(action.leaves_frozen && alert.frozen)
                && !(owned_by_another(alert, user_id, new_owner_id) && !state.taken.has(alert.owner_id));
        }).map(function(alert) { return alert.uuid; });
        const applied = state.applied.length;

        if (alerts.length == 0) {
            container.appendChild(element("div", "small text-muted", "No alerts are selected."));
        }

        if (alerts.length > 1) {
            const summary = element("div", "border rounded p-2 mb-2");
            summary.appendChild(element("div", "fw-semibold mb-1", alerts.length + " alerts selected"));
            summary.appendChild(breakdown_row("Queues", queues, state));
            summary.appendChild(breakdown_row("Owners", group_by(alerts,
                function(alert) { return alert.owner_id == null ? "none" : alert.owner_id; },
                function(alert) { return owner_label(alert, user_id); }), state));
            if (state.options.action === "disposition") {
                summary.appendChild(breakdown_row("Dispositions", group_by(alerts,
                    function(alert) { return alert.disposition || "OPEN"; },
                    function(alert) { return alert.disposition || "OPEN"; }), state));
            }
            container.appendChild(summary);
        }

        if (queue_check_needed) {
            const warning = element("div", "alert alert-warning py-2 mb-2");
            warning.appendChild(element("div", null,
                "These alerts are in " + queues.length + " queues. Make sure every one of them is meant to change."));
            warning.appendChild(checkbox(id_prefix + "queues", "Change alerts in all " + queues.length + " queues",
                state.queues_confirmed, function(checked) { state.queues_confirmed = checked; draw(state); }));
            container.appendChild(warning);
        }

        if (frozen.length) {
            const note = element("div", "alert alert-secondary py-2 mb-2");
            if (alerts.length == 1) {
                note.textContent = frozen[0].frozen_note || "Only ACE sets this alert's disposition (" +
                    frozen[0].disposition + "), so it can't be changed by hand.";
            } else {
                const names = group_by(frozen, function(alert) { return alert.disposition; },
                                       function(alert) { return alert.disposition; })
                    .map(function(group) { return group.label; }).join(", ");
                note.textContent = frozen.length + " of these alerts " + (frozen.length == 1 ? "is " : "are ") + names +
                    ", a disposition only ACE sets, and " + (frozen.length == 1 ? "it is" : "they are") + " left alone. " +
                    "Test alerts are part of an SVS test run: to treat one as a real alert, use Disassociate from run on its page.";
            }
            container.appendChild(note);
        }

        other_owners.forEach(function(owner) {
            const warning = element("div", "alert alert-warning py-2 mb-2");
            const count = owner.uuids.length;
            warning.appendChild(element("div", null, alerts.length == 1
                ? "This alert is owned by " + owner.label + "."
                : count + " of these alerts " + (count == 1 ? "is" : "are") + " owned by " + owner.label + "."));
            const text = alerts.length == 1
                ? action.take_one(owner.label, state.options)
                : action.take_many(count, owner.label, state.options);
            warning.appendChild(checkbox(id_prefix + "take_" + owner.key, text, state.taken.has(owner.key), function(checked) {
                if (checked) {
                    state.taken.add(owner.key);
                } else {
                    state.taken.delete(owner.key);
                }
                draw(state);
            }));
            container.appendChild(warning);
        });

        // what the button will actually do, once anything needs spelling out
        if (alerts.length > 0 && applied == 0) {
            container.appendChild(element("div", "small text-muted", left_alone == 0
                ? "Nothing will change."
                : "Nothing will change unless you " + action.confirm_verb(state.options) + " " +
                  (left_alone == 1 ? "it" : "them") + " from " +
                  (other_owners.length == 1 ? other_owners[0].label : "their owners") + "."));
        } else if (alerts.length > 1 || other_owners.length) {
            let outcome = "This will " + action.verb_many(applied, state.options);
            if (left_alone > 0) {
                outcome += " and leave " + left_alone + " owned by " + (other_owners.length == 1 ? other_owners[0].label : "other analysts") + " alone";
            }
            if (frozen.length > 0) {
                outcome += (left_alone > 0 ? ", and " : " and leave ") + frozen.length + " that only ACE sets alone";
            }
            if (queue_check_needed && !state.queues_confirmed) {
                outcome += " once you confirm the queues";
            }
            container.appendChild(element("div", "small text-muted", outcome + "."));
        }

        // the confirmations the server acts on
        const take_owned = [];
        other_owners.forEach(function(owner) {
            if (state.taken.has(owner.key)) {
                owner.uuids.forEach(function(uuid) { take_owned.push(uuid + ":" + owner.key); });
            }
        });
        state.take_owned = take_owned.join(",");
        const field = element("input");
        field.type = "hidden";
        field.name = "take_owned";
        field.value = state.take_owned;
        container.appendChild(field);

        if (state.options.submit) {
            state.options.submit.disabled = applied == 0 || (queue_check_needed && !state.queues_confirmed);
        }

        if (focused_id) {
            const refocus = document.getElementById(focused_id);
            if (refocus) refocus.focus();
        }
    }

    // Renders the guard for the given alerts into container.
    //   options.action     "disposition", "take" or "assign"
    //   options.new_owner_id, options.new_owner_name  for "assign": who gets the alerts (null
    //                      unassigns them); alerts they already own need no confirmation
    //   options.submit     the button that runs the action; disabled until it would do something
    //   options.on_deselect(uuids)  unchecks alerts on the page; omit where there is no selection
    function render(container, alerts, options) {
        const state = {
            container: container,
            alerts: alerts,
            options: options,
            taken: new Set(),
            queues_confirmed: false,
            take_owned: "",
            applied: [],
        };
        container._selection_guard = state;
        draw(state);
    }

    // the take_owned value for a guard rendered into container, for callers that post it
    // themselves rather than submitting the surrounding form
    function take_owned(container) {
        const state = container._selection_guard;
        return state ? state.take_owned : "";
    }

    // the uuids of the alerts the action will change, as the server decides it: not those of
    // another analyst the user did not agree to take, and for a disposition not the frozen ones
    function applied(container) {
        const state = container._selection_guard;
        return state ? state.applied : [];
    }

    return {
        applied: applied,
        needs_confirmation: needs_confirmation,
        owned_by_another: owned_by_another,
        render: render,
        take_owned: take_owned,
    };
})();
