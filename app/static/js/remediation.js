// The remediation dialog of the alert pages (base.html): the remediation targets of the selected
// alerts, from /api/v2/remediation, and the Remediate / Restore / Stop / Clear actions on the
// targets ticked in it.

function toggle_all_remediation_targets() {
    var checked = $("input[name='all_remediation_targets']").prop("checked");
    $("input[name='remediation_target']").prop("checked", checked);
}

// the table's columns after the checkbox, each with what its cells hold; only Value wraps (the
// dialog breaks a long value anywhere), every other column is as wide as its longest entry
const REMEDIATION_TARGET_COLUMNS = [
    {title: "Type", nowrap: true, text: function(target) { return target.observable_type; }},
    {title: "Value", nowrap: false, text: function(target) { return target.observable_value; }},
    {title: "Remediator", nowrap: true, text: function(target) { return target.remediator_display_name || target.remediator; }},
    {title: "Action", nowrap: true, text: function(target) { return target.current ? target.current.action : ""; }},
    {title: "Status", nowrap: true, text: function(target) { return target.current ? target.current.status : ""; }},
    {title: "Result", nowrap: true, text: function(target) { return target.current ? target.current.result : ""; }},
];

function remediation_cell(row, tag, column, text) {
    const cell = document.createElement(tag);
    if (column.nowrap) {
        cell.className = "text-nowrap";
    }
    cell.textContent = text || "";
    row.appendChild(cell);
}

// builds the targets table; each checkbox carries its target and the id of the target's latest
// remediation, which Stop and Clear act on. The rows go in a tbody, which Bootstrap's table
// styles (stripes, cell padding) select on.
function render_remediation_targets(targets) {
    const table = document.createElement("table");
    table.className = "table table-striped";

    const header = table.createTHead().insertRow();
    const all = document.createElement("th");
    all.width = 20;
    const all_box = document.createElement("input");
    all_box.type = "checkbox";
    all_box.name = "all_remediation_targets";
    all_box.onchange = toggle_all_remediation_targets;
    all.appendChild(all_box);
    header.appendChild(all);
    REMEDIATION_TARGET_COLUMNS.forEach(function(column) {
        remediation_cell(header, "th", column, column.title);
    });

    const body = table.createTBody();
    targets.forEach(function(target) {
        const row = body.insertRow();
        const select = document.createElement("td");
        const box = document.createElement("input");
        box.type = "checkbox";
        box.name = "remediation_target";
        box.dataset.remediator = target.remediator;
        box.dataset.observableType = target.observable_type;
        box.dataset.observableValue = target.observable_value;
        if (target.current) {
            box.dataset.currentId = target.current.id;
        }
        select.appendChild(box);
        row.appendChild(select);

        REMEDIATION_TARGET_COLUMNS.forEach(function(column) {
            remediation_cell(row, "td", column, column.text(target));
        });
    });

    $("#remediation-selection-body").empty().append(table);
}

function get_remediation_targets() {
    return $("input[name='remediation_target']:checked").map(function() {
        return {
            remediator: this.dataset.remediator,
            observable_type: this.dataset.observableType,
            observable_value: this.dataset.observableValue,
            current_id: this.dataset.currentId ? Number(this.dataset.currentId) : null,
        };
    }).get();
}

function check_targets_selected(targets) {
    if (targets.length === 0) {
        alert("Select at least one remediation target");
        return false;
    }

    return true;
}

function show_remediation_targets(alert_uuids) {
    $('#remediation-selection-body').text('loading data...');
    $('#remediation-selection-modal').modal('show');
    aceApi.post("/remediation/targets/lookup", {alert_uuids: alert_uuids})
    .then(function(result) { render_remediation_targets(result.data); })
    .catch(function(err) {
        $('#remediation-selection-modal').modal('hide');
        alert('Failed to load remediation targets: ' + err.message);
    });
}

// Save and Remediate in the disposition dialog (base.html) submits the dialog's form like Save,
// with remediate=1: set_disposition then queues the removal of the email of the alerts it changed.
// The button shows for a tp disposition of alerts with email to remediate, and is enabled once it
// knows how many emails it would remove, when that is any, and when Save is (the selection guard
// enables and disables Save). base.html calls this as the disposition and Save change.
function sync_save_and_remediate() {
    const button = document.getElementById("btn-disposition-and-remediate");
    const save = document.getElementById("btn-disposition");
    if (!button || !save) {
        return;
    }
    const checked = document.querySelector("#disposition_modal input[name=disposition]:checked");
    const tp = checked !== null && checked.dataset.dispositionClass === "tp";
    button.style.display = tp && button.dataset.remediable === "1" ? "" : "none";
    const emails = button.dataset.emails;
    button.disabled = save.disabled || !emails || emails === "0";
}

// the page calls this as the dialog opens, with the alerts the disposition will change and whether
// one of them has email to remediate; the count comes from the API, and a reply for an earlier
// call is ignored
let save_and_remediate_request = 0;
function load_save_and_remediate(alert_uuids, remediable) {
    const button = document.getElementById("btn-disposition-and-remediate");
    const count = document.getElementById("save_and_remediate_count");
    if (!button || !count) {
        return;
    }
    const request = ++save_and_remediate_request;
    button.dataset.remediable = remediable && alert_uuids.length ? "1" : "0";
    button.dataset.emails = "";
    count.textContent = "";
    if (button.dataset.remediable !== "1") {
        sync_save_and_remediate();
        return;
    }

    count.textContent = "(counting emails...)";
    sync_save_and_remediate();
    aceApi.post("/remediation/alert-email-removals/preview", {alert_uuids: alert_uuids})
    .then(function(result) {
        if (request !== save_and_remediate_request) {
            return;
        }
        button.dataset.emails = String(result.emails);
        count.textContent = result.emails === 0 ? "(nothing left to remove)"
            : "(" + result.emails + (result.emails === 1 ? " email)" : " emails)");
        sync_save_and_remediate();
    })
    .catch(function() {
        if (request !== save_and_remediate_request) {
            return;
        }
        // the server finds the emails itself, so the button still works without the count
        button.dataset.emails = "unknown";
        count.textContent = "(email count unavailable)";
        sync_save_and_remediate();
    });
}

// the manage page: the alerts the disposition will change are those the selection guard rendered
// in guard applies it to (SelectionGuard.applied), which it recomputes as the analyst agrees to
// take alerts from their owners or unchecks some; their rows say which have email to remediate
// (data-remediable). The count is asked again only when they change, or when force is set (the
// dialog opened).
let save_and_remediate_alerts = null;
function load_save_and_remediate_selection(guard, force) {
    const changed = SelectionGuard.applied(guard);
    if (!force && changed.join(",") === save_and_remediate_alerts) {
        return;
    }
    save_and_remediate_alerts = changed.join(",");
    load_save_and_remediate(changed, changed.some(function(uuid) {
        const row = document.getElementById("alert_row_" + uuid);
        return row !== null && row.dataset.remediable === "1";
    }));
}

// closes the selection, opens the result dialog with a progress message, and returns the targets
// ticked in the selection
function start_remediation_action(progress) {
    const targets = get_remediation_targets();
    if (!check_targets_selected(targets)) {
        return null;
    }

    $('#remediation-selection-modal').modal('hide');
    $('#remediation-body').text(progress);
    $('#remediation-modal').modal('show');
    return targets;
}

function report_remediation(message) {
    $('#remediation-body').text(message);
}

function queue_remediations(action, progress) {
    const targets = start_remediation_action(progress);
    if (targets === null) {
        return;
    }

    aceApi.post("/remediation/remediations", {
        action: action,
        targets: targets.map(function(target) {
            return {remediator: target.remediator, observable_type: target.observable_type, observable_value: target.observable_value};
        }),
    })
    .then(function(result) { report_remediation("queued " + result.data.length + " remediation(s)"); })
    .catch(function(err) { report_remediation("Failed to queue remediation: " + err.message); });
}

function restore_remediation_targets() {
    queue_remediations("restore", "restoring targets...");
}

function remove_remediation_targets() {
    queue_remediations("remove", "removing targets...");
}

// Stop and Clear act on each ticked target's latest remediation, one request each, and report
// how many succeeded and why the others did not
function act_on_current_remediations(progress, request, done) {
    const targets = start_remediation_action(progress);
    if (targets === null) {
        return;
    }

    const ids = targets.map(function(target) { return target.current_id; }).filter(function(id) { return id !== null; });
    if (ids.length === 0) {
        report_remediation("none of the selected targets has a remediation");
        return;
    }

    Promise.allSettled(ids.map(request)).then(function(results) {
        const failures = results.filter(function(result) { return result.status === "rejected"; })
            .map(function(result) { return result.reason.message; });
        let message = done + " " + (ids.length - failures.length) + " remediation(s)";
        if (failures.length > 0) {
            message += "; " + failures.join("; ");
        }
        report_remediation(message);
    });
}

function stop_remediation() {
    act_on_current_remediations("stopping remediation...", function(id) {
        return aceApi.post("/remediation/remediations/" + id + "/cancel");
    }, "stopped");
}

function delete_remediation() {
    act_on_current_remediations("deleting remediation...", function(id) {
        return aceApi.del("/remediation/remediations/" + id);
    }, "cleared");
}
