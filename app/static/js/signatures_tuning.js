// Signatures -> Tuning (docs/SIGNATURE_TUNING.md, GUI): the signature tuning queue.
//
// The page is a shell over /api/v2/signatures/tuning, called from the browser with the Flask
// session cookie. The list is a FilterListPage (filter_list_page.js) on the signature_tuning filter
// screen. Opening a signature shows its requests from GET /items/{id}/requests, with a Withdraw
// button on each one the API says this reader may withdraw (can_withdraw). Withdrawing calls
// DELETE /requests/{id} and is the page's only write. Requests name alerts, so a reader without
// alert:read gets the item's counts and a note in place of the list; a monitor's request has no
// alert and names its monitor and what it saw instead. Comments are analysts' and monitors' text and
// versions come from rule repositories, so every value is placed as text, never markup.

(function() {
    "use strict";

    const REQUESTS_PAGE_SIZE = 100;

    function el(tag, css, text) {
        const element = document.createElement(tag);
        if (css) {
            element.className = css;
        }
        if (text !== undefined && text !== null) {
            element.textContent = String(text);
        }
        return element;
    }

    function date(value) {
        if (!value) {
            return "";
        }
        return value.replace("T", " ").replace(/\.\d+$/, "").replace(/(Z|\+00:00)$/, "");
    }

    function state_text(item) {
        return item.state.replace("_", " ");
    }

    function closed(item) {
        return item.state === "tuned" || item.state === "declined";
    }

    function alert_message(css, text) {
        const message = el("div", "alert " + css, text);
        message.setAttribute("role", "alert");
        return message;
    }

    //
    // one signature's requests
    //

    // the item as the API last returned it: its counts, and what became of it once it is closed
    function summary(item) {
        const list = el("dl", "row mb-3");

        function add(term, value) {
            list.appendChild(el("dt", "col-sm-3", term));
            list.appendChild(el("dd", "col-sm-9 text-break", value));
        }

        add("Family", item.signature_family || "unknown");
        add("State", state_text(item));
        add("Requests", item.live_requests + " live of " + item.total_requests);
        add("Versions requested", item.versions.join(", "));
        add("Opened", date(item.opened_at) + " UTC");
        add("Last requested", date(item.last_requested_at) + " UTC");
        if (closed(item)) {
            add("Closed", date(item.closed_at) + " UTC" + (item.closed_by ? " by " + item.closed_by : ""));
            if (item.resolution_version) {
                add("Tuned at version", item.resolution_version);
            }
            if (item.resolution_comment) {
                add("Comment", item.resolution_comment);
            }
        }
        return list;
    }

    // settings: the page's data attributes; on_change() is called after a withdrawal, which
    // changes the item's counts and may close it
    function requests_view(settings, on_change) {
        const modal = document.getElementById("tuning_requests_modal");
        const title = document.getElementById("tuning_requests_title");
        const body = document.getElementById("tuning_requests_body");
        let shown = 0;    // drops the answers for an item that is no longer the one shown

        function request_row(request, error) {
            const row = el("tr");

            const source = row.appendChild(el("td", "text-break-all"));
            if (request.alert_uuid) {
                const alert_link = el("a", null, request.alert_uuid);
                alert_link.href = settings.alert_url + "?direct=" + encodeURIComponent(request.alert_uuid);
                source.appendChild(alert_link);
            } else {
                // a monitor's request: no alert, so the monitor and what it saw
                const monitor = source.appendChild(el("span", "fw-semibold", request.monitor));
                monitor.title = "the monitor that asked";
                source.appendChild(el("div", "small text-muted", request.monitor_reference));
            }
            row.appendChild(el("td", "text-break-all", request.signature_version));
            row.appendChild(el("td", "text-nowrap", request.requested_by || "a deleted user"));
            row.appendChild(el("td", "text-nowrap", date(request.requested_at)));
            // a monitor's evidence runs over several lines, which comment-text keeps
            row.appendChild(el("td", "text-break comment-text", request.comment || ""));
            const live = row.appendChild(el("td", "text-nowrap", request.live ? "live" : "not live"));
            if (!request.live) {
                live.title = request.alert_uuid ? "the alert is no longer dispositioned as a false positive"
                                                : "the signature's item is closed";
            }

            const action = row.appendChild(el("td", "text-nowrap"));
            if (request.can_withdraw) {
                const withdraw = el("button", "btn btn-xs btn-outline-danger", "Withdraw");
                withdraw.type = "button";
                withdraw.title = "withdraw this request; a signature left with no requests is declined";
                withdraw.addEventListener("click", function() {
                    withdraw.disabled = true;
                    show_error(error, "");
                    aceApi.del(settings.path + "/requests/" + encodeURIComponent(request.id))
                        .then(function(item) {
                            // the API returns the item as the withdrawal left it
                            on_change();
                            show(item);
                        })
                        .catch(function(err) {
                            withdraw.disabled = false;
                            show_error(error, "Not withdrawn: " + err.message);
                        });
                });
                action.appendChild(withdraw);
            }
            return row;
        }

        function show_error(error, message) {
            error.textContent = message;
            error.classList.toggle("d-none", !message);
        }

        function requests_table() {
            const table = el("table", "table table-sm table-striped");
            const head = table.appendChild(el("thead")).appendChild(el("tr"));
            ["Alert or monitor", "Version", "Requested by", "Requested (UTC)", "Comment", "", ""].forEach(function(label) {
                head.appendChild(el("th", null, label));
            });
            return table;
        }

        // one page of the item's requests after cursor, appended to rows; More fetches the next
        function load_requests(item, generation, cursor, rows, more, error) {
            const params = aceApi.query({limit: REQUESTS_PAGE_SIZE, cursor: cursor || undefined});
            more.replaceChildren(el("span", "text-muted", "Loading…"));
            return aceApi.get(settings.path + "/items/" + encodeURIComponent(item.id) + "/requests" + params)
                .then(function(page) {
                    if (generation !== shown) {
                        return;
                    }
                    more.replaceChildren();
                    page.data.forEach(function(request) { rows.appendChild(request_row(request, error)); });
                    if (!cursor && page.data.length === 0) {
                        more.appendChild(el("span", "text-muted", "No requests on the alerts this node shows."));
                    }
                    if (page.next_cursor) {
                        const button = el("button", "btn btn-xs btn-outline-secondary", "More");
                        button.type = "button";
                        button.addEventListener("click", function() {
                            load_requests(item, generation, page.next_cursor, rows, more, error);
                        });
                        more.appendChild(button);
                    }
                })
                .catch(function(err) {
                    if (generation !== shown) {
                        return;
                    }
                    more.replaceChildren();
                    show_error(error, "Unable to load the requests: " + err.message);
                });
        }

        function show(item) {
            const generation = ++shown;
            title.textContent = "Tuning requests for " + item.signature_uuid;
            const error = alert_message("alert-danger d-none", "");
            body.replaceChildren(summary(item), error);

            if (!settings.can_read_alerts) {
                // the API refuses the list without alert:read, so the page doesn't ask for it
                body.appendChild(alert_message(
                    "alert-info", "Listing a signature's requests needs the alert:read permission, which you do not have."));
                return;
            }

            const table = requests_table();
            const rows = table.appendChild(el("tbody"));
            const more = el("div");
            body.append(table, more);
            load_requests(item, generation, null, rows, more, error);
        }

        return {
            open: function(item) {
                show(item);
                bootstrap.Modal.getOrCreateInstance(modal).show();
            },
        };
    }

    //
    // the list
    //

    function start(page) {
        const settings = {
            path: page.dataset.api.substring(aceApi.BASE.length),  // the API path under /api/v2, for aceApi
            screen: page.dataset.screen,
            alert_url: page.dataset.alertUrl,
            tz: page.dataset.tz,
            can_read_alerts: page.dataset.canReadAlerts === "true",
        };
        const list_ref = {list: null};
        const requests = requests_view(settings, function() { list_ref.list.refresh(); });

        // the columns fit their content (fitColumns): only the resolution comment wraps
        const columns = [
            {label: "Signature", css: "text-nowrap", render: function(row) {
                const button = el("button", "btn btn-link btn-sm p-0 font-monospace", row.signature_uuid);
                button.type = "button";
                button.title = "show the requests for this signature";
                button.addEventListener("click", function() { requests.open(row); });
                return button;
            }},
            {label: "Family", css: "text-nowrap", render: function(row) { return row.signature_family || ""; }},
            {label: "State", css: "text-nowrap", render: state_text},
            {label: "Live", css: "text-nowrap", title: "requests whose alert is still dispositioned as a false positive",
             render: function(row) { return row.live_requests; }},
            {label: "Requests", css: "text-nowrap", title: "every request that joined it while it was open",
             render: function(row) { return row.total_requests; }},
            {label: "Last requested", css: "text-nowrap", title: "UTC", render: function(row) { return date(row.last_requested_at); }},
            {label: "Closed", css: "text-nowrap", title: "UTC", render: function(row) { return date(row.closed_at); }},
            {label: "Version", css: "text-nowrap", title: "the version the signature was tuned at",
             render: function(row) { return row.resolution_version || ""; }},
            {label: "Comment", css: "text-break", title: "why it was tuned or declined",
             render: function(row) { return row.resolution_comment || ""; }},
        ];

        list_ref.list = FilterListPage.create({
            root: document.getElementById("tuning_list"),
            screen: settings.screen,
            api: settings.path + "/items",
            columns: columns,
            fitColumns: true,
            // the API has one order, by id: oldest first
            defaultSort: null,
            defaultDesc: false,
            pageSizes: [25, 50, 100, 250],
            defaultLimit: 50,
            tz: settings.tz,
            exports: ["csv", "ndjson"],
            download: null,
            emptyText: "No signatures match these filters.",
        });
    }

    document.addEventListener("DOMContentLoaded", function() {
        const page = document.getElementById("tuning_page");
        if (page) {
            start(page);
        }
    });
})();
