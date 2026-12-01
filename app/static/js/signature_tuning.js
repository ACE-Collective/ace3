// The Withdraw links in the disposition dialog's signature list on the alert page
// (docs/SIGNATURE_TUNING.md, *The disposition dialog*).
//
// Each row of the list (templates/analysis/index.html) shows where one of the alert's signatures
// stands in the tuning queue. A row whose open item has a request from this alert that the
// analyst may withdraw has a link carrying the request's id in data-tuning-withdraw. Clicking it
// calls DELETE /api/v2/signatures/tuning/requests/{id}, rewrites the row from the item the API
// returns and unchecks it, without submitting the dialog. A refusal (403, or 409 when the item
// closed meanwhile) shows the API's message in the row.

(function() {
    "use strict";

    // the API's timestamps are UTC, with or without an offset
    function when(value) {
        return value.replace("T", " ").substring(0, 19) + " UTC";
    }

    // worded as app/analysis/views/index.py words the status the page was rendered with
    function status_text(item) {
        const state = item.state.replace("_", " ");
        if (item.state !== "open" && item.state !== "in_progress") {
            return state + " " + when(item.closed_at);
        }
        const requests = item.live_requests === 1 ? "1 live request" : item.live_requests + " live requests";
        return state + " · " + requests + " · opened " + when(item.opened_at);
    }

    function withdraw(link) {
        const row = link.closest("tr");
        const error = row.querySelector(".tuning-error");
        error.textContent = "";

        const url = "/api/v2/signatures/tuning/requests/" + encodeURIComponent(link.dataset.tuningWithdraw);
        fetch(url, {method: "DELETE", credentials: "same-origin"})
            .then(function(response) {
                return response.json().then(function(data) {
                    if (!response.ok) {
                        throw new Error(data.detail || ("request failed: " + response.status));
                    }
                    return data;
                });
            })
            .then(function(item) {
                row.querySelector(".tuning-status").textContent = status_text(item);
                // an item left with no requests was declined: its comment is the row's tooltip
                if (item.resolution_comment) {
                    row.title = item.resolution_comment;
                }
                link.remove();
                // Save requests every checked row, so a row left checked would request it again
                row.querySelector("input[name=tune_signature]").checked = false;
            })
            .catch(function(e) { error.textContent = "not withdrawn: " + e.message; });
    }

    document.addEventListener("click", function(event) {
        const link = event.target.closest("a[data-tuning-withdraw]");
        if (link) {
            event.preventDefault();
            withdraw(link);
        }
    });
})();
