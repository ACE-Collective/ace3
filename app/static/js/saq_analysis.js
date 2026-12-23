//
// javascript functions for the analysis view
//

// this gets loaded when the document loads up
var current_alert_uuid = null;
var ownership_check_failures = 0;
var last_successful_check = null;
var FAILURE_WARNING_THRESHOLD = 3;

// most recent alerts.version token seen by check_alert_meta, and the token the
// analyst last dismissed the updated-alert banner at (so the banner comes back
// only if the alert changes again after the dismissal)
var latest_alert_version = null;
var dismissed_alert_version = null;

function update_version_banner(new_version) {
    if (!new_version)
        return;

    latest_alert_version = new_version;

    // current_alert_version is rendered into the page (see analysis/index.html)
    if (typeof current_alert_version === "undefined" || !current_alert_version)
        return;

    if (new_version !== current_alert_version && new_version !== dismissed_alert_version) {
        $("#alert_updated_banner").removeClass("d-none");
    }
}

function dismiss_alert_updated_banner() {
    dismissed_alert_version = latest_alert_version;
    $("#alert_updated_banner").addClass("d-none");
}

// briefly highlights a header field check_alert_meta() just changed in place, so the
// analyst sees which fields are live and which need the refresh the banner offers
function flash_live_field(el) {
    el.removeClass("live-field-updated");
    void el[0].offsetWidth; // restart the animation if it is still running
    el.addClass("live-field-updated");
}

// "2026-03-30T12:00:00.123Z" -> "2026-03-30 12:00:00 UTC"
function format_utc_timestamp(iso) {
    if (!iso)
        return "";
    return iso.substring(0, 19).replace("T", " ") + " UTC";
}

// the Owner and Disposition rows are only on the root alert view (analysis/alert.html);
// on a sub-analysis view these selectors match nothing and the calls do nothing
function update_owner_display(owner_name, owner_time) {
    var row = $("#alert-owner-row");
    if (!row.length)
        return;
    $("#alert-owner-value").text(owner_name ? owner_name + " @ " + format_utc_timestamp(owner_time) : "");
    row.toggleClass("d-none", !owner_name);
    flash_live_field($("#alert-owner-value"));
}

function update_disposition_display(disposition, user_name, disposition_time) {
    var row = $("#alert-disposition-row");
    if (!row.length)
        return;
    var is_open = !disposition || disposition === "OPEN";
    var cell = $("#alert-disposition-value").empty();
    if (!is_open) {
        cell.append($("<b>").text(disposition));
        cell.append(document.createTextNode(
            " by " + (user_name || "unknown") + " @ " + format_utc_timestamp(disposition_time)));
    }
    row.toggleClass("d-none", is_open);
    flash_live_field(cell);
}

function update_status_display(status, is_locked) {
    var el = $("#alert-status-value");
    if (is_locked) {
        el.html(
            '<span class="badge text-bg-warning">' +
            '<span class="bi bi-lock-fill"></span> ' +
            $("<span>").text(status).html() +
            ' &mdash; locked actions are disabled until analysis completes</span>'
        );
    } else {
        el.text(status);
    }
}

function update_lock_ui(is_locked) {
    $(".lock-dependent").each(function() {
        var el = $(this);
        // <button>/<input> honor the disabled property; <a> dropdown items do not, so also
        // toggle Bootstrap's .disabled class (which greys the item and sets pointer-events:none,
        // blocking the wired click handler) and mirror the state with aria-disabled.
        el.prop("disabled", is_locked);
        el.toggleClass("disabled", is_locked);
        el.attr("aria-disabled", is_locked ? "true" : null);
        var tooltip = bootstrap.Tooltip.getInstance(el[0]);
        if (tooltip) tooltip.dispose();
        if (is_locked) {
            new bootstrap.Tooltip(el[0], { title: "alert is currently locked" });
        }
    });
}

function format_time_ago(date) {
    var seconds = Math.floor((Date.now() - date.getTime()) / 1000);
    if (seconds < 30) return "just now";
    if (seconds < 60) return "less than a minute ago";
    var minutes = Math.floor(seconds / 60);
    if (minutes === 1) return "1 minute ago";
    if (minutes < 60) return minutes + " minutes ago";
    var hours = Math.floor(minutes / 60);
    if (hours === 1) return "about 1 hour ago";
    return "about " + hours + " hours ago";
}

function check_alert_meta() {
    try {
        if (current_alert_uuid == null)
            return;

        aceApi.get("/alerts/" + encodeURIComponent(current_alert_uuid) + "/meta")
        .then(function(data) {
            ownership_check_failures = 0;
            last_successful_check = Date.now();
            $("#ownership_check_warning").addClass("d-none");

            update_version_banner(data["version"]);

            // current_alert_is_locked and current_alert_status are only rendered on the
            // root alert view (analysis/alert.html), not on a sub-analysis view
            if (typeof current_alert_is_locked !== "undefined") {
                var is_locked = data["is_locked"] === true;
                var new_status = data["status"] || current_alert_status;
                var lock_changed = is_locked !== current_alert_is_locked;
                var status_changed = new_status !== current_alert_status;

                if (lock_changed) {
                    current_alert_is_locked = is_locked;
                    update_lock_ui(is_locked);
                }
                if (lock_changed || status_changed) {
                    current_alert_status = new_status;
                    update_status_display(new_status, is_locked);
                    flash_live_field($("#alert-status-value"));
                }
            }

            var new_disposition = data["disposition"];
            if (new_disposition && new_disposition !== current_alert_disposition) {
                current_alert_disposition = new_disposition;
                update_disposition_display(new_disposition, data["disposition_user_name"], data["disposition_time"]);
            }

            var response_owner_id = data["owner_id"] != null ? Number(data["owner_id"]) : null;
            var local_owner_id = current_alert_owner_id != null ? Number(current_alert_owner_id) : null;

            if (response_owner_id !== local_owner_id) {
                current_alert_owner_id = response_owner_id;
                current_alert_owner_name = data["owner_name"];
                current_alert_owner_enabled = response_owner_id !== null;
                update_owner_display(data["owner_name"], data["owner_time"]);
            }

            if (response_owner_id !== null && response_owner_id !== local_owner_id) {
                $("#alert_thief").text(data["owner_name"]);

                if (data["owner_time"]) {
                    var ownerDate = new Date(data["owner_time"]);
                    $("#alert_ownership_time").text(format_time_ago(ownerDate));
                } else {
                    $("#alert_ownership_time").text("just now");
                }

                $("#alert_ownership_changed_modal").modal("show");
            }
        })
        .catch(function(error) {
            ownership_check_failures++;
            console.log("failed to check alert meta: " + error);
            if (ownership_check_failures >= FAILURE_WARNING_THRESHOLD) {
                $("#ownership_check_warning").removeClass("d-none");
            }
        });
    } catch(error) {
        console.log("unable to check alert meta: " + error);
    } finally {
        setTimeout(check_alert_meta, 5000);
    }
}

$(document).ready(function() {
//$(window).load(function() {
// debugger; // FREAKING AWESOME

    check_alert_meta();

    // apply initial lock state
    if (typeof current_alert_is_locked !== "undefined" && current_alert_is_locked) {
        update_lock_ui(true);
        update_status_display(current_alert_status, true);
    }

    // when another analyst owns the alert, the dialog asks before Save takes it from them
    $('#disposition_modal').on('show.bs.modal', function() {
        SelectionGuard.render(document.getElementById("disposition_selection_guard"), [current_alert_description()], {
            action: "disposition",
            submit: document.getElementById("btn-disposition"),
        });
        load_save_and_remediate([current_alert_uuid], current_alert_remediable);
    });

    // the one-click FP button submits the action bar straight away: ask first when another
    // analyst owns the alert, and send the confirmation the server needs to take it
    $("form[data-action-bar]").on("submit", function(e) {
        const take_owned = confirm_take_from_owner("set its disposition");
        if (take_owned === null) {
            e.preventDefault();
            return;
        }

        $(this).find("input[name='take_owned']").remove();
        $(this).append($('<input type="hidden" name="take_owned">').val(take_owned));
    });

    // Triggered when the modal is shown
    $('#disposition_modal').on('shown.bs.modal', function(e) {

        // Get the disposition value
        var disposition = $(e.relatedTarget).data('disposition');

        // Send a click to the radio button so that the hide/show save to event action happens. Just
        // setting the radio "checked" property to "true" will not work for this.
        $("#option_" + disposition).click();
    });

    $('#edit_comment_modal').on('shown.bs.modal', function() {
        $('#edit_comment_text').trigger('focus');
    });

    // validate the review modal before it submits (the alert_uuid is already injected via the review_form block)
    $("#btn-review").click(function(e) {
        if ($("input[name='review_result']:checked").val() == "INCORRECT") {
            if (!$("input[name='corrected_disposition']:checked").val()) {
                e.preventDefault();
                alert("You must select the correct disposition.");
                return;
            }
            if (!$("#review-form textarea[name='comment']").val().trim()) {
                e.preventDefault();
                alert("A review comment is required when marking a disposition incorrect.");
                return;
            }
        }
    });

    // Reset directive selection when add observable modal opens
    $('#add_observable_modal').on('show.bs.modal', function () {
        $("#add_observable_directives_multiselect").val([]);
        $("#add_observable_directives_text").val("");
        $("#add_observable_directives_multiselect_container").show();
        $("#add_observable_directives_text_container").hide();
    });

    $("#add_observable_type").change(function (e) {
        const observable_type = $("#add_observable_type option:selected").text();
        var add_observable_input = document.getElementById("add_observable_value");
        var directives_multiselect = $("#add_observable_directives_multiselect");
        var directives_multiselect_container = $("#add_observable_directives_multiselect_container");
        var directives_text_container = $("#add_observable_directives_text_container");

        // Reset directive selection
        directives_multiselect.val([]);
        $("#add_observable_directives_text").val("");

        // Toggle directive input type based on observable type
        if (['email_address', 'user'].includes(observable_type)) {
            directives_multiselect_container.hide();
            directives_text_container.show();
        } else {
            directives_text_container.hide();
            directives_multiselect_container.show();
        }

        // Auto-select 'sandbox' for file types
        if (observable_type === 'file') {
            directives_multiselect.val(['sandbox']);
        }

        // Handle observable value input type changes
        if (!['email_conversation', 'email_delivery', 'ipv4_conversation', 'ipv4_full_conversation', 'file'].includes(observable_type)) {
            add_observable_input.parentNode.removeChild(add_observable_input);
            $("#add_observable_value_content").append('<input type="text" class="form-control" id="add_observable_value" name="add_observable_value" value="" placeholder="Enter Value"/>');
        } else if (observable_type !== 'file') {
            add_observable_input.parentNode.removeChild(add_observable_input);
            let placeholder_src = JSON.parse(window.localStorage.getItem("placeholder_src"));
            let placeholder_dst = JSON.parse(window.localStorage.getItem("placeholder_dst"));
            $("#add_observable_value_content").append('<span id="add_observable_value"><input class="form-control" type="text" name="add_observable_value_A" id="add_observable_value_A" value="" placeholder="' + placeholder_src[observable_type] + '"> to ' +
                '<input class="form-control" type="text" name="add_observable_value_B" id="add_observable_value_B" value="" placeholder="' + placeholder_dst[observable_type] + '"></span>');
        } else {
            $("#add_observable_modal").modal("hide");
            $("#file_modal").modal("show");
        }
    });

    $("#btn-submit-comment").click(function(e) {
        $("#comment-form").append('<input type="hidden" name="uuids" value="' + current_alert_uuid + '" />');
        $("#comment-form").append('<input type="hidden" name="redirect" value="analysis" />');
        $("#comment-form").submit();
    });

    $("#tag-form").submit(function(e) {
        $("#tag-form").append('<input type="hidden" name="uuids" value="' + current_alert_uuid + '" />');
        $("#tag-form").append('<input type="hidden" name="redirect" value="analysis" />');
    });

    $("#tag-remove-form").submit(function(e) {
        $("#tag-remove-form").append('<input type="hidden" name="uuids" value="' + current_alert_uuid + '" />');
        $("#tag-remove-form").append('<input type="hidden" name="redirect" value="analysis" />');
    });

    $("#btn-submit-tags").click(function(e) {
        $("#tag-form").submit();
    });

    $("#btn-submit-tags-remove").click(function(e) {
        $("#tag-remove-form").submit();
    });

    $("#btn-save-to-event").click(function(e) {
        let disposition = $("input[name='disposition']:checked").val()
        let disposition_comment = $("textarea[name='comment']").val()

        // Inject the alert uuid, disposition, and comment to the event form. This way alerts that are going to be added to an
        // event are NOT dispositioned prior to being added to the event. This caused an issue with the analysis module
        // that changes the analysis mode to "event", but it also lets analysts back out of the modal if they realize
        // they don't want to disposition the alerts or add them to an event after all.
        $("#event-form").append('<input type="hidden" name="alert_uuids" value="' + current_alert_uuid + '" />');
        $("#event-form").append('<input type="hidden" name="disposition" value="' + disposition + '" />');
        $("#event-form").append('<input type="hidden" name="disposition_comment" value="' + disposition_comment + '" />');

    });

    $("#btn-open-event-modal").click(function(e) {
        // Inject the alert uuid into the event form for direct "Add to Event" (without disposition)
        $("#event-form").append('<input type="hidden" name="alert_uuids" value="' + current_alert_uuid + '" />');
    });

    // the page reloads to show the new owner, so a skipped alert is reported before it does
    setup_assign_ownership_dialog(function() { return [current_alert_description()]; }, null, function(result) {
        if (result.message) {
            alert(result.message);
        }
        window.location.replace(window.location);
    });

    $("#btn-analyze_alert").click(function(e) {
        $('#analyze-alert-form').submit();
    });

    $("#btn-toggle-prune-volatile").click(function(e) {
        $('#toggle-prune-form-volatile').submit();
    });

    // pull this out of the disposition form
    current_alert_uuid = $("#alert_uuid").prop("value");

    // event times setup
    document.getElementById("event_time").value = moment().utc().format("YYYY-MM-DD HH:mm:ss");
    document.getElementById("alert_time").value = moment().utc().format("YYYY-MM-DD HH:mm:ss");
    document.getElementById("ownership_time").value = moment().utc().format("YYYY-MM-DD HH:mm:ss");
    document.getElementById("disposition_time").value = moment().utc().format("YYYY-MM-DD HH:mm:ss");
    document.getElementById("contain_time").value = moment().utc().format("YYYY-MM-DD HH:mm:ss");
    document.getElementById("remediation_time").value = moment().utc().format("YYYY-MM-DD HH:mm:ss");

    $('input[name="event_time"]').datetimepicker({
        timezone: 0,
        showSecond: false,
        dateFormat: 'yy-mm-dd',
        timeFormat: 'HH:mm:ss'
    });
    $('input[name="alert_time"]').datetimepicker({
        timezone: 0,
        showSecond: false,
        dateFormat: 'yy-mm-dd',
        timeFormat: 'HH:mm:ss'
    });
    $('input[name="ownership_time"]').datetimepicker({
        timezone: 0,
        showSecond: false,
        dateFormat: 'yy-mm-dd',
        timeFormat: 'HH:mm:ss'
    });
    $('input[name="disposition_time"]').datetimepicker({
        timezone: 0,
        showSecond: false,
        dateFormat: 'yy-mm-dd',
        timeFormat: 'HH:mm:ss'
    });
    $('input[name="contain_time"]').datetimepicker({
        timezone: 0,
        showSecond: false,
        dateFormat: 'yy-mm-dd',
        timeFormat: 'HH:mm:ss'
    });
    $('input[name="remediation_time"]').datetimepicker({
        timezone: 0,
        showSecond: false,
        dateFormat: 'yy-mm-dd',
        timeFormat: 'HH:mm:ss'
    });

    // add observable time setup
    $('input[name="add_observable_time"]').datetimepicker({
        timezone: 0,
        showSecond: false,
        dateFormat: 'yy-mm-dd',
        timeFormat: 'HH:mm:ss'
    });

    // detection expiration modal setup
    $('input[name="observable_expiration_time"]').datetimepicker({
        timezone: 0,
        showSecond: false,
        dateFormat: 'yy-mm-dd',
        timeFormat: 'HH:mm:ss'
    });

    // Handle "Jump To Analysis" links with smooth scrolling and highlight
    // An element inside a collapsed part of the tree is not rendered, so there is
    // nothing to scroll to until every collapsed list above it is expanded.
    function expandCollapsedAncestors(target) {
        $(target).parents('ul[hidden]').each(function() {
            var icon = treeListToggleIcon(this);
            if (icon) {
                collapseTree(icon);
            } else {
                this.removeAttribute('hidden');
            }
        });
    }

    function scrollToAndHighlight(targetId) {
        var target = document.getElementById(targetId);
        if (!target) return;

        expandCollapsedAncestors(target);

        var applyHighlight = function() {
            // the theme's animation decides how long the highlight lasts
            target.addEventListener('animationend', function onEnd(event) {
                if (event.target !== target) return;
                target.removeEventListener('animationend', onEnd);
                target.classList.remove('jump-highlight');
            });
            target.classList.add('jump-highlight');
        };

        // If already in view, scrollIntoView is a no-op and 'scrollend'
        // may never fire — flash now and skip the listener.
        var rect = target.getBoundingClientRect();
        if (rect.top >= 0 && rect.bottom <= window.innerHeight) {
            applyHighlight();
            return;
        }

        // Defer the highlight until smooth scrolling lands. Listen for
        // 'scrollend' (one-shot) with a fallback timer in case the event
        // isn't supported or never fires.
        var fired = false;
        var onEnd = function() {
            if (fired) return;
            fired = true;
            window.removeEventListener('scrollend', onEnd);
            applyHighlight();
        };
        window.addEventListener('scrollend', onEnd, { once: true });
        setTimeout(onEnd, 1200);

        target.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }

    // Handle clicks on "Jump To Analysis" links
    $(document).on('click', 'a[href^="#"]', function(e) {
        var href = $(this).attr('href');
        if (href && href.length > 1) {
            var targetId = href.substring(1);
            var target = document.getElementById(targetId);
            if (target) {
                e.preventDefault();
                history.pushState(null, null, href);
                scrollToAndHighlight(targetId);
            }
        }
    });

    // Handle initial page load with hash in URL
    if (window.location.hash && window.location.hash.length > 1) {
        function tryScrollToHash() {
            setTimeout(function() {
                scrollToAndHighlight(window.location.hash.substring(1));
            }, 100);
        }

        if (document.readyState === 'complete') {
            // Page already fully loaded, scroll now
            tryScrollToHash();
        } else {
            // Wait for page to finish loading
            $(window).on('load', tryScrollToHash);
        }
    }

    // === Breadcrumb Navigation ===

    var manualBreadcrumbTime = 0;
    var breadcrumbDebounceTimer = null;

    // Walk up the DOM from an observable <li> to build the ancestry chain.
    // Returns array of {id, type, value} objects, root-first.
    // Note: The template renders <li> and <ul> as siblings, so the parent
    // observable <li> is a preceding sibling of an ancestor <ul>, not an
    // ancestor element itself. We must walk up through parent elements and
    // check for preceding sibling <li>.saq-observable-node at each level.
    function getObservableAncestry(liElement) {
        var ancestry = [];
        var current = $(liElement);

        while (current.length && current.hasClass('saq-observable-node')) {
            ancestry.unshift({
                id: current.attr('id'),
                type: current.data('observable-type'),
                value: current.data('observable-value')
            });
            var found = $();
            var node = current.parent();
            while (node.length && node.prop('tagName')) {
                var prev = node.prevAll('li.saq-observable-node').first();
                if (prev.length) {
                    found = prev;
                    break;
                }
                node = node.parent();
            }
            current = found;
        }

        return ancestry;
    }

    // Render the breadcrumb bar from an ancestry array.
    function renderBreadcrumb(ancestry) {
        var $bar = $('#breadcrumb_bar');
        var $ol = $('#breadcrumb');

        if (!ancestry || ancestry.length === 0) {
            $bar.hide();
            return;
        }

        $ol.empty();

        // First item: "Alert" root
        $ol.append(
            '<li class="breadcrumb-item">' +
            '<a href="#" class="breadcrumb-scroll-top">Alert</a>' +
            '</li>'
        );

        ancestry.forEach(function(node, index) {
            var isLast = (index === ancestry.length - 1);
            var typeHtml = '<span class="breadcrumb-type">' + $('<span>').text(node.type).html() + '</span>';
            var valueHtml = '<span class="breadcrumb-value" title="' + $('<span>').text(node.value).html() + '">' + $('<span>').text(node.value).html() + '</span>';
            var displayText = typeHtml + ' ' + valueHtml;

            if (isLast) {
                $ol.append(
                    '<li class="breadcrumb-item active" aria-current="page">' + displayText + '</li>'
                );
            } else {
                $ol.append(
                    '<li class="breadcrumb-item">' +
                    '<a href="#" class="breadcrumb-nav-link" data-target-id="' + node.id + '">' +
                    displayText + '</a></li>'
                );
            }
        });

        $bar.show();
    }

    // Click handler: navigate button on observables
    $(document).on('click', '.saq-breadcrumb-btn', function(e) {
        e.stopPropagation();
        var $li = $(this).closest('li.saq-observable-node');
        if ($li.length) {
            manualBreadcrumbTime = Date.now();
            var ancestry = getObservableAncestry($li[0]);
            renderBreadcrumb(ancestry);
        }
    });

    // Click handler: breadcrumb item navigation
    $(document).on('click', '.breadcrumb-nav-link', function(e) {
        e.preventDefault();
        var targetId = $(this).data('target-id');
        if (targetId) {
            scrollToAndHighlight(targetId);
            // Update breadcrumb to show this node as the active one
            var target = document.getElementById(targetId);
            if (target && $(target).hasClass('saq-observable-node')) {
                manualBreadcrumbTime = Date.now();
                renderBreadcrumb(getObservableAncestry(target));
            }
        }
    });

    // Click handler: scroll to top from "Alert" breadcrumb item
    $(document).on('click', '.breadcrumb-scroll-top', function(e) {
        e.preventDefault();
        var contentArea = document.getElementById('content_area');
        if (contentArea) {
            contentArea.scrollTo({ top: 0, behavior: 'smooth' });
        }
    });

    // IntersectionObserver: auto-update breadcrumb on scroll
    var contentArea = document.getElementById('content_area');
    if (contentArea) {
        var observer = new IntersectionObserver(function(entries) {
            // Skip if user recently clicked the navigate button
            if (Date.now() - manualBreadcrumbTime < 3000) return;

            // Find the first intersecting observable
            var intersecting = null;
            for (var i = 0; i < entries.length; i++) {
                if (entries[i].isIntersecting) {
                    intersecting = entries[i].target;
                    break;
                }
            }

            if (intersecting) {
                // Debounce
                clearTimeout(breadcrumbDebounceTimer);
                breadcrumbDebounceTimer = setTimeout(function() {
                    if (Date.now() - manualBreadcrumbTime < 3000) return;
                    var ancestry = getObservableAncestry(intersecting);
                    renderBreadcrumb(ancestry);
                }, 100);
            }
        }, {
            root: contentArea,
            rootMargin: '-10% 0px -85% 0px',
            threshold: 0
        });

        // Observe all observable nodes
        document.querySelectorAll('.saq-observable-node').forEach(function(el) {
            observer.observe(el);
        });
    }

});

// attachment downloading
// Asks for analysis of one observable of the alert (an observable action that adds a directive
// and requeues the alert: collect-file, render, crawl, check-for-clickers, under
// /api/v2/alerts/{uuid}/observables/{id}/), then reloads the alert page to show it queued. A
// locked alert is a 409, reported like any other refusal.
function request_observable_analysis(alert_uuid, observable_uuid, action, reload_url) {
    aceApi.post("/alerts/" + encodeURIComponent(alert_uuid) + "/observables/" + encodeURIComponent(observable_uuid) + "/" + action)
        .then(function() { window.location = reload_url; })
        .catch(function(err) { alert(err.message); });
}

var $download_element;

function download_url(url) {
    if ($download_element) {
        $download_element.attr('src', url);
    } else {
        $download_element = $('<iframe>', { id: 'download_element', src: url }).hide().appendTo('body');
    }
}

function delete_comment(comment_id) {
    if (! confirm("Delete comment?")) 
        return;

    try {
        $("#comment_id").val(comment_id.toString());
    } catch (e) {
        alert(e);
        return;
    }

    $("#delete_comment_form").submit();
}

// alert comment editing — AJAX to FastAPI at /api/v2/alerts/<uuid>/comments/<id>
function edit_comment(comment_id) {
    $("#edit_comment_id").val(comment_id.toString());
    $("#edit_comment_text").val($("#comment_text_" + comment_id).text());
    bootstrap.Modal.getOrCreateInstance(document.getElementById("edit_comment_modal")).show();
}

function submit_edited_comment() {
    var comment_id = $("#edit_comment_id").val();
    var comment_text = $("#edit_comment_text").val().trim();
    if (!comment_text) { alert("Comment cannot be empty"); return; }

    var $save = $("#btn-save-edited-comment").prop("disabled", true);
    aceApi.patch("/alerts/" + encodeURIComponent(current_alert_uuid) + "/comments/" + comment_id, {comment: comment_text})
        .then(function() { window.location.reload(); })
        .catch(function(e) {
            $save.prop("disabled", false);
            alert("Error updating comment: " + e.message);
        });
}

// observable comment functions — AJAX to FastAPI at /api/v2/observable-comments/
function show_observable_comment_modal_for(obsType, obsValue) {
    $('#obs_comment_type').val(obsType);
    $('#obs_comment_value').val(obsValue);
    $('#obs_comment_text').val('');
    $('#obs_comment_edit_id').val('');
    $('#obs_comment_modal_title').text('Add Observable Comment');
    var modal = new bootstrap.Modal(document.getElementById('observable_comment_modal'));
    modal.show();
}

function submit_observable_comment() {
    var commentId = $('#obs_comment_edit_id').val();
    var commentText = $('#obs_comment_text').val().trim();
    if (!commentText) { alert('Comment cannot be empty'); return; }

    if (commentId) {
        // edit existing comment
        $.ajax({
            url: '/api/v2/observable-comments/' + commentId,
            method: 'PATCH',
            contentType: 'application/json',
            data: JSON.stringify({ comment: commentText }),
            success: function() { window.location.reload(); },
            error: function(xhr) {
                var msg = 'Error updating comment';
                try { msg = JSON.parse(xhr.responseText).detail; } catch(e) {}
                alert(msg);
            }
        });
    } else {
        // create new comment
        var obsType = $('#obs_comment_type').val();
        var obsValue = $('#obs_comment_value').val();
        $.ajax({
            url: '/api/v2/observable-comments/',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({
                observable_type: obsType,
                observable_value: obsValue,
                comment: commentText
            }),
            success: function() { window.location.reload(); },
            error: function(xhr) {
                var msg = 'Error adding comment';
                try { msg = JSON.parse(xhr.responseText).detail; } catch(e) {}
                alert(msg);
            }
        });
    }
}

function delete_observable_comment(commentId) {
    if (!confirm("Delete observable comment?")) return;
    $.ajax({
        url: '/api/v2/observable-comments/' + commentId,
        method: 'DELETE',
        success: function() { window.location.reload(); },
        error: function(xhr) {
            var msg = 'Error deleting comment';
            try { msg = JSON.parse(xhr.responseText).detail; } catch(e) {}
            alert(msg);
        }
    });
}

function edit_observable_comment(commentId, element) {
    var currentText = $(element).siblings('.obs-comment-text').text().trim();
    $('#obs_comment_text').val(currentText);
    $('#obs_comment_edit_id').val(commentId.toString());
    $('#obs_comment_type').val('');
    $('#obs_comment_value').val('');
    $('#obs_comment_modal_title').text('Edit Observable Comment');
    var modal = new bootstrap.Modal(document.getElementById('observable_comment_modal'));
    modal.show();
}

var detection_to_enable = null;

// currentExpiration is "YYYY-MM-DD HH:MM:SS" (UTC), or null for a detection that never expires
function show_detection_expiration_modal_for(detectionId, currentExpiration) {
    detection_to_enable = null;
    $('#detection_expiration_id').val(detectionId.toString());
    $('#detection_expiration_modal_label').text('Adjust Detection Expiration');
    $('#detection_expiration_current_label').text('Current expiration (UTC)');
    $('#detection_expiration_observable').text('');
    $('#btn-save-detection-expiration').text('Save').prop('disabled', false);
    $('#detection_expiration_current').val(currentExpiration || 'never');
    $('#detection_expiration_new').val(currentExpiration || '').prop('disabled', !currentExpiration);
    $('#detection_expiration_never').prop('checked', !currentExpiration);
    var modal = bootstrap.Modal.getOrCreateInstance(document.getElementById('detection_expiration_modal'));
    modal.show();
}

function show_enable_detection_modal_for(observable, defaultExpiration) {
    detection_to_enable = observable;
    $('#detection_expiration_id').val('');
    $('#detection_expiration_modal_label').text('Enable Observable Detection');
    $('#detection_expiration_current_label').text('Default expiration (UTC)');
    $('#detection_expiration_observable').text(observable.type + ': ' + observable.value);
    $('#btn-save-detection-expiration').text('Enable detection').prop('disabled', false);
    $('#detection_expiration_current').val(defaultExpiration || 'never');
    $('#detection_expiration_new').val(defaultExpiration || '').prop('disabled', !defaultExpiration);
    $('#detection_expiration_never').prop('checked', !defaultExpiration);
    var modal = bootstrap.Modal.getOrCreateInstance(document.getElementById('detection_expiration_modal'));
    modal.show();
}

function toggle_detection_never_expires() {
    $('#detection_expiration_new').prop('disabled', $('#detection_expiration_never').is(':checked'));
}

function submit_detection_expiration() {
    var detectionId = $('#detection_expiration_id').val();
    var expiresOn = null;
    if (!$('#detection_expiration_never').is(':checked')) {
        var value = $('#detection_expiration_new').val().trim();
        if (!moment.utc(value, 'YYYY-MM-DD HH:mm:ss', true).isValid()) {
            alert('Enter the new expiration as YYYY-MM-DD HH:MM:SS (UTC), or check "Never expires".');
            return;
        }
        // the API takes ISO 8601; a value without an offset is stored as given, which is UTC
        expiresOn = value.replace(' ', 'T');
    }

    $('#btn-save-detection-expiration').prop('disabled', true);
    var request = detection_to_enable
        ? aceApi.post('/detection/', Object.assign({}, detection_to_enable, {expires_on: expiresOn}))
        : aceApi.patch('/detection/' + detectionId + '/expiration', {expires_on: expiresOn});
    request
        .then(function() { window.location.reload(); })
        .catch(function(error) {
            $('#btn-save-detection-expiration').prop('disabled', false);
            alert(error.message);
        });
}

// This is kind of gross, but it does the job until we have proper searching/filtering routes.
function filter_events_by_observable_and_status(o_type, o_value, event_status) {
    $(document).ready(function(){
        $('<form action="/ace/events/manage" method="POST">' +
            '<input type="hidden" name="filter_observable_type" value="' + o_type + '"/>' +
            '<input type="hidden" name="filter_observable_value" value="' + o_value + '"/>' +
            '<input type="hidden" name="filter_event_status" value="' + event_status + '"/>' +
            '<input type="hidden" name="filter_event_type" value="ANY"/>' +
            '<input type="hidden" name="filter_event_vector" value="ANY"/>' +
            '<input type="hidden" name="filter_event_prevention_tool" value="ANY"/>' +
            '<input type="hidden" name="filter_event_risk_level" value="ANY"/>' +
            '</form>'
        ).appendTo('body').submit();
    });
}

// this alert as the selection guard of the bulk actions describes one (see
// static/js/selection_guard.js)
function current_alert_description() {
    return {
        uuid: current_alert_uuid,
        queue: current_alert_queue,
        disposition: current_alert_disposition,
        owner_id: current_alert_owner_id != null ? Number(current_alert_owner_id) : null,
        owner_name: current_alert_owner_name,
        owner_enabled: current_alert_owner_enabled,
        frozen: typeof current_alert_frozen !== "undefined" && current_alert_frozen,
        frozen_note: typeof current_alert_frozen_note !== "undefined" ? current_alert_frozen_note : null,
    };
}

// When another analyst owns this alert, asks whether to take it from them (and then do
// `and_then`, if given). Returns the take_owned value to send ("" when nobody else owns
// it), or null when the analyst declined.
function confirm_take_from_owner(and_then) {
    const alert_description = current_alert_description();
    if (!SelectionGuard.owned_by_another(alert_description, current_user_id)) {
        return "";
    }

    const question = "This alert is owned by " + alert_description.owner_name + ". Take it from them" + (and_then ? " and " + and_then : "") + "?";
    if (!confirm(question)) {
        return null;
    }

    return alert_description.uuid + ":" + alert_description.owner_id;
}

// sets the owner of the alert
function set_owner(alert_uuid) {
    const take_owned = confirm_take_from_owner();
    if (take_owned === null) {
        return;
    }

    aceApi.put("/alerts/owner", {alert_uuids: [alert_uuid], owner_id: current_user_id, take_owned: take_owned_map(take_owned)})
    .then(function(result) {
        // the page reloads to show the new owner, so a skipped alert is reported before it does
        if (result.message) {
            alert(result.message);
        }
        window.location.replace(window.location);
    })
    .catch(function(err) { alert(err.message); });
}

function toggleCollapseAll(button) {
    var card = $(button).closest('.card');
    var isCollapsing = $(button).find('i').hasClass('bi-arrows-collapse');

    if (isCollapsing) {
        card.find('.toggle-icon.bi-chevron-down').each(function() {
            collapseTree(this);
        });
        $(button).html('<i class="bi bi-arrows-expand"></i> Expand All');
    } else {
        card.find('.toggle-icon.bi-chevron-right').each(function() {
            collapseTree(this);
        });
        $(button).html('<i class="bi bi-arrows-collapse"></i> Collapse All');
    }
}

// the ul of child nodes that a tree node's toggle icon opens and closes
function treeNodeList(element) {
    var nextElement = $(element).parent().next();
    if (nextElement.is('a')) nextElement = nextElement.next();
    return nextElement.is('ul') ? nextElement[0] : null;
}

// the reverse of treeNodeList
function treeListToggleIcon(list) {
    var owner = $(list).prev();
    if (owner.is('a')) owner = owner.prev();
    return owner.children('.toggle-icon')[0] || null;
}

// Opens or closes the ul under a tree node. A closed ul is hidden="until-found" rather than
// display: none, so find-in-page still searches it and opens it on a match (see beforematch below).
// Which way it goes is read from the icon, not the ul, because find-in-page may already have opened it.
function collapseTree(element) {
    var opening = $(element).hasClass('bi-chevron-right');
    var list = treeNodeList(element);
    if (list) {
        if (opening) {
            list.removeAttribute('hidden');
        } else {
            list.setAttribute('hidden', 'until-found');
        }
    }

    $(element).toggleClass('bi-chevron-down', opening).toggleClass('bi-chevron-right', !opening);

    var last = $(element).siblings().last();
    if (last.attr('name') == 'observable_preview') {
        last.toggle();
    }
}

// Find-in-page is about to open a closed ul of the tree, so its node's icon follows. Captured, so
// it is seen whether or not the event bubbles.
document.addEventListener('beforematch', function(event) {
    var icon = treeListToggleIcon(event.target);
    if (icon && $(icon).hasClass('bi-chevron-right')) {
        collapseTree(icon);
    }
}, true);

const INDENT_GUIDE_STORAGE_KEY = 'ace.analysisIndentGuide';

function toggleIndentGuide(button) {
    var card = document.getElementById('analysis-overview-card');
    if (!card) return;
    var enabled = card.classList.toggle('indent-rainbow');
    $(button).toggleClass('active', enabled);
    window.localStorage.setItem(INDENT_GUIDE_STORAGE_KEY, JSON.stringify(enabled));
}

$(function() {
    var card = document.getElementById('analysis-overview-card');
    if (!card) return;

    card.querySelectorAll('ul').forEach(function(ul) {
        var depth = 0;
        var ancestor = ul.parentElement;
        while (ancestor && ancestor !== card) {
            if (ancestor.tagName === 'UL') depth++;
            ancestor = ancestor.parentElement;
        }
        if (depth > 0) {
            ul.dataset.indentDepth = (depth - 1) % 7;
        }
    });

    var stored = window.localStorage.getItem(INDENT_GUIDE_STORAGE_KEY);
    if (stored && JSON.parse(stored) === true) {
        card.classList.add('indent-rainbow');
        $('#btn-toggle-indent-guide').addClass('active');
    }

    $(card).on('click', 'ul[data-indent-depth]', function(event) {
        if (!card.classList.contains('indent-rainbow')) return;
        if (event.target !== this) return;
        var rect = this.getBoundingClientRect();
        var relativeX = event.clientX - rect.left;
        if (relativeX < -4 || relativeX > 6) return;
        var prevLi = this.previousElementSibling;
        if (!prevLi || prevLi.tagName !== 'LI') return;
        var toggleIcon = prevLi.querySelector(':scope > .toggle-icon');
        if (toggleIcon) collapseTree(toggleIcon);
    });

    var breadcrumbBar = document.getElementById('breadcrumb_bar');
    function updateAnalysisOverviewStickyTop() {
        var top = (breadcrumbBar && breadcrumbBar.offsetParent !== null) ? breadcrumbBar.offsetHeight : 0;
        card.style.setProperty('--analysis-overview-sticky-top', top + 'px');
    }
    updateAnalysisOverviewStickyTop();
    if (breadcrumbBar) {
        new MutationObserver(updateAnalysisOverviewStickyTop).observe(breadcrumbBar, {
            attributes: true,
            attributeFilter: ['style']
        });
        window.addEventListener('resize', updateAnalysisOverviewStickyTop);
    }
});
