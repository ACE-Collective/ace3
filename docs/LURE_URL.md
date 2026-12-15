# Lure URL

In a phish with a large analysis tree, the URL that matters is the one the email asks its
recipient to click. Every MIME part is URL-extracted and protected URLs are unwrapped, and
QR codes, attachments and crawls each add more URLs, so that one link is hard to find. The
`lure_url_analyzer` module (`saq/modules/email/lure.py`) picks it out. The alert page shows it
in the **Lure URL** section and marks it with a `lure` badge in the Analysis Overview.

Extracted URLs are volatile, and the tree hides volatile observables unless they lead to a
detection. Every node the Lure URL and Crawl Chains sections link to is therefore made visible,
along with the path to it (`_reveal` in `app/analysis/views/index.py`), so the links always have
a node to jump to.

## How it works

The module is in the `correlation` module group, so it runs only once an email is an alert,
never on every collected email in `email` mode, where crawling each primary URL would detonate
the links of benign mail. It runs on every file that has an `EmailAnalysis`, in final analysis,
after every part has had its URLs extracted. It saves a `LureURLAnalysis` on the email that
holds the primary URL (or none), up to `max_candidates` ranked candidates, each with its score
and the reasons behind it, and the email's subject for the alert page. When there is no primary,
`no_lure_reason` says why: `no_http_urls` (the email has no http or https URL, and its summary
says "no link in this email") or `below_min_primary_score`. An email with no URL still gets the
analysis, so it is told apart from an email the module never ran on.

The analysis is never sealed: the module scores again on every final pass, because a module
that also works in final analysis (`xlmdeobfuscator`) adds URLs after the first one. It keeps
`completed` false and returns INCOMPLETE, as `ObservableModifierAnalyzer` does. A pass that
changes nothing adds nothing, so the engine still stops, and the lure is logged only when it
changes. A URL `urlparse` rejects (`http://[x/`) is never a candidate. The values a reason is about (the link's text, the attachment it was found
in, the URLs it carries) are recorded with it as `highlights`, and the alert page shows them in
bold.

### Candidates

The module walks the email's subtree for URL observables and labels each one by where it was
found:

| Source | Where |
|---|---|
| `body` | an unnamed `text/html` or `text/plain` part, as `EmailAnalyzer` recorded it in the `parts` details (an email analyzed before that tells them by name: `*.unknown_text_html*`, `*.unknown_text_plain*`) |
| `qr` | anything under a `QRCodeAnalysis`, in the body or an attachment |
| `attachment` | any other part: PDF, HTML, Office, archives |

The walk does not go into:

- A `PhishkitAnalysis`. Those URLs are what the page loaded after the click, not the lure.
- An attached email, or the copies of its parts that `EmailAnalyzer` also extracts into the
  outer email. An attached email gets its own `LureURLAnalysis`.

A URL with a `ProtectedURLAnalysis` (safelinks, urldefense and so on) is replaced by the URL
it wraps. The wrapper is kept as a reason.

The lure is the link the attacker put in the email, not wherever it redirects. A click tracker
often carries its destinations in its query string, for example `?rUrl=https%3A%2F%2F...`, and
urlfinderlib extracts those as URLs of their own. A URL that another candidate carries is folded
into that candidate: it is not ranked, and the carrier gets the reason "carries N URLs: ...". A
carried URL is always shorter than its carrier, so this cannot loop. In a chain (a tracker
carrying a tracker carrying a page), only the outermost link is left. Where the lure actually
leads is what its crawl shows, in the Crawl Chains section.

URLs from a PDF's link annotations (the `document.pdf.annotation_uris` file `pdf.py` writes)
are the PDF's equivalent of `<a href>`, so they count as clickable links. The `pdf_link_text`
module (`PDFLinkTextAnalyzer` in `pdf.py`, in the `correlation` module group, so it runs on the PDFs
of alerts only) records each link's page and the text the PDF shows under it in a
`PDFLinkTextAnalysis`: it runs `pdftotext -bbox` in the tool sandbox over the pages with links
among the first `link_text_pages` (3) and keeps the words whose center is inside the link's
`/Rect`, and the words of the line the link is on. That text is the link's text here, as an
anchor's is in the body, so `call_to_action_keywords` and `noise_keywords` apply to it. A link
with nothing under it gets the text of its line, or the annotation's `/Contents`, which is all a
link on a later page, or on a rotated page, gets. A PDF `pdftotext` cannot read leaves its links
without text (logged at WARNING with the traceback), and they are still scored as clickable; so
does a PDF in an alert analyzed with `pdf_link_text` disabled.

Each (URL, page, box) is recorded once, and at most `max_links` (200) links per PDF (logged at
INFO when there are more), because a PDF can repeat one annotation object without limit. A page
of more than `max_page_words` (20,000) words is not placed (logged at INFO), so a page of tiny
print does not fill the worker's memory, and a link whose lines hold more than
`max_link_band_words` (500) words across the page covers a page rather than a line and gets no
text. These are settings of `analysis_module_pdf_link_text`, whose results are cached for 30 days
(`cache_ttl`), keyed on the PDF, its settings and the `pdftotext` version.

The body is read line by line, as a mail client lays it out (a block element or a `<br>` ends a
line; `<b>` and `<span>` do not), to tell where each link is in a thread:

- An earlier message the email quotes starts at Outlook's reply header (`divRplyFwdMsg`), a
  Gmail, Yahoo or Thunderbird quote container, a `<blockquote type="cite">`, a line such as
  `On ... wrote:` or `-----Original Message-----`, or a reply header written as text: `From:`,
  then `Sent:` or `Date:` and `To:` or `Subject:` within 8 lines. A lone `From:` line, as fake
  voicemail notices have above their button, starts nothing. In a plain text body, a line quoted
  with `>` is also an earlier message's.
- A line that starts with one of `sign_off_phrases` (`Respectfully,`, `Thanks, Sam`, but not
  `Thanks for the bid`, nor `Thanks, please review the attached invoice.`, where a sentence
  rather than a name of at most 4 words follows the phrase) ends the text of its message, and the lines below it are a signature
  block, which runs to the start of the next message, so each message of a thread has its own.
  It is not a sign-off when it is the first line of its message (a `Thank you!` heading), or when
  the first line after it with text of its own is a sentence (more than `sentence_words` words,
  default 12, or at least `sentence_end_words`, default 8, ending in `.`, `?`, `!` or `:`). Lines
  of link text only in between (a `View invoice` button) are decided with it, and when nothing
  decides it before the message ends, it was not a sign-off: `Thank you!` above a lone button is
  not a signature. A linked logo with no text does decide it, as a signature. A link's own text
  never starts a sign-off; in a plain text body, a line of URLs only is link text.
- A link whose `utm_source` or `utm_medium` contains `signature` is in a signature block whatever
  the lines around it say, because a spoofed company signature often has no sign-off line above
  its row of profile links. A link wrapped by a protected URL is checked after unwrapping, since
  the wrapper encodes the tag inside its own query.
- The text of the newest message, the part before its signature and before the first quoted
  message, is what `attachment_reference_keywords` is matched against, as whole words, so the
  "open attachments" of an external sender banner and the "any attachments" of a confidentiality
  notice do not count.

The HTML body is re-parsed to separate links (`<a href>`, `<area href>`, `<form action>`) from
images and other resources, and to read each link's text and whether it is styled as a button.
A body over 5 MB is not parsed. If parsing fails, a warning is logged and the URLs are still
scored, without their anchors. When an HTML body has http links but none of them matches a URL
extracted from the email, every URL scores as "not a clickable link in the body" and the lure is
likely missing from the candidates, so a WARNING names the body part (`observable_uuid`, `path`).
That happens when a link in the markup and the URL extracted from it are written differently.

An HTML attachment (`.htm`, `.html`, `.shtml`, `.xhtml`, anywhere under an attachment) is parsed
too, up to the same 5 MB, for two things only: the URL each `<form action>` posts to, which gets
`form_action`, and the URLs of the scripts (`<script src>`) and stylesheets (`<link href>`) it
loads, which count as static resources. A credential phish sent as an HTML attachment then ranks
the endpoint that takes the password above the CDN libraries the page loads. Its `<a href>` links
are not scored as clickable.

### Scoring

| Signal | Weight (key under `weights:`) |
|---|---|
| decoded from a QR code | +35 (`qr`) |
| found in the email body | +20 (`body`) |
| found in an attachment (when not also in the body) | +15 (`attachment`) |
| found in an attachment, and the newest message has an `attachment_reference_keywords` entry ("review the attached bid documents") | +20 (`attachment_reference`) |
| clickable link in the body, or a PDF link annotation | +25 (`clickable`) |
| styled as a button (`role=button`, a `btn`/`button` class, a background, padding or border-radius style, or a `bgcolor` cell) | +15 (`button`) |
| link text (in a PDF, the text under the link) contains a `call_to_action_keywords` entry | +20 (`call_to_action`) |
| the only linked domain that is not the sender's | +10 (`only_domain`) |
| the only link to its registered domain, while a strict majority (at least two) of the other links share one other domain | +10 (`outlier_domain`) |
| link text names a domain (`Details at example.org`, or a URL) that is neither the link's own nor that of a URL it carries | +15 (`text_names_other_domain`) |
| a `<form action>` in an HTML attachment posts to it | +20 (`form_action`) |
| the only link in its PDF | +10 (`only_link`) |
| unwrapped from a protected URL | +5 (`unwrapped`) |
| has detection points | +30 (`detection`) |
| in a parsed HTML body, but not as a link | -15 (`not_a_link`) |
| in a signature block | -25 (`signature_block`) |
| in an earlier message the email quotes | 0 (`quoted_message`) |
| same registered domain as the From or Return-Path address | -20 (`sender_domain`) |
| URL or link text contains a `noise_keywords` entry | -30 (`noise`) |
| path ends in an image, font, stylesheet or script extension (`.js`, `.mjs`, `.map`), or an HTML attachment loads it as a script or stylesheet | -40 (`static`) |
| host is in `benign_domains` | -50 (`benign`) |

The highest score wins. A tie goes to the link that comes first in the body, then to the link that
comes first in its PDF, and then to the URL that sorts first. The order URLs were extracted in is never used, because urlfinderlib does not
keep it stable. A winner that scores
below `min_primary_score` (default 1) is not called a lure, so a newsletter whose only links are footer links has no primary
URL. Only `http` and `https` URLs are candidates. The alert page shows the score of the lure and
of each other candidate.

`quoted_message` is 0 by default, so the reason is shown but changes nothing: a phish forwarded
inline has its lure in the part it quotes, and that part is the email the recipient was asked to
act on.

`only_domain` compares the links with the sender's domain, which says nothing when the sender is
spoofed or relayed. `outlier_domain` compares them with each other instead. A brand
impersonation often carries real links of the brand it imitates, styled as buttons with
call-to-action text just like the lure, so the two tie. Most of its links then go to the brand,
and the lure is the one link to a domain of its own. A domain written in link text counts only
when its suffix is a public suffix, so `Statement.pdf` names none, and the domain of an email
address in the text does not count.

When `crawl_primary` is on, the primary URL gets the `crawl` directive. Adding the directive
puts the URL back on the engine's work stack, so phishkit scans it (its deny patterns still
apply) and its landing page shows up in the Crawl Chains section.

When `check_clickers_primary` is on (off by default), the primary URL of each email that carries
no other email gets the `clicker_detection` directive, as the "Check for clickers" action gives
it. In a reported phish, that is the carried email's lure, not the reporter's. A phish that
attaches another email has only the attached email's lure checked. The module records the
checked URL's uuid in `clicker_checked`, keeps it across passes, asks for each URL once, and logs
the request at INFO. Alert automation does not disposition the alert until each of those checks
has answered, and never does when one failed or found a click (*Clicker gate* in
docs/ALERT_AUTOMATION.md). What counts as a click is the search's `on_hit` in the clicker config. The
check needs an enabled clicker detection module with a search for `url` observables. Without
one, every alert it marks is left for an analyst, and the automation service logs an ERROR.

`crawl_runner_up_within` (off by default) also crawls the runner-up: the best candidate on a
registered domain other than the primary's, when it scores at least `min_primary_score` and at
most that many points below the primary. Another link on the primary's domain is passed over,
because an impersonation's brand links rank together and crawling a second one shows nothing
new. Crawling a runner-up is logged at INFO, once.

### Reported emails

When a user forwards a phish as an attachment, the outer email is the report and the inner
email holds the lure. Each email has its own result. The alert page lists emails that do not
carry another email first, so the inner email's lure comes before the reporter's.

## Configuration

The module block, `analysis_module_lure_url_analyzer` in `etc/saq.default.yaml` (in the
`correlation` module group), has one setting of its own: `config_path`, the analyst-editable
settings file. Everything that tunes the scoring is in that file, so analysts can change it
without an ACE release.

The default is `etc/lure_url.yaml`, which holds ACE's built-in values and documents each key. A
deployment copies it to the analysts' repository and points the module at the copy, as it does
for phishkit and email thread analysis:

```yaml
analysis_module_lure_url_analyzer:
  config_path: signatures/analyst_data/lure_url.yaml
```

The path is relative to `SAQ_HOME`. A blank `config_path` uses the built-in values and reads no
file.

| Key | Meaning |
|---|---|
| `call_to_action_keywords` | words in link text that ask for a click (case-insensitive substring) |
| `noise_keywords` | words in a URL or link text that mark a footer link |
| `benign_domains` | domains (and subdomains) that are never the lure |
| `attachment_reference_keywords` | phrases in the newest message, before its signature, that refer to its attachment (whole words, case-insensitive) |
| `sign_off_phrases` | the start of a line that ends the message's text, with a signature block below it (case-insensitive) |
| `max_candidates` | how many ranked candidates to keep, the primary included (default 5, at least 1) |
| `sentence_words` | a line of more words than this is a sentence, which after a sign-off means it was not one (default 12) |
| `sentence_end_words` | a line of at least this many words ending in `.`, `?`, `!` or `:` is a sentence too (default 8) |
| `crawl_primary` | add the `crawl` directive to the primary URL (default true) |
| `crawl_runner_up_within` | with `crawl_primary`, also crawl the best candidate on another domain when it scores at most this many points below the primary (default blank, off) |
| `min_primary_score` | the lowest score that is called the lure (default 1) |
| `check_clickers_primary` | check for clickers on the primary URL of each email that carries no other email (default false) |
| `weights` | the weight of each signal in the scoring table: `qr`, `body`, `attachment`, `attachment_reference`, `clickable`, `button`, `call_to_action`, `only_domain`, `outlier_domain`, `text_names_other_domain`, `form_action`, `only_link`, `unwrapped`, `detection`, `not_a_link`, `signature_block`, `quoted_message`, `sender_domain`, `noise`, `static`, `benign` |

A key left out of the file, or a weight left out of `weights`, keeps its built-in value. A list
in the file replaces the built-in list; it does not add to it.

The file is watched and reloaded on change, so an edit applies on the module's next final
pass without a restart; a successful load is logged at INFO with its path. A file that does not
parse or validate, including one with an unknown or misspelled key, is rejected whole: the
settings already in effect stay, and the error is logged at ERROR with its traceback and `path`.
Those settings are kept only in the running worker's memory: a worker that starts while the
file is invalid (an engine restart, or a worker replaced after a timeout, memory limit or
refresh) runs on the built-in values until the file is fixed, so while a bad file is in place
the workers of one engine can score differently.
A `config_path` that does not exist is logged at ERROR with a traceback once, and the module runs
on the built-in values until the file appears.
