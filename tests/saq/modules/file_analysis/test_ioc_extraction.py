import logging

import pytest

from saq.configuration.config import get_analysis_module_config
from saq.constants import (
    ANALYSIS_MODULE_IOC_EXTRACTION,
    DIRECTIVE_EXTRACT_IOCS,
    F_FILE,
    F_FQDN,
    F_URL,
    F_IP,
    F_EMAIL_ADDRESS,
    F_MD5,
    F_SHA1,
    F_SHA256,
    R_EXTRACTED_FROM,
    AnalysisExecutionResult,
)
from saq.observables.file import FileObservable
from saq.modules.file_analysis.ioc_extraction import (
    IOCExtractionAnalyzer,
    IOCExtractionAnalysis,
)
from saq.modules.adapter import AnalysisModuleAdapter
from tests.saq.helpers import create_root_analysis


@pytest.mark.unit
def test_requires_directive(test_context):
    """Test that module requires the extract_iocs directive."""
    # Create the analyzer directly to check its required_directives
    analyzer = IOCExtractionAnalyzer(
        context=test_context,
        config=get_analysis_module_config(ANALYSIS_MODULE_IOC_EXTRACTION))

    # Check that the required_directives property includes our directive
    assert DIRECTIVE_EXTRACT_IOCS in analyzer.required_directives


@pytest.mark.unit
def test_generate_summary_no_iocs():
    """Test that summary returns None when no IOCs found."""
    analysis = IOCExtractionAnalysis()
    assert analysis.generate_summary() is None


@pytest.mark.unit
def test_generate_summary_with_iocs():
    """Test that summary is generated correctly with IOCs."""
    analysis = IOCExtractionAnalysis()
    analysis.details['iocs'] = {
        F_URL: ['https://example.com', 'https://test.org'],
        F_EMAIL_ADDRESS: ['admin@example.com'],
    }
    analysis.details['total_count'] = 3

    assert analysis.generate_summary() == f"Extracted 3 IOCs ({F_URL}: 2, {F_EMAIL_ADDRESS}: 1)"


@pytest.mark.unit
def test_display_name():
    """Test that display_name returns expected value."""
    analysis = IOCExtractionAnalysis()
    assert analysis.display_name == "IOC Extraction Analysis"


@pytest.mark.unit
def test_valid_observable_types(test_context):
    """Test that module only accepts file observables."""
    analyzer = IOCExtractionAnalyzer(
        context=test_context,
        config=get_analysis_module_config(ANALYSIS_MODULE_IOC_EXTRACTION))

    assert analyzer.valid_observable_types == F_FILE


@pytest.mark.unit
def test_empty_file(test_context):
    """Test that empty files are handled gracefully."""
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    target_path = root.create_file_path("empty.txt")
    with open(target_path, "w") as fp:
        fp.write("")

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    analyzer = AnalysisModuleAdapter(IOCExtractionAnalyzer(
        context=test_context,
        config=get_analysis_module_config(ANALYSIS_MODULE_IOC_EXTRACTION)))
    analyzer.root = root

    result = analyzer.execute_analysis(observable)
    assert result == AnalysisExecutionResult.COMPLETED

    # Analysis should not be created for empty files
    analysis = observable.get_and_load_analysis(IOCExtractionAnalysis)
    assert analysis is None


@pytest.mark.unit
def test_file_too_large(test_context, caplog):
    """Test that files exceeding max_file_size are skipped."""
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    # over a limit of 0 MB, with an IOC in it that would be extracted
    target_path = root.create_file_path("large.txt")
    with open(target_path, "w") as fp:
        fp.write("https://example.com ")

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    config = get_analysis_module_config(ANALYSIS_MODULE_IOC_EXTRACTION).model_copy(update={"max_file_size": 0})
    analyzer = AnalysisModuleAdapter(IOCExtractionAnalyzer(context=test_context, config=config))
    analyzer.root = root

    with caplog.at_level(logging.INFO):
        result = analyzer.execute_analysis(observable)
    assert result == AnalysisExecutionResult.COMPLETED
    assert observable.get_and_load_analysis(IOCExtractionAnalysis) is None
    assert "is too large for IOC extraction" in caplog.text


def _create_analyzer(test_context, datadir, yaml_filename):
    """Helper to create an analyzer with a specific YAML patterns file from datadir.

    Uses an absolute path from the pytest-datadir temp directory. This works because
    os.path.join() discards earlier components when given an absolute path.
    """
    absolute_path = str(datadir / yaml_filename)
    config = get_analysis_module_config(ANALYSIS_MODULE_IOC_EXTRACTION)
    config.extraction_config_path = absolute_path
    analyzer_instance = IOCExtractionAnalyzer(context=test_context, config=config)
    adapter = AnalysisModuleAdapter(analyzer_instance)
    return adapter, analyzer_instance


@pytest.mark.unit
def test_invalid_regex_logs_warning(test_context, datadir, caplog):
    """Test that an invalid regex in the YAML is logged and costs only that pattern."""
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    content = "Found GOOD-42 in the logs"

    target_path = root.create_file_path("test_invalid_regex.txt")
    with open(target_path, "w") as fp:
        fp.write(content)

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    adapter, _ = _create_analyzer(test_context, datadir, "test_invalid_regex.yaml")
    adapter.root = root

    with caplog.at_level(logging.WARNING):
        result = adapter.execute_analysis(observable)

    assert result == AnalysisExecutionResult.COMPLETED

    # The good pattern should still have worked
    analysis = observable.get_and_load_analysis(IOCExtractionAnalysis)
    assert analysis is not None
    assert "indicator" in analysis.details["iocs"]
    assert "42" in analysis.details["iocs"]["indicator"]

    assert any(r.levelno == logging.ERROR and "invalid regex 'BAD-(('" in r.getMessage() for r in caplog.records)
    assert any(r.levelno == logging.WARNING and "invalid ignore regex '[also bad(('" in r.getMessage() for r in caplog.records)


@pytest.mark.unit
def test_empty_yaml_works_gracefully(test_context, datadir):
    """Test that an empty YAML file doesn't cause errors."""
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    content = "Visit https://example.com for info"

    target_path = root.create_file_path("test_empty_yaml.txt")
    with open(target_path, "w") as fp:
        fp.write(content)

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    adapter, _ = _create_analyzer(test_context, datadir, "test_empty_yaml.yaml")
    adapter.root = root

    result = adapter.execute_analysis(observable)
    assert result == AnalysisExecutionResult.COMPLETED

    analysis = observable.get_and_load_analysis(IOCExtractionAnalysis)
    assert analysis is not None
    # no patterns, and the URL extraction every config gets
    assert analysis.details["iocs"] == {F_URL: ["https://example.com"]}
    assert analysis.details["total_count"] == 1
    assert len(analysis.details["ignored"]) == 0


@pytest.mark.unit
def test_missing_yaml_extracts_no_iocs(test_context):
    """Test that a missing YAML file doesn't crash and extracts no IOCs.

    With the refactored configuration, a missing YAML means no patterns
    are loaded, so no IOCs will be extracted.
    """
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    content = "Visit https://example.com for info"

    target_path = root.create_file_path("test_missing_yaml.txt")
    with open(target_path, "w") as fp:
        fp.write(content)

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    # This test doesn't use datadir since it tests a missing file
    config = get_analysis_module_config(ANALYSIS_MODULE_IOC_EXTRACTION)
    config.extraction_config_path = "etc/nonexistent_patterns.yaml"
    analyzer_instance = IOCExtractionAnalyzer(context=test_context, config=config)
    adapter = AnalysisModuleAdapter(analyzer_instance)
    adapter.root = root

    result = adapter.execute_analysis(observable)
    assert result == AnalysisExecutionResult.COMPLETED

    # Analysis is created but with no IOCs extracted (no mappings configured)
    analysis = observable.get_and_load_analysis(IOCExtractionAnalysis)
    assert analysis is not None
    assert analysis.details["total_count"] == 0


@pytest.mark.unit
def test_comprehensive_ioc_extraction(test_context, datadir):
    """Comprehensive test for IOC extraction covering all IOC types, relationships, deduplication, and skipped types.

    This test consolidates:
    - test_extract_urls_and_emails
    - test_extract_ip_addresses
    - test_extract_hashes
    - test_skipped_types_tracked
    - test_observable_relationships
    - test_deduplication
    """
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    # Rich document with all IOC types, duplicates, and unsupported IOC types
    content = """
    # URLs (including duplicates)
    Visit our website at https://example.com/path?query=value for more information.
    Also check http://test.org/page and https://another-site.net
    Visit https://example.com/path?query=value again (duplicate)

    # Email addresses (including duplicates)
    Contact us at admin@example.com or support@test.org
    Send feedback to admin@example.com (duplicate)

    # IPv4 addresses (including private IPs and duplicates)
    Internal server: 192.168.1.100
    Gateway: 10.0.0.1
    Other network: 172.16.0.50
    Public DNS: 8.8.8.8
    Duplicate internal: 192.168.1.100

    # Hashes
    MD5: d41d8cd98f00b204e9800998ecf8427e
    SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709
    SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

    # Unsupported IOC types (should be skipped)
    Check vulnerability CVE-2021-44228
    Send payment to bitcoin address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
    """

    target_path = root.create_file_path("comprehensive_iocs.txt")
    with open(target_path, "w") as fp:
        fp.write(content)

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    adapter, _ = _create_analyzer(test_context, datadir, "test_comprehensive_ioc_extraction.yaml")
    adapter.root = root

    result = adapter.execute_analysis(observable)
    assert result == AnalysisExecutionResult.COMPLETED

    analysis = observable.get_and_load_analysis(IOCExtractionAnalysis)
    assert isinstance(analysis, IOCExtractionAnalysis)

    # Verify IOCs were extracted
    assert analysis.details['total_count'] > 0
    iocs = analysis.details['iocs']
    assert len(iocs) > 0

    # Verify URL extraction
    assert F_URL in iocs
    assert any("example.com" in url for url in iocs[F_URL])

    # Verify email extraction
    assert F_EMAIL_ADDRESS in iocs
    assert "admin@example.com" in iocs[F_EMAIL_ADDRESS]

    # Verify IP extraction (including private IPs with include_private_ips=true)
    assert F_IP in iocs
    assert '192.168.1.100' in iocs[F_IP]
    assert '8.8.8.8' in iocs[F_IP]

    # Verify hash extraction
    assert F_MD5 in iocs
    assert 'd41d8cd98f00b204e9800998ecf8427e' in iocs[F_MD5]
    assert F_SHA1 in iocs
    assert 'da39a3ee5e6b4b0d3255bfef95601890afd80709' in iocs[F_SHA1]
    assert F_SHA256 in iocs
    assert 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' in iocs[F_SHA256]

    # Verify deduplication - each value should appear only once
    for ioc_type, values in iocs.items():
        assert len(values) == len(set(values)), f"Duplicate values found for {ioc_type}"

    # Verify R_EXTRACTED_FROM relationships
    for obs in analysis.observables:
        assert obs.has_relationship(R_EXTRACTED_FROM), f"Observable {obs} missing R_EXTRACTED_FROM relationship"


@pytest.mark.unit
def test_custom_patterns(test_context, datadir):
    """Comprehensive test for custom pattern extraction covering directives, tags, display_type, and capture groups.

    This test consolidates:
    - test_pattern_with_directives
    - test_pattern_with_tags
    - test_pattern_with_display_type
    - test_custom_pattern_extraction
    - test_custom_pattern_with_capture_group
    """
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    # Content with Azure Correlation ID pattern (tests directives, tags, display_type, and capture group)
    content = """
    correlationId: a1b2c3d4-e5f6-7890-abcd-ef1234567890
    """

    target_path = root.create_file_path("test_custom_patterns.txt")
    with open(target_path, "w") as fp:
        fp.write(content)

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    adapter, _ = _create_analyzer(test_context, datadir, "test_custom_patterns_comprehensive.yaml")
    adapter.root = root

    result = adapter.execute_analysis(observable)
    assert result == AnalysisExecutionResult.COMPLETED

    analysis = observable.get_and_load_analysis(IOCExtractionAnalysis)
    assert analysis is not None

    # Verify azure_correlation_id pattern extraction (capture group extracts just the UUID)
    assert "azure_correlation_id" in analysis.details["iocs"]
    assert "a1b2c3d4-e5f6-7890-abcd-ef1234567890" in analysis.details["iocs"]["azure_correlation_id"]

    # Find the azure_correlation_id observable and verify all attributes
    correlation_obs = None
    for obs in analysis.observables:
        if obs.type == "azure_correlation_id":
            correlation_obs = obs
            break
    assert correlation_obs is not None

    # Verify directives applied
    assert correlation_obs.has_directive("azure_lookup")

    # Verify tags applied
    assert correlation_obs.has_tag("azure")
    assert correlation_obs.has_tag("correlation")

    # Verify display_type set (display_type property appends the type in parentheses)
    assert correlation_obs.display_type == "Azure Correlation ID (azure_correlation_id)"


@pytest.mark.unit
def test_exclude_patterns(test_context, datadir):
    """Comprehensive test for exclude patterns covering iocsearcher IOCs, custom pattern IOCs, and excluded_count.

    This test consolidates:
    - test_exclude_patterns_filter_iocsearcher_results
    - test_exclude_patterns_filter_custom_pattern_results
    - test_excluded_count_in_details
    """
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    # Content with:
    # - URL containing example.com (should be excluded by iocsearcher filter)
    # - URL not containing example.com (should be kept)
    # - Correlation ID a1b2c3d4-... (should be kept)
    # - Correlation ID 99999999-... (should be excluded by custom pattern filter)
    content = """
    Visit https://example.com/path for info (should be excluded).
    Also check https://malicious-site.com/payload (should be kept).
    correlationId: a1b2c3d4-e5f6-7890-abcd-ef1234567890 (should be kept).
    correlationId: 99999999-aaaa-bbbb-cccc-dddddddddddd (should be excluded).
    """

    target_path = root.create_file_path("test_exclude_patterns.txt")
    with open(target_path, "w") as fp:
        fp.write(content)

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    adapter, _ = _create_analyzer(test_context, datadir, "test_exclude_patterns_comprehensive.yaml")
    adapter.root = root

    result = adapter.execute_analysis(observable)
    assert result == AnalysisExecutionResult.COMPLETED

    analysis = observable.get_and_load_analysis(IOCExtractionAnalysis)
    assert analysis is not None

    # Collect all extracted values
    all_values = []
    for values in analysis.details["iocs"].values():
        all_values.extend(values)

    # Verify iocsearcher IOCs filtered: example.com should be excluded
    assert not any("example.com" in v for v in all_values), "example.com IOCs should have been excluded"

    # Verify malicious-site.com should still be present
    assert any("malicious-site.com" in v for v in all_values), "malicious-site.com should be present"

    # Verify custom pattern results filtered: correlation ID starting with 99999999- should be excluded
    assert "azure_correlation_id" in analysis.details["iocs"]
    assert "a1b2c3d4-e5f6-7890-abcd-ef1234567890" in analysis.details["iocs"]["azure_correlation_id"]
    assert "99999999-aaaa-bbbb-cccc-dddddddddddd" not in analysis.details["iocs"].get("azure_correlation_id", [])

    # Verify ignored list is accurate (at least 2: example.com URL and 99999999-... correlation ID)
    assert len(analysis.details["ignored"]) >= 2


@pytest.mark.unit
def test_refang_creates_file_observable(test_context, datadir):
    """Test that re-fanged text is written to a file observable, not passed as bytes."""
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    # Content with defanged URL
    content = "Visit https://example[.]com/path for info"

    target_path = root.create_file_path("test_refang.txt")
    with open(target_path, "w") as fp:
        fp.write(content)

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    adapter, _ = _create_analyzer(test_context, datadir, "test_refang.yaml")
    adapter.root = root

    result = adapter.execute_analysis(observable)
    assert result == AnalysisExecutionResult.COMPLETED

    analysis = observable.get_and_load_analysis(IOCExtractionAnalysis)
    assert analysis is not None

    # Verify a FileObservable with "Re-fanged Text" display type exists
    refang_obs = None
    for obs in analysis.observables:
        if isinstance(obs, FileObservable) and "Re-fanged Text" in (obs.display_type or ""):
            refang_obs = obs
            break
    assert refang_obs is not None, "Expected a FileObservable with 'Re-fanged Text' display type"

    # Verify the re-fanged file observable has R_EXTRACTED_FROM relationship
    assert refang_obs.has_relationship(R_EXTRACTED_FROM)
    with open(refang_obs.full_path) as fp:
        assert fp.read() == "Visit https://example.com/path for info"

    # Verify the refanged URL was extracted (proving the refanging worked)
    assert F_URL in analysis.details["iocs"]
    assert any("example.com" in url for url in analysis.details["iocs"][F_URL])


def _extract_with_default_config(test_context, content, file_name="article.txt"):
    """Runs the module with etc/ioc_extraction.yaml over content and returns the analysis."""
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    target_path = root.create_file_path(file_name)
    with open(target_path, "w") as fp:
        fp.write(content)

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    adapter = AnalysisModuleAdapter(IOCExtractionAnalyzer(
        context=test_context,
        config=get_analysis_module_config(ANALYSIS_MODULE_IOC_EXTRACTION)))
    adapter.root = root
    assert adapter.execute_analysis(observable) == AnalysisExecutionResult.COMPLETED
    return observable.get_and_load_analysis(IOCExtractionAnalysis)


@pytest.mark.unit
@pytest.mark.parametrize("content,ioc_type,value", [
    ("The loader beaconed to cdn.malicious-host[.]net.", F_FQDN, "cdn.malicious-host.net"),
    ("Payloads came from update-check.top and evil[dot]com", F_FQDN, "update-check.top"),
    ("Payloads came from update-check.top and evil[dot]com", F_FQDN, "evil.com"),
    # defanged, so a TLD that is usually a file extension and a capital letter don't matter
    ("Data was exfiltrated to temp[.]sh.", F_FQDN, "temp.sh"),
    ("Staged on Login-Portal[.]com", F_FQDN, "Login-Portal.com"),
    ("Resolved MALWARE-CDN.COM in the DNS logs", F_FQDN, "MALWARE-CDN.COM"),
    # a site on a hosting platform
    ("A lure on invoice-viewer[.]pages[.]dev", F_FQDN, "invoice-viewer.pages.dev"),
    ("C2 at 185[.]174[.]100[.]203:8080", F_IP, "185.174.100.203"),
    ("Phishing came from billing[@]invoice-portal[.]xyz", F_EMAIL_ADDRESS, "billing@invoice-portal.xyz"),
])
def test_extracts_article_indicators(test_context, content, ioc_type, value):
    analysis = _extract_with_default_config(test_context, content)
    assert value in analysis.details["iocs"][ioc_type]


@pytest.mark.unit
@pytest.mark.parametrize("content,ioc_type,value,reason", [
    ("FileVersion: 7.2.9.0", F_IP, "7.2.9.0", "version number"),
    ("The archive held main.py and setup.zip", F_FQDN, "main.py", "file name"),
    ("It calls Contoso.Shell.Run on start", F_FQDN, "Contoso.Shell.Run", "code"),
    ("query process.name in the SIEM", F_FQDN, "process.name", "file name"),
    ("Settings live in parse.conf", F_FQDN, "parse.conf", "no registrable domain"),
    ("Lures were hosted on pages[.]dev", F_FQDN, "pages.dev", "no registrable domain"),
])
def test_rejects_what_is_not_an_indicator(test_context, content, ioc_type, value, reason):
    analysis = _extract_with_default_config(test_context, content)
    assert value not in analysis.details["iocs"].get(ioc_type, [])
    assert (ioc_type, value, reason) in map(tuple, analysis.details["ignored"])


@pytest.mark.unit
def test_html_article_text(test_context):
    # "actor@evil.com" XOR-encoded with key 0x42, as Cloudflare serves it
    encoded = "42" + "".join(f"{ord(c) ^ 0x42:02x}" for c in "actor@evil.com")
    page = (
        '<html><body><nav><a href="/">navigation-only.com</a></nav>'
        "<article><pre>netscan.exe<br>3073af95dfc18361caebccd69d0021a2<br>"
        "efe8b9ff7ff93780c9162959a4c1e5ecf6e840a4</pre>"
        "<table><tr><td>first-cell.net</td><td>second-cell.org</td></tr></table>"
        "<p>C2 at <span>split-host</span>[.]com</p>"
        f'<p>Mail from <a class="__cf_email__" data-cfemail="{encoded}">[email&#160;protected]</a> and '
        '<span data-cfemail="424">[email protected]</span></p></article>'
        "<footer>contact@publisher.com</footer></body></html>"
    )
    analysis = _extract_with_default_config(test_context, page, file_name="article.html")

    assert analysis.details["iocs"] == {
        F_MD5: ["3073af95dfc18361caebccd69d0021a2"],
        F_SHA1: ["efe8b9ff7ff93780c9162959a4c1e5ecf6e840a4"],
        F_FQDN: ["first-cell.net", "second-cell.org", "split-host.com"],
        F_EMAIL_ADDRESS: ["actor@evil.com"],
    }


@pytest.mark.unit
def test_skips_pdf(test_context):
    """pdftotext passes the directive on to the text of a pdf, so the pdf itself is not read."""
    analysis = _extract_with_default_config(test_context, "%PDF-1.4\nC2 at 185.174.100.203", file_name="report.pdf")
    assert analysis is None


@pytest.mark.unit
def test_fqdn_from_logs_skips_prose_checks(test_context, datadir):
    """A pattern without prose: true is not reading prose, so its names are not checked."""
    root = create_root_analysis(analysis_mode='test_single')
    root.initialize_storage()

    target_path = root.create_file_path("dns.json")
    with open(target_path, "w") as fp:
        fp.write('{"dns_domain": "update.zip"}\n{"dns_domain": "Contoso.Shell.Run"}\n{"dns_domain": "host.corp.local"}')

    observable = root.add_file_observable(target_path)
    observable.add_directive(DIRECTIVE_EXTRACT_IOCS)

    adapter, _ = _create_analyzer(test_context, datadir, "test_fqdn_from_logs.yaml")
    adapter.root = root
    assert adapter.execute_analysis(observable) == AnalysisExecutionResult.COMPLETED

    analysis = observable.get_and_load_analysis(IOCExtractionAnalysis)
    assert analysis.details["iocs"] == {F_FQDN: ["update.zip", "Contoso.Shell.Run", "host.corp.local"]}
    assert analysis.details["ignored"] == []
