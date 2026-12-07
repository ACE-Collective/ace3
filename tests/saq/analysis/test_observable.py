# vim: sw=4:ts=4:et:cc=120
import datetime
import pytest

from saq.analysis.analysis import Analysis
from saq.analysis.observable import Observable, get_observable_type_expiration_time
from saq.analysis.root import RootAnalysis, load_root
from saq.configuration import get_config
from saq.constants import DISPOSITION_DELIVERY, F_ASSET, F_EMAIL_ADDRESS, F_EMAIL_DELIVERY, F_EMAIL_FROM, F_FILE, F_FILE_LOCATION, F_FILE_NAME, F_FILE_PATH, F_FQDN, F_HOSTNAME, F_INDICATOR, F_IP, F_MAC_ADDRESS, F_MD5, F_MESSAGE_ID, F_PHONE_NUMBER, F_SHA256, F_SNORT_SIGNATURE, F_TEST, F_URL, F_USER, F_YARA_RULE, create_email_delivery
from saq.database import get_db
from saq.observables import create_observable
from saq.observables.base import ObservableValueError
from saq.observables.network.layer2 import MacAddressObservable
from tests.saq.helpers import create_root_analysis, person


@pytest.mark.unit
def test_fqdn_observable():
    o = create_observable(F_FQDN, 'not a valid fqdn')
    assert o is None

    o = create_observable(F_FQDN, 'localhost.localdomain')
    assert o.value == 'localhost.localdomain'

    o = create_observable(F_FQDN, 'domain.com')
    assert o.value == 'domain.com'

    # test punycode domain
    o = create_observable(F_FQDN, 'xn--mnich-kva.com')
    assert o.value == 'xn--mnich-kva.com'


@pytest.mark.unit
def test_snort_signature_observable():
    o = create_observable(F_SNORT_SIGNATURE, '1:2802042:3')
    assert o.signature_id == '2802042'
    assert o.rev == '3'

    o = create_observable(F_SNORT_SIGNATURE, '1:2802042')
    assert o.signature_id is None
    assert o.rev is None


@pytest.mark.integration
def test_ingest_does_not_stamp_observable_expiration(db_event):
    """Indexing an observable does not write observables.expires_on.

    Detection expiration lives on the detection itself (observable_detections.expires_on), where
    only an analyst sets it.
    """
    from saq.database import Alert, ALERT, Observable, ObservableMapping, User, set_dispositions

    get_config().observable_expiration_mappings[F_TEST] = '01:00:00:00'
    try:
        root = create_root_analysis(analysis_mode='test_single')
        root.initialize_storage()
        root.add_observable_by_spec(F_TEST, 'test_detection')
        root.save()

        ALERT(root)

        def current_expires_on():
            return get_db().query(Observable.expires_on) \
                .join(ObservableMapping, Observable.id == ObservableMapping.observable_id) \
                .join(Alert, ObservableMapping.alert_id == Alert.id) \
                .filter(Alert.uuid == root.uuid).one().expires_on

        # the type has a configured delta, and it is still not applied here
        assert current_expires_on() is None

        set_dispositions([root.uuid], DISPOSITION_DELIVERY, person(get_db().query(User).first().id))

        # dispositioning malicious does not rewrite it either
        assert current_expires_on() is None
    finally:
        del get_config().observable_expiration_mappings[F_TEST]


@pytest.mark.unit
def test_hash_detections_never_expire_by_default():
    """A sha256 or md5 names the same content forever, so the shipped config keeps those detections;
    other types still get the global lifetime."""
    assert get_observable_type_expiration_time(F_SHA256) is None
    assert get_observable_type_expiration_time(F_MD5) is None
    assert get_observable_type_expiration_time(F_FQDN) is not None


@pytest.mark.unit
def test_observable_type_expiration_time_inherits_from_the_parent_type(monkeypatch):
    """email_from extends email_address, so it takes email_address's lifetime unless it has its own."""
    def days_until(expires_on):
        return round((expires_on - datetime.datetime.now(datetime.UTC)) / datetime.timedelta(days=1))

    config = get_config()
    monkeypatch.setattr(config, "observable_expiration_default", "90:00:00:00")

    monkeypatch.setattr(config, "observable_expiration_mappings", {F_EMAIL_ADDRESS: "07:00:00:00"})
    assert days_until(get_observable_type_expiration_time(F_EMAIL_FROM)) == 7

    monkeypatch.setattr(config, "observable_expiration_mappings",
                        {F_EMAIL_ADDRESS: "07:00:00:00", F_EMAIL_FROM: "01:00:00:00"})
    assert days_until(get_observable_type_expiration_time(F_EMAIL_FROM)) == 1
    assert days_until(get_observable_type_expiration_time(F_EMAIL_ADDRESS)) == 7

    # a null on the parent is inherited too: never expire
    monkeypatch.setattr(config, "observable_expiration_mappings", {F_EMAIL_ADDRESS: None})
    assert get_observable_type_expiration_time(F_EMAIL_FROM) is None

    # and a child's own setting wins over the parent's null
    monkeypatch.setattr(config, "observable_expiration_mappings",
                        {F_EMAIL_ADDRESS: None, F_EMAIL_FROM: "01:00:00:00"})
    assert days_until(get_observable_type_expiration_time(F_EMAIL_FROM)) == 1


@pytest.mark.integration
def test_observable_type_expiration_time_is_the_detection_default(monkeypatch):
    """observable_expiration_mappings is a detection's default lifetime."""
    from saq.analysis.observable import get_observable_type_expiration_time

    config = get_config()
    monkeypatch.setattr(config, "observable_expiration_default", "90:00:00:00")
    expires_on = get_observable_type_expiration_time(F_TEST)
    delta = expires_on - datetime.datetime.now(datetime.UTC)
    assert datetime.timedelta(days=89, hours=23) < delta <= datetime.timedelta(days=90)

    get_config().observable_expiration_mappings[F_TEST] = '01:00:00:00'
    try:
        expires_on = get_observable_type_expiration_time(F_TEST)
        assert expires_on is not None
        # roughly one day out
        delta = expires_on - datetime.datetime.now(datetime.UTC)
        assert datetime.timedelta(hours=23) < delta < datetime.timedelta(hours=25)
    finally:
        del get_config().observable_expiration_mappings[F_TEST]

    # a type mapped to null never expires, whatever the global default
    monkeypatch.setitem(config.observable_expiration_mappings, F_TEST, None)
    assert get_observable_type_expiration_time(F_TEST) is None
    monkeypatch.delitem(config.observable_expiration_mappings, F_TEST)

    monkeypatch.setattr(config, "observable_expiration_default", None)
    assert get_observable_type_expiration_time(F_TEST) is None


@pytest.mark.unit
def test_observable_sha256():
    
    root = create_root_analysis()
    root.initialize_storage()

    observable = root.add_observable_by_spec(F_TEST, 'test_1')
    assert observable
    assert observable.sha256_hash == '38a810ebdd0b91253efbaf708316ec74cb659ccc6bfdd915df06a4ab2b31f877'

# expected values
EV_OBSERVABLE_ASSET = 'localhost'
EV_OBSERVABLE_SNORT_SIGNATURE = '2809768'
EV_OBSERVABLE_EMAIL_ADDRESS = 'jwdavison@valvoline.com'
EV_OBSERVABLE_FILE = 'var/test.txt'
EV_OBSERVABLE_FILE_LOCATION = r'PCN31337@C:\users\lol.txt'
EV_OBSERVABLE_FILE_NAME = 'evil.exe'
EV_OBSERVABLE_FILE_PATH = r'C:\windows\system32\notepod.exe'
EV_OBSERVABLE_FQDN = 'evil.com'
EV_OBSERVABLE_HOSTNAME = 'adserver'
EV_OBSERVABLE_INDICATOR = '5a1463a6ad951d7088c90de4'
EV_OBSERVABLE_IPV4 = '1.2.3.4'
EV_OBSERVABLE_MD5 = 'f233d34c98f6bb32bb3b3ce7e740eb84'
EV_OBSERVABLE_SHA256 = '2206014de326cf3151bcebcfa89bd380c06339680989cd85f3791e81424b27ec'
EV_OBSERVABLE_URL = 'http://www.evil.com/blah.exe'
EV_OBSERVABLE_USER = 'a420539'
EV_OBSERVABLE_YARA_RULE = 'CRITS_URIURL'
EV_OBSERVABLE_MESSAGE_ID = '<E07DC80D-9F7E-4B7D-8338-82D37ACBC80A@burtbrothers.com>'
EV_OBSERVABLE_PROCESS_GUID = '00000043-0000-2c8c-01d3-63e9f520f17c'

EV_OBSERVABLE_VALUE_MAP = {
    F_ASSET: EV_OBSERVABLE_ASSET,
    F_SNORT_SIGNATURE: EV_OBSERVABLE_SNORT_SIGNATURE,
    F_EMAIL_ADDRESS: EV_OBSERVABLE_EMAIL_ADDRESS,
    #F_FILE: EV_OBSERVABLE_FILE,
    F_FILE_LOCATION: EV_OBSERVABLE_FILE_LOCATION,
    F_FILE_NAME: EV_OBSERVABLE_FILE_NAME,
    F_FILE_PATH: EV_OBSERVABLE_FILE_PATH,
    F_FQDN: EV_OBSERVABLE_FQDN,
    F_HOSTNAME: EV_OBSERVABLE_HOSTNAME,
    F_INDICATOR: EV_OBSERVABLE_INDICATOR,
    F_IP: EV_OBSERVABLE_IPV4,
    F_MD5: EV_OBSERVABLE_MD5,
    F_SHA256: EV_OBSERVABLE_SHA256,
    F_URL: EV_OBSERVABLE_URL,
    F_USER: EV_OBSERVABLE_USER,
    F_YARA_RULE: EV_OBSERVABLE_YARA_RULE,
    F_MESSAGE_ID: EV_OBSERVABLE_MESSAGE_ID,
}

def add_observables(root):
    for o_type in EV_OBSERVABLE_VALUE_MAP.keys():
        root.add_observable_by_spec(o_type, EV_OBSERVABLE_VALUE_MAP[o_type])

@pytest.mark.unit
def test_add_invalid_observables():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_IP, '1.2.3.4.5')
    assert observable is None
    # XXX broken after upgrade
    #o = root.add_observable_by_spec(F_URL, '\xFF')
    #self.assertIsNone(o)
    assert root.add_file_observable("") is None

@pytest.mark.unit
def test_observable_storage():
    root = create_root_analysis()
    add_observables(root)
    root.save()

    root = create_root_analysis(uuid=root.uuid)
    root.load()

    for o_type in EV_OBSERVABLE_VALUE_MAP.keys():
        observable = root.get_observable_by_type(o_type)
        assert observable
        assert observable.type == o_type
        assert observable.value == EV_OBSERVABLE_VALUE_MAP[o_type]

@pytest.mark.unit
def test_caseless_observables():
    root = create_root_analysis()
    observable_1 = root.add_observable_by_spec(F_HOSTNAME, 'abc')
    observable_2 = root.add_observable_by_spec(F_HOSTNAME, 'ABC')
    # the second should return the same object
    assert observable_1 is observable_2
    assert observable_2.value == 'abc'

@pytest.mark.unit
def test_file_type_observables():
    root = create_root_analysis()
    file_path = root.create_file_path("sample.txt")
    with open(file_path, "wb") as fp:
        fp.write(b"")

    observable_1 = root.add_file_observable(file_path)
    observable_2 = root.add_observable_by_spec(F_FILE_NAME, observable_1.file_name)

    # the second should NOT return the same object
    assert observable_1 is not observable_2

@pytest.mark.unit
def test_ipv6_observable():
    root = create_root_analysis()
    # F_IP accepts ipv6 addresses (unlike the legacy F_IPV4 type)
    observable = root.add_observable_by_spec(F_IP, '::1')
    assert observable is not None
    assert observable.type == F_IP
    assert observable.value == '::1'

@pytest.mark.unit
def test_add_invalid_message_id():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_MESSAGE_ID, 'CANTOGZtOdse1SqNtFRs2o22ohrWpbddWfCzkzn+iy1SEHxt2pg@mail.gmail.com')
    assert observable.value == '<CANTOGZtOdse1SqNtFRs2o22ohrWpbddWfCzkzn+iy1SEHxt2pg@mail.gmail.com>'

@pytest.mark.unit
def test_add_invalid_email_delivery_message_id():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_EMAIL_DELIVERY, create_email_delivery('CANTOGZtOdse1SqNtFRs2o22ohrWpbddWfCzkzn+iy1SEHxt2pg@mail.gmail.com', 'test@localhost.com'))
    assert observable.value == '<CANTOGZtOdse1SqNtFRs2o22ohrWpbddWfCzkzn+iy1SEHxt2pg@mail.gmail.com>|test@localhost.com'

@pytest.mark.unit
def test_valid_mac_observable():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_MAC_ADDRESS, '001122334455')
    assert observable
    assert observable.value == '00-11-22-33-44-55'
    assert observable.mac_address() == '00:11:22:33:44:55'
    assert observable.mac_address(sep='-') == '00-11-22-33-44-55'
    assert observable.mac_address(sep='') == '001122334455'

@pytest.mark.unit
@pytest.mark.parametrize('value', ['0A:1B:2C:3D:4E:5F', '0a-1b-2c-3d-4e-5f', '0a1b.2c3d.4e5f', ' 0a:1b:2c:3d:4e:5f\n'])
def test_mac_observable_normalized(value):
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_MAC_ADDRESS, value)
    assert observable.value == '0a-1b-2c-3d-4e-5f'

@pytest.mark.unit
def test_mac_observable_separators_are_one_observable():
    root = create_root_analysis()
    first = root.add_observable_by_spec(F_MAC_ADDRESS, '00:11:22:AA:BB:CC')
    second = root.add_observable_by_spec(F_MAC_ADDRESS, '00-11-22-aa-bb-cc')
    assert first is second
    assert len([o for o in root.all_observables if o.type == F_MAC_ADDRESS]) == 1

@pytest.mark.unit
def test_mac_observable_normalized_on_load():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_MAC_ADDRESS, '00-11-22-33-44-55')
    observable._value = '00:11:22:33:44:55'
    root.save()
    loaded = load_root(root.storage_dir)
    assert loaded.get_observable(observable.uuid).value == '00-11-22-33-44-55'

@pytest.mark.unit
def test_mac_observable_lookup_in_any_notation():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_MAC_ADDRESS, '00-11-22-aa-bb-cc')
    assert root.get_observable_by_spec(F_MAC_ADDRESS, '00:11:22:AA:BB:CC') is observable

@pytest.mark.unit
def test_mac_observable_lookup_misses():
    root = create_root_analysis()
    root.add_observable_by_spec(F_MAC_ADDRESS, '00-11-22-aa-bb-cc')
    assert root.get_observable_by_spec(F_MAC_ADDRESS, '00:11:22:aa:bb:cd') is None
    assert root.get_observable_by_spec(F_MAC_ADDRESS, 'not a mac') is None

@pytest.mark.unit
def test_mac_observable_matches():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_MAC_ADDRESS, '00-11-22-aa-bb-cc')
    assert observable.matches('00:11:22:AA:BB:CC')
    assert observable.matches('00-11-22-aa-bb-cc')
    assert not observable.matches('00:11:22:aa:bb:cd')
    assert not observable.matches('not a mac')

@pytest.mark.unit
def test_invalid_mac_observable():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_MAC_ADDRESS, '00112233445Z')
    assert observable is None

class DigitsObservable(Observable):
    """A type with many notations for one value: only its digits count."""
    def __init__(self, *args, **kwargs):
        super().__init__(F_TEST, *args, **kwargs)

    @classmethod
    def normalize_value(cls, value):
        return ''.join(c for c in value if c.isdigit()) or None

@pytest.mark.unit
def test_normalize_value_applied_on_set():
    observable = DigitsObservable('(555) 123-4567')
    assert observable.value == '5551234567'
    observable.value = '555.987.6543'
    assert observable.value == '5559876543'

@pytest.mark.unit
def test_normalize_value_none_rejects_the_value():
    with pytest.raises(ObservableValueError):
        DigitsObservable('no digits here')

@pytest.mark.unit
def test_normalize_value_applied_on_lookup():
    root = create_root_analysis()
    observable = root.add_observable(DigitsObservable('555-123-4567'))
    assert root.get_observable_by_spec(F_TEST, '(555) 123 4567') is observable
    assert root.get_observable_by_spec(F_TEST, '555-123-4568') is None
    assert root.get_observable_by_spec(F_TEST, 'no digits here') is None

@pytest.mark.unit
def test_normalize_value_applied_on_matches():
    observable = DigitsObservable('555-123-4567')
    assert observable.matches('(555) 123 4567')
    assert not observable.matches('555-123-4568')
    assert not observable.matches('no digits here')
    # a value that is not a string is compared as-is, never handed to the hook
    assert not observable.matches(None)

@pytest.mark.unit
def test_default_normalize_value_keeps_the_value():
    observable = Observable(F_TEST, ' Mixed Case ')
    assert observable.value == ' Mixed Case '
    assert observable.matches(' Mixed Case ')
    assert not observable.matches('mixed case')
    assert Observable(F_TEST).value is None

@pytest.mark.unit
def test_mac_observable_normalizes_through_the_hook():
    assert MacAddressObservable.normalize_value('00:11:22:AA:BB:CC') == '00-11-22-aa-bb-cc'
    assert MacAddressObservable.normalize_value('not a mac') is None

@pytest.mark.unit
@pytest.mark.parametrize('value', [
    '+ 1 202 555 0143', '+1 (202) 555-0143', '1-202-555-0143', '(202)555-0143', '202.555.0143', '+12025550143'])
def test_phone_number_observable_normalized(value):
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_PHONE_NUMBER, value)
    assert observable.value == '+12025550143'

@pytest.mark.unit
@pytest.mark.parametrize('value', ['+44 20 7946 0958', '+442079460958', '+44 (0) 20 7946 0958', '+44(0)2079460958'])
def test_phone_number_observable_international(value):
    root = create_root_analysis()
    assert root.add_observable_by_spec(F_PHONE_NUMBER, value).value == '+442079460958'

@pytest.mark.unit
@pytest.mark.parametrize('value, expected', [
    ('２０２-５５５-０１４３', '+12025550143'),  # fullwidth, no +
    ('+\U0001d7cf \U0001d7d0\U0001d7ce\U0001d7d0 \U0001d7d3\U0001d7d3\U0001d7d3 \U0001d7ce\U0001d7cf\U0001d7d2\U0001d7d1', '+12025550143'),  # mathematical bold
    ('+４４ ２０ ７９４６ ０９５８', '+442079460958'),  # fullwidth
    ('+٤٤ ٢٠ ٧٩٤٦ ٠٩٥٨', '+442079460958'),  # Arabic-Indic
], ids=['fullwidth-nanp', 'math-bold-nanp', 'fullwidth-intl', 'arabic-indic-intl'])
def test_phone_number_observable_lookalike_digits(value, expected):
    # lures write the number in lookalike digits to slip past text filters; it is still the same number
    root = create_root_analysis()
    assert root.add_observable_by_spec(F_PHONE_NUMBER, value).value == expected

@pytest.mark.unit
@pytest.mark.parametrize('value', ['+44123456', '+441234567890123'])
def test_phone_number_observable_international_length_bounds(value):
    root = create_root_analysis()
    assert root.add_observable_by_spec(F_PHONE_NUMBER, value).value == value

@pytest.mark.unit
@pytest.mark.parametrize('value', [
    '12345', '987654321098765', '+1 165 555 0143', '+0 20 7946 0958', '+4412345', '+4412345678901234',
    '202 555 014x', 'call 202-555-0143', '+ ()', ''])
def test_invalid_phone_number_observable(value):
    root = create_root_analysis()
    assert root.add_observable_by_spec(F_PHONE_NUMBER, value) is None

@pytest.mark.unit
def test_phone_number_formats_are_one_observable():
    root = create_root_analysis()
    first = root.add_observable_by_spec(F_PHONE_NUMBER, '+ 1 202 555 0143')
    second = root.add_observable_by_spec(F_PHONE_NUMBER, '(202)555-0143')
    assert first is second

@pytest.mark.unit
def test_phone_number_observable_lookup_and_matches():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_PHONE_NUMBER, '+12025550143')
    assert root.get_observable_by_spec(F_PHONE_NUMBER, '1-202-555-0143') is observable
    assert root.get_observable_by_spec(F_PHONE_NUMBER, '202-555-0144') is None
    assert observable.matches('+1 (202) 555-0143')
    assert not observable.matches('202-555-0144')
    assert not observable.matches('not a number')

@pytest.mark.unit
def test_phone_number_observable_normalized_on_load():
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_PHONE_NUMBER, '+12025550143')
    observable._value = '+ 1 202 555 0143'
    root.save()
    loaded = load_root(root.storage_dir)
    assert loaded.get_observable(observable.uuid).value == '+12025550143'

@pytest.mark.unit
@pytest.mark.parametrize('stored_value', ['12345', '020 7946 0958', '0044 20 7946 0958', '202 555 0143 x12', '+1 202 155 0143'])
def test_unparseable_stored_phone_number_is_kept(caplog, stored_value):
    # an alert saved before phone_number was normalized holds values the class now rejects;
    # loading and saving it again must not delete them, or what the alert contained changes after the fact
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_PHONE_NUMBER, '+12025550143')
    observable.add_tag('callback')
    observable.add_detection_point('known callback number')
    observable._value = stored_value
    root.save()

    loaded = load_root(root.storage_dir)
    kept = loaded.get_observable(observable.uuid)
    assert kept is not None
    assert kept.type == F_PHONE_NUMBER
    assert kept.value == stored_value
    assert kept.invalid
    assert kept.has_tag('callback')
    assert kept.has_detection_points()
    assert root.uuid in caplog.text and observable.uuid in caplog.text

    loaded.save()
    reloaded = load_root(root.storage_dir).get_observable(observable.uuid)
    assert reloaded.value == stored_value
    assert reloaded.has_tag('callback')
    assert reloaded.has_detection_points()

@pytest.mark.unit
def test_display_added_time():
    """test that display_added_time renders in UTC with an explicit UTC suffix"""
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_IP, '1.2.3.4')
    assert observable.display_added_time is None

    observable.added_time = datetime.datetime(2026, 6, 11, 9, 30, 0, tzinfo=datetime.UTC)
    assert observable.display_added_time == '2026-06-11 09:30 UTC'

    # a non-UTC offset is normalized to UTC for display
    observable.added_time = datetime.datetime(2026, 6, 11, 5, 30, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=-4)))
    assert observable.display_added_time == '2026-06-11 09:30 UTC'

@pytest.mark.unit
def test_display_properties_combined():
    """test that both display_type and display_value work together correctly"""
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_USER, 'john.doe')

    # initially no custom display set
    assert observable.display_type == F_USER
    assert observable.display_value == 'john.doe'

    # set custom display values
    observable.display_type = "Domain User"
    observable.display_value = "John Doe"

    # verify custom display is applied
    assert observable.display_type == f"Domain User ({F_USER})"
    assert observable.display_value == "John Doe (john.doe)"

    # verify underlying properties remain unchanged
    assert observable.type == F_USER
    assert observable.value == 'john.doe'

@pytest.mark.unit
def test_display_properties_with_empty_string():
    """test that empty string is treated as None for display properties"""
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_HOSTNAME, 'webserver01')

    # set to empty string
    observable.display_type = ""
    observable.display_value = ""

    # empty strings are falsy, so should show with parentheses
    assert observable.display_type == f" ({F_HOSTNAME})"
    assert observable.display_value == " (webserver01)"

@pytest.mark.unit
def test_display_properties_persist_through_serialization():
    """test that custom display properties persist through JSON serialization"""
    root = create_root_analysis()
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_URL, 'http://evil.com/malware.exe')

    # set custom display
    observable.display_type = "Malicious URL"
    observable.display_value = "Known Phishing Site"

    # save and reload
    root.save()
    root = create_root_analysis(uuid=root.uuid)
    root.load()

    # retrieve the observable
    observable = root.get_observable_by_type(F_URL)
    assert observable

    # verify custom display persisted
    assert observable.display_type == f"Malicious URL ({F_URL})"
    assert observable.display_value == "Known Phishing Site (http://evil.com/malware.exe)"

@pytest.mark.unit
def test_file_observable_display_value():
    root = create_root_analysis()
    root.initialize_storage()
    file_path = root.create_file_path("payload.bin")
    with open(file_path, "wb") as fp:
        fp.write(b"test")

    observable = root.add_file_observable(file_path)
    # the value is the sha256, which is not what an analyst should read
    assert observable.display_value == observable.file_path == "payload.bin"

    observable.display_value = "decoded payload"
    assert observable.display_value == "decoded payload (payload.bin)"
    assert observable.value == observable.sha256_hash

    root.save()
    root = create_root_analysis(uuid=root.uuid)
    root.load()
    observable = root.get_observable_by_type(F_FILE)
    assert observable.display_value == "decoded payload (payload.bin)"

    observable.display_value = None
    assert observable.display_value == "payload.bin"

@pytest.mark.unit
def test_display_properties_reset_to_none():
    """test that display properties can be reset to None"""
    root = create_root_analysis()
    observable = root.add_observable_by_spec(F_EMAIL_ADDRESS, 'test@example.com')

    # set custom display
    observable.display_type = "Corporate Email"
    observable.display_value = "Test User"
    assert observable.display_type == f"Corporate Email ({F_EMAIL_ADDRESS})"
    assert observable.display_value == "Test User (test@example.com)"

    # reset to None
    observable.display_type = None
    observable.display_value = None

    # verify back to default behavior
    assert observable.display_type == F_EMAIL_ADDRESS
    assert observable.display_value == 'test@example.com'

@pytest.mark.unit
def test_observable_lt_sorts_by_display_value_when_set():
    """Within a single type, observables with display_value set should sort by
    display_value rather than by raw value — so e.g. file observables whose
    values are sha256 hashes end up grouped by their meaningful filenames in
    the alert tree."""
    root = create_root_analysis()
    # Deliberately scrambled paths so raw-value sort and display-value sort
    # would yield different orders.
    a = root.add_observable_by_spec(F_FILE_PATH, r"/tmp/zzz_raw_last.bin")
    b = root.add_observable_by_spec(F_FILE_PATH, r"/tmp/aaa_raw_first.bin")
    c = root.add_observable_by_spec(F_FILE_PATH, r"/tmp/mmm_raw_middle.bin")

    a.display_value = "apple.bin"
    b.display_value = "mango.bin"
    c.display_value = "banana.bin"

    # Raw-value sort would be: b (aaa), c (mmm), a (zzz)
    # Display-value sort should be: a (apple), c (banana), b (mango)
    ordered = sorted([a, b, c])
    assert [o._display_value for o in ordered] == ["apple.bin", "banana.bin", "mango.bin"]


@pytest.mark.unit
def test_observable_lt_falls_back_to_value_without_display_value():
    """When display_value is not set, comparison must fall back to the raw
    value so existing sort behavior is preserved."""
    root = create_root_analysis()
    a = root.add_observable_by_spec(F_FILE_PATH, r"/tmp/c.bin")
    b = root.add_observable_by_spec(F_FILE_PATH, r"/tmp/a.bin")
    c = root.add_observable_by_spec(F_FILE_PATH, r"/tmp/b.bin")

    ordered = sorted([a, b, c])
    assert [o.value for o in ordered] == [r"/tmp/a.bin", r"/tmp/b.bin", r"/tmp/c.bin"]


@pytest.mark.unit
def test_file_observable_lt_sorts_by_file_path():
    """FileObservables should sort by their file_path (via the display_value
    property override), not by the sha256 hash that is their raw value."""
    root = create_root_analysis()

    # Create three files whose contents hash to different, unpredictable sha256s
    # but whose file_paths have a known alphabetical order.
    paths = ["zzz_last.bin", "aaa_first.bin", "mmm_middle.bin"]
    observables = []
    for name, contents in zip(paths, (b"third", b"first", b"second")):
        fp = root.create_file_path(name)
        with open(fp, "wb") as f:
            f.write(contents)
        observables.append(root.add_file_observable(fp))

    ordered = sorted(observables)
    assert [o.file_path for o in ordered] == [
        "aaa_first.bin",
        "mmm_middle.bin",
        "zzz_last.bin",
    ]


@pytest.mark.unit
def test_copy_directives_to_skips_fixed_directives(monkeypatch):
    """Fixed directives defined in config should not be copied between observables."""
    root = create_root_analysis()
    source = root.add_observable_by_spec(F_TEST, "source")
    target = root.add_observable_by_spec(F_TEST, "target")

    source.add_directive("extract_urls")
    source.add_directive("archive")
    source.add_directive("sandbox")

    monkeypatch.setattr(get_config(), "fixed_directives", ["archive"])

    source.copy_directives_to(target)

    assert target.has_directive("extract_urls")
    assert not target.has_directive("archive")
    assert target.has_directive("sandbox")


@pytest.mark.unit
def test_observable_lt_different_types_sort_by_type():
    """Cross-type comparison is unchanged — it still sorts by type first."""
    root = create_root_analysis()
    f = root.add_observable_by_spec(F_FILE_PATH, r"/tmp/foo.bin")
    u = root.add_observable_by_spec(F_URL, "http://example.com/")
    f.display_value = "zzz_label"  # would otherwise force f to sort last

    ordered = sorted([f, u])
    # F_FILE_PATH < F_URL alphabetically, so file comes first regardless
    assert ordered[0].type == F_FILE_PATH
    assert ordered[1].type == F_URL


class _WantedAnalysis(Analysis):
    pass


class _OtherAnalysis(Analysis):
    pass


@pytest.mark.unit
def test_get_and_load_analysis_by_type(tmp_path):
    root = RootAnalysis(storage_dir=str(tmp_path / "root"))
    root.initialize_storage()
    observable = root.add_observable_by_spec(F_TEST, "test")
    wanted = _WantedAnalysis()
    wanted.details = {"found": True}
    observable.add_analysis(wanted)
    observable.add_analysis(_OtherAnalysis())
    root.save()

    loaded = load_root(root.storage_dir).get_observable(observable.uuid)
    (analysis,) = loaded.get_and_load_analysis_by_type(_WantedAnalysis)
    assert analysis.details == {"found": True}


@pytest.mark.unit
def test_is_a_follows_the_type_hierarchy():
    root = RootAnalysis()
    email_from = root.add_observable_by_spec(F_EMAIL_FROM, "alice@company.com")

    assert email_from.is_a(F_EMAIL_FROM)
    # email_from extends email_address in etc/observable_types.yaml
    assert email_from.is_a(F_EMAIL_ADDRESS)
    assert email_from.is_a(F_USER, F_EMAIL_ADDRESS)
    assert not email_from.is_a(F_USER)
    assert not email_from.is_a()

    # a parent is not one of its subtypes
    email_address = root.add_observable_by_spec(F_EMAIL_ADDRESS, "bob@company.com")
    assert not email_address.is_a(F_EMAIL_FROM)
