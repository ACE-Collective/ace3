import shutil
import subprocess

import pytest

from saq.util.ui import hexdump, hexdump_line_html, hexdump_lines


def _real_hexdump(content: bytes) -> str:
    return subprocess.run(["hexdump", "-C"], input=content, capture_output=True, check=True).stdout.decode()


@pytest.mark.unit
@pytest.mark.skipif(shutil.which("hexdump") is None, reason="needs hexdump to compare with")
@pytest.mark.parametrize("content", [
    b"",
    # a squeezed run of lines, then a short last line
    b"\xff" * 48 + b"tail",
    # every byte value, and lines that repeat but not one after the other
    bytes(range(256)) * 3,
])
def test_hexdump_is_hexdump_c(content):
    assert hexdump(content) == _real_hexdump(content)


@pytest.mark.unit
@pytest.mark.skipif(shutil.which("hexdump") is None, reason="needs hexdump to compare with")
@pytest.mark.parametrize("start", [5, 32])
def test_hexdump_of_a_range_counts_offsets_from_the_start_of_the_file(tmp_path, start):
    """hexdump(data[start:], start) is `hexdump -C -s start`, a squeezed run included."""
    content = b"head" + b"\xff" * 64 + b"tail"
    path = tmp_path / "sample.bin"
    path.write_bytes(content)
    expected = subprocess.run(["hexdump", "-C", "-s", str(start), str(path)], capture_output=True, check=True).stdout.decode()
    assert hexdump(content[start:], start) == expected


@pytest.mark.unit
def test_hexdump_lines_takes_chunks():
    assert list(hexdump_lines(iter([b"0123456789abcdef", b"0123456789abcdef", b"!"]))) == [
        "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66  |0123456789abcdef|\n",
        "*\n",
        "00000020  21                                                |!|\n",
        "00000021\n",
    ]


@pytest.mark.unit
@pytest.mark.parametrize("chunk", [b"Hello, world!\n"])
def test_hexdump_line_html_unmarked_is_the_plain_line(chunk):
    assert hexdump_line_html(32, chunk, range(0)) == hexdump(b"\x00" * 32 + chunk).splitlines()[2]


@pytest.mark.unit
def test_hexdump_line_html_marks_a_range():
    line = hexdump_line_html(16, b"ab<cdefghijklmno", range(18, 26))
    assert line == ("00000010  61 62 <mark>3c 63 64 65 66 67  68 69</mark> 6a 6b 6c 6d 6e 6f  "
                    "|ab<mark>&lt;cdefghi</mark>jklmno|")
