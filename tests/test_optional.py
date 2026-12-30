"""정규식의 없어도 되는 부분을 있어야 하는 것으로 바꾸는지."""

import pytest

from sigma_repair_agent.repair.optional import with_every_option


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ('/d"?e"?lete', '/d"e"lete'),
        (r"\/d\"?e\"?lete", r"\/d\"e\"lete"),
        ('/[dD]["^]?[eE]["^]?lete', '/[dD]["^][eE]["^]lete'),
        ('f"*il"*e', 'f"+il"+e'),
        ('f"{0,2}ile', 'f"{1,2}ile'),
        ('f(?:")?i(l"?)e', 'f(?:")i(l")e'),
        (r"(?i)sc\s+st.*op.?", r"(?i)sc\s+st.*op.?"),
        (r"a\?b[?*]c+", r"a\?b[?*]c+"),
        ('x"??y', 'x"y'),
        (r"[]\]]?z", r"[]\]]z"),
        ("(a|b", "(a|b"),
        ("[ab", "[ab"),
        ("ab\\", "ab\\"),
        ("", ""),
    ],
)
def test_optional_parts_become_required(pattern: str, expected: str) -> None:
    assert with_every_option(pattern) == expected
