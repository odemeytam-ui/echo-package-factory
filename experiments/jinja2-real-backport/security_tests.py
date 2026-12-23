"""Security checks for the three Jinja2 CVEs, in addition to upstream's own regression tests.

The payloads are harmless: they only try to read an internal attribute or divide by zero.
Each blocked case must raise; the last group checks that normal use still works.
"""
import pytest

from markupsafe import Markup

from jinja2 import DictLoader
from jinja2 import Environment
from jinja2 import UndefinedError
from jinja2.exceptions import SecurityError
from jinja2.sandbox import ImmutableSandboxedEnvironment
from jinja2.sandbox import SandboxedEnvironment

UNSAFE = "{0.__class__.__mro__}"
UNSAFE_MAP = "{x.__class__.__mro__}"


def call_filter(function, *args):
    return function(*args)


@pytest.fixture(params=[SandboxedEnvironment, ImmutableSandboxedEnvironment])
def sandbox(request):
    env = request.param()
    env.filters["call"] = call_filter
    return env


def assert_blocked(env, source, **context):
    with pytest.raises(SecurityError):
        env.from_string(source).render(**context)


# CVE-2024-56201: template name executed as code
@pytest.mark.parametrize("name", ["{bad}", "{1/0}", "a{1/0}b", "{{1/0}}", "{(1/0)!r}"])
@pytest.mark.parametrize("is_async", [False, True])
def test_cve_2024_56201_name_is_not_executed(name, is_async):
    source = "{% from 'macro' import m %}{{ m() }}"
    env = Environment(loader=DictLoader({name: source, "macro": ""}), enable_async=is_async)
    with pytest.raises(UndefinedError) as error:
        env.get_template(name).render()
    assert name in str(error.value)  # shown literally, not evaluated


# CVE-2024-56326: str.format called indirectly
@pytest.mark.parametrize("source", [
    "{{ s.format | call(1) }}",
    "{{ s['format'] | call(1) }}",
    "{{ m.format_map | call({'x': 1}) }}",
    "{{ (s | safe).format | call(1) }}",
    "{% set ns = namespace(f=s.format) %}{{ ns.f | call(1) }}",
    "{{ ([s] | map(attribute='format') | first) | call(1) }}",
])
def test_cve_2024_56326_indirect_format_is_sandboxed(sandbox, source):
    assert_blocked(sandbox, source, s=UNSAFE, m=UNSAFE_MAP)


# CVE-2025-27516: str.format reached through the |attr filter
@pytest.mark.parametrize("source", [
    "{{ (s | attr('format'))(1) }}",
    "{{ (m | attr('format_map'))({'x': 1}) }}",
    "{{ s | attr('format') | call(1) }}",
    "{{ (s | safe | attr('format'))(1) }}",
    "{{ ([s] | map('attr', 'format') | first) | call(1) }}",
])
def test_cve_2025_27516_attr_filter_is_sandboxed(sandbox, source):
    assert_blocked(sandbox, source, s=UNSAFE, m=UNSAFE_MAP)


# Normal use must keep working
@pytest.mark.parametrize("source, expected", [
    ("{{ 'a{0}b{y}'.format(1, y=2) }}", "a1b2"),
    ("{{ 'a{0}'.format | call(1) }}", "a1"),
    ("{{ ('a{0}' | attr('format'))(1) }}", "a1"),
    ("{{ 'a{x}'.format_map({'x': 1}) }}", "a1"),
    ("{{ ('a{0}' | safe).format('<b>') }}", "a&lt;b&gt;"),
    ("{{ 'ab' | attr('upper') is callable }}", "True"),
    ("{{ {'k': 1} | attr('k') is defined }}", "False"),
    ("{{ 'ab' | attr('missing') is defined }}", "False"),
])
def test_normal_use_still_works(sandbox, source, expected):
    assert sandbox.from_string(source).render() == expected


def test_markup_type_is_kept(sandbox):
    result = sandbox.getattr(Markup("a{0}"), "format")("<b>")
    assert result == "a&lt;b&gt;" and isinstance(result, Markup)