import pytest

from surface_mapper.core.target import parse_target


def test_domain():
    t = parse_target("Example.com")
    assert t.kind == "domain"
    assert t.value == "example.com"


def test_ip():
    t = parse_target("1.2.3.4")
    assert t.kind == "ip"


def test_invalid():
    with pytest.raises(ValueError):
        parse_target("not a domain!")


def test_cidr_rejected():
    with pytest.raises(ValueError):
        parse_target("10.0.0.0/24")
