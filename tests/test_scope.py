from surface_mapper.core.models import Target
from surface_mapper.core.scope import Scope


def test_allows_domain_suffix():
    s = Scope(domains=["example.com"])
    assert s.allows(Target(raw="example.com", kind="domain", value="example.com"))
    assert s.allows(Target(raw="sub.example.com", kind="domain", value="sub.example.com"))
    assert not s.allows(Target(raw="other.com", kind="domain", value="other.com"))


def test_allows_ip():
    s = Scope(ips=["1.2.3.4"])
    assert s.allows(Target(raw="1.2.3.4", kind="ip", value="1.2.3.4"))
    assert not s.allows(Target(raw="5.6.7.8", kind="ip", value="5.6.7.8"))
