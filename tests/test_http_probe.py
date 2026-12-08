from surface_mapper.modules.http_probe import _fingerprint, _title


def test_fingerprint_nginx():
    techs = _fingerprint({"Server": "nginx/1.18"}, "")
    assert "nginx" in [t.lower() for t in techs] or "Nginx" in techs or "nginx" in techs


def test_title():
    assert _title("<html><title>  Hello World  </title></html>") == "Hello World"
