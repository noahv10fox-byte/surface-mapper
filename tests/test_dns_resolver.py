from surface_mapper.modules.dns_resolver import _decode_name, _encode_name


def test_encode_decode_roundtrip():
    for name in ["example.com", "a.b.c.d", "localhost"]:
        enc = _encode_name(name)
        dec, _ = _decode_name(enc, 0)
        assert dec == name, (name, dec)
