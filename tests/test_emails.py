from surface_mapper.modules.emails import permutations


def test_permutations_contains_common():
    perms = permutations("John", "Doe", "example.com")
    assert "john.doe@example.com" in perms
    assert "jdoe@example.com" in perms
    assert len(perms) >= 5


def test_empty():
    assert permutations("", "Doe", "example.com") == []
