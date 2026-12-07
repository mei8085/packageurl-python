# -*- coding: utf-8 -*-
#
# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

# Visit https://github.com/package-url/packageurl-python for support and
# download.

"""
Parsing tests for coordinates whose namespace, name or version contains a colon.

An asset ledger receives the same component coordinate from three entries:

* raw purl strings from vendor SBOMs, where a colon such as ``Vendor:Product``
  appears either literally or percent-encoded as ``%3A``/``%3a``;
* coordinates assembled from scanner fields (namespace, name, version);
* strings exported by the ledger and sent back by other systems.

All expectations below come from the purl specification
(``spec/purl-standard.md``, sections 5.2 and 5.5):

* the only structural colon is the first ``:`` between ``scheme`` and ``type``;
* inside a namespace, name or version a colon is an ordinary character and
  must not be percent-encoded (section 5.3);
* ``/`` separates namespace segments and the name; leading/trailing slashes
  are not significant and empty segments are discarded;
* each segment is percent-decoded when the fields are read.

The repository's existing colon tests (``test_colons_in_name_...`` and
``test_colons_in_namespace_...`` in ``tests/test_packageurl.py``) pass, but
none of their inputs contains a literal ``://`` in the path, so they do not
show that this parsing is compliant. Tests whose docstring contains
"Current parser: this test fails" are expected to fail until the parser is
fixed; they are deliberately not marked ``xfail`` because a failure is the
compliance signal.

Ledger impact of the current parser
-----------------------------------

``PackageURL.from_string`` hands the purl remainder to ``urllib.urlsplit``.
A literal ``://`` inside the path is therefore read as a URL scheme and
authority instead of as purl path segments, and the parser puts the colon
back in the wrong place. Records already built by the current parser are
affected as follows:

* ``pkg:generic/Vendor://Product/Name@1.0`` is stored as namespace
  ``Vendor:Product:``. The same material spelled
  ``pkg:generic/Vendor%3A//Product/Name@1.0`` or built from scanner fields
  ``namespace="Vendor:/Product"`` is stored as namespace ``Vendor:/Product``,
  so one material splits into two ledger records. A correctly parsed
  ``pkg:generic/Vendor://Product/Name@1.0`` keeps name ``Name`` and version
  ``1.0`` but changes namespace ``Vendor:Product:`` to ``Vendor:/Product``.
* ``pkg:generic/a://b@1.0`` is stored as namespace ``None``, name ``a:b``,
  version ``1.0:``. Its specification fields are namespace ``a:``, name
  ``b``, version ``1.0``: all three fields change.
* ``pkg:generic/http://example.com/x@1.0`` is stored as namespace
  ``http:example.com:``; after a spec-correct parse its namespace becomes
  ``http:/example.com`` (name and version are unchanged).
* genuinely distinct coordinates such as ``pkg:generic/Vendor:Product:/Name@1.0``
  (namespace ``Vendor:Product:``) or ``pkg:generic/a:b@1.0:`` (name ``a:b``,
  version ``1.0:``) are merged into the records above, so the two materials
  cannot be told apart when vulnerability data is attached.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import unquote

import pytest

from packageurl import PackageURL
from packageurl import ValidationSeverity


@dataclass(frozen=True)
class Coordinate:
    """The namespace, name and version a ledger keys an asset on."""

    namespace: str | None
    name: str
    version: str | None


@dataclass(frozen=True)
class Material:
    """One coordinate and the spellings that name it."""

    label: str
    coordinate: Coordinate
    spellings: tuple[str, ...]


@dataclass(frozen=True)
class DistinctPair:
    """Two spellings that the specification treats as different materials."""

    label: str
    first_spelling: str
    first_coordinate: Coordinate
    second_spelling: str
    second_coordinate: Coordinate


def fields_per_purl_specification(purl: str) -> Coordinate:
    """Return namespace, name and version exactly as the purl specification defines them.

    This reference parser is derived only from ``spec/purl-standard.md``:

    * section 5.5 "scheme": the ``pkg`` scheme is followed by one unencoded
      colon; parsers ignore any slashes right after it;
    * section 5.2: ``/`` separates ``type``, namespace segments and ``name``;
    * section 5.5 "namespace"/"name": leading and trailing slashes are not
      significant, empty segments are discarded rather than treated as
      segments, and a colon is an ordinary character of a segment
      (section 5.3 forbids percent-encoding it);
    * section 5.5: segments are percent-encoded strings; read the fields by
      percent-decoding them before forming the namespace and name.

    It intentionally does not use URL-authority parsing: a purl has no
    authority, so a literal ``://`` in the path is just a colon character
    followed by an empty segment, which is discarded.
    """
    scheme, separator, remainder = purl.partition(":")
    if not separator or scheme != "pkg":
        raise AssertionError(f"Not a purl with the pkg scheme: {purl!r}")

    # Section 5.5 "scheme": remove any slashes between "pkg:" and the type.
    remainder = remainder.lstrip("/")

    purl_type, separator, path = remainder.partition("/")
    if not separator or not purl_type:
        raise AssertionError(f"purl without a type component: {purl!r}")

    # Only the path part matters: qualifiers and subpath are not under test
    # here and cannot change how the namespace/name/version are split.
    path = path.split("#", 1)[0]
    path = path.split("?", 1)[0]

    remainder, separator, version = path.rpartition("@")
    if not separator:
        remainder, version = version, None

    raw_segments = [segment for segment in remainder.split("/") if segment]
    if not raw_segments:
        raise AssertionError(f"purl without a name component: {purl!r}")

    segments = [unquote(segment) for segment in raw_segments]
    name = segments[-1]
    namespace = "/".join(segments[:-1]) or None
    version = unquote(version) if version else None
    return Coordinate(namespace=namespace, name=name, version=version)


def fields_per_current_parser(purl: str) -> Coordinate:
    """Return the fields the ledger currently builds for ``purl``."""
    parsed = PackageURL.from_string(purl)
    return Coordinate(namespace=parsed.namespace, name=parsed.name, version=parsed.version)


def fields_per_field_entry(coordinate: Coordinate) -> Coordinate:
    """Return the fields built from scanner fields for ``coordinate``."""
    parsed = PackageURL(
        type="generic",
        namespace=coordinate.namespace,
        name=coordinate.name,
        version=coordinate.version,
    )
    return Coordinate(namespace=parsed.namespace, name=parsed.name, version=parsed.version)


# Materials for which the current parser is already spec-compliant. Each group
# is one material; raw and percent-encoded spellings must collapse onto the
# same three fields, as must the scanner field entry.
COLON_MATERIALS = (
    Material(
        label="colon-inside-namespace-segment",
        coordinate=Coordinate("Vendor:Product", "Name", "1.0"),
        spellings=(
            "pkg:generic/Vendor:Product/Name@1.0",
            "pkg:generic/Vendor%3AProduct/Name@1.0",
            "pkg:generic/Vendor%3aProduct/Name@1.0",
            "pkg:generic//Vendor:Product//Name@1.0",
            "pkg:generic/Vendor:Product//Name@1.0",
            "pkg:generic/Vendor:Product///Name@1.0",
        ),
    ),
    Material(
        label="colons-inside-several-namespace-and-leaf-segments",
        coordinate=Coordinate("Vendor:Product/Sub:Team", "Name:Sub", "1.0:beta"),
        spellings=(
            "pkg:generic/Vendor:Product/Sub:Team/Name:Sub@1.0:beta",
            "pkg:generic/Vendor%3AProduct/Sub%3ATeam/Name%3ASub@1.0%3Abeta",
            "pkg:generic/Vendor:Product/Sub%3ATeam/Name%3ASub@1.0:beta",
            "pkg:generic/Vendor%3AProduct/Sub:Team/Name%3ASub@1.0%3Abeta",
        ),
    ),
    Material(
        label="colon-at-end-of-namespace-segment",
        coordinate=Coordinate("Vendor:/Product", "Name", "1.0"),
        spellings=(
            "pkg:generic/Vendor:/Product/Name@1.0",
            "pkg:generic/Vendor%3A/Product/Name@1.0",
        ),
    ),
    Material(
        label="colon-at-end-of-last-namespace-segment",
        coordinate=Coordinate("Name:", "Sub", "1.0"),
        spellings=(
            "pkg:generic/Name:/Sub@1.0",
            "pkg:generic/Name%3A/Sub@1.0",
        ),
    ),
    Material(
        label="namespace-of-two-colons",
        coordinate=Coordinate("::", "x", "1.0"),
        spellings=(
            "pkg:generic/::/x@1.0",
            "pkg:generic/%3A%3A/x@1.0",
        ),
    ),
    Material(
        label="namespace-of-one-colon",
        coordinate=Coordinate(":", "x", "1.0"),
        spellings=(
            "pkg:generic/:/x@1.0",
            "pkg:generic/%3A/x@1.0",
        ),
    ),
    Material(
        label="colon-inside-middle-namespace-segment",
        coordinate=Coordinate("a:/b", "N", "1.0"),
        spellings=(
            "pkg:generic/a:/b/N@1.0",
            "pkg:generic/a%3A/b/N@1.0",
        ),
    ),
    Material(
        label="colon-at-end-of-namespace-before-name",
        coordinate=Coordinate("a:", "b", "1.0"),
        spellings=(
            "pkg:generic/a:/b@1.0",
            "pkg:generic/a%3A/b@1.0",
        ),
    ),
    Material(
        label="colon-inside-name",
        coordinate=Coordinate(None, "a:b", "1.0"),
        spellings=(
            "pkg:generic/a:b@1.0",
            "pkg:generic/a%3Ab@1.0",
        ),
    ),
    Material(
        label="colon-inside-name-and-version",
        coordinate=Coordinate(None, "a:b", "1.0:"),
        spellings=(
            "pkg:generic/a:b@1.0:",
            "pkg:generic/a%3Ab@1.0%3A",
            "pkg:generic/a:b@1.0%3A",
        ),
    ),
    Material(
        label="leading-colon-in-name",
        coordinate=Coordinate(None, ":Name", "1.0"),
        spellings=(
            "pkg:generic/:Name@1.0",
            "pkg:generic/%3AName@1.0",
        ),
    ),
    Material(
        label="trailing-colon-in-name",
        coordinate=Coordinate(None, "Name:", "1.0"),
        spellings=(
            "pkg:generic/Name:@1.0",
            "pkg:generic/Name%3A@1.0",
        ),
    ),
    Material(
        label="colon-inside-version",
        coordinate=Coordinate(None, "x", "1:0"),
        spellings=(
            "pkg:generic/x@1:0",
            "pkg:generic/x@1%3A0",
        ),
    ),
    Material(
        label="namespace-colon-without-version",
        coordinate=Coordinate("Vendor:Product", "Name", None),
        spellings=(
            "pkg:generic/Vendor:Product/Name",
            "pkg:generic/Vendor%3AProduct/Name",
        ),
    ),
    Material(
        label="namespace-ending-with-colon",
        coordinate=Coordinate("Vendor:Product:", "Name", "1.0"),
        spellings=(
            "pkg:generic/Vendor:Product:/Name@1.0",
            "pkg:generic/Vendor%3AProduct%3A/Name@1.0",
        ),
    ),
    Material(
        label="host-looking-namespace",
        coordinate=Coordinate("http:example.com:", "x", "1.0"),
        spellings=(
            "pkg:generic/http:example.com:/x@1.0",
            "pkg:generic/http%3Aexample.com%3A/x@1.0",
        ),
    ),
    Material(
        label="colons-in-namespace-version-qualifiers-and-subpath",
        coordinate=Coordinate("Vendor:Product", "Name", "1.0:beta"),
        spellings=(
            "pkg:generic/Vendor:Product/Name@1.0:beta"
            "?checksum=sha256%3Aabcd&repository_url=https://vendor.example#Sub:Docs",
            "pkg:generic/Vendor%3AProduct/Name@1.0%3Abeta"
            "?checksum=sha256:abcd&repository_url=https%3A//vendor.example#Sub%3ADocs",
        ),
    ),
)


# Materials whose path contains a literal "://". These are the spellings that
# make the current parser split one material in two; see the module docstring.
AUTHORITY_LIKE_MATERIALS = (
    Material(
        label="colon-segment-then-empty-segment",
        coordinate=Coordinate("Vendor:/Product", "Name", "1.0"),
        spellings=(
            "pkg:generic/Vendor://Product/Name@1.0",
            "pkg:generic/Vendor%3A//Product/Name@1.0",
            "pkg:generic/Vendor%3a//Product/Name@1.0",
        ),
    ),
    Material(
        label="colon-segment-then-empty-segment-before-name",
        coordinate=Coordinate("a:/b", "N", "1.0"),
        spellings=(
            "pkg:generic/a://b/N@1.0",
            "pkg:generic/a%3A//b/N@1.0",
        ),
    ),
    Material(
        label="colon-before-empty-segment-at-name",
        coordinate=Coordinate("a:", "b", "1.0"),
        spellings=(
            "pkg:generic/a://b@1.0",
            "pkg:generic/a%3A//b@1.0",
        ),
    ),
    Material(
        label="colon-before-empty-segment-at-name-with-colon-leaf",
        coordinate=Coordinate("Name:", "Sub", "1.0"),
        spellings=(
            "pkg:generic/Name://Sub@1.0",
            "pkg:generic/Name%3A//Sub@1.0",
        ),
    ),
    Material(
        label="http-looking-scheme-and-host",
        coordinate=Coordinate("http:/example.com", "x", "1.0"),
        spellings=(
            "pkg:generic/http://example.com/x@1.0",
            "pkg:generic/http%3A//example.com/x@1.0",
            "pkg:generic/http%3A/example.com/x@1.0",
        ),
    ),
    Material(
        label="http-looking-scheme-then-name",
        coordinate=Coordinate("http:", "x", "1.0"),
        spellings=(
            "pkg:generic/http://x@1.0",
            "pkg:generic/http%3A//x@1.0",
        ),
    ),
)


# The specification keeps these pairs apart; the current parser folds each
# pair into one and the same (namespace, name, version).
DISTINCT_SPEC_COORDINATES = (
    DistinctPair(
        label="namespace-with-empty-segment-versus-namespace-ending-in-colon",
        first_spelling="pkg:generic/Vendor://Product/Name@1.0",
        first_coordinate=Coordinate("Vendor:/Product", "Name", "1.0"),
        second_spelling="pkg:generic/Vendor:Product:/Name@1.0",
        second_coordinate=Coordinate("Vendor:Product:", "Name", "1.0"),
    ),
    DistinctPair(
        label="namespace-colon-versus-name-colon",
        first_spelling="pkg:generic/a://b@1.0",
        first_coordinate=Coordinate("a:", "b", "1.0"),
        second_spelling="pkg:generic/a:b@1.0:",
        second_coordinate=Coordinate(None, "a:b", "1.0:"),
    ),
    DistinctPair(
        label="namespace-colon-versus-name-colon-with-colon-name",
        first_spelling="pkg:generic/Name://Sub@1.0",
        first_coordinate=Coordinate("Name:", "Sub", "1.0"),
        second_spelling="pkg:generic/Name:Sub@1.0:",
        second_coordinate=Coordinate(None, "Name:Sub", "1.0:"),
    ),
    DistinctPair(
        label="host-looking-namespace-versus-empty-segment-namespace",
        first_spelling="pkg:generic/http://example.com/x@1.0",
        first_coordinate=Coordinate("http:/example.com", "x", "1.0"),
        second_spelling="pkg:generic/http:example.com:/x@1.0",
        second_coordinate=Coordinate("http:example.com:", "x", "1.0"),
    ),
    DistinctPair(
        label="colon-segment-versus-namespace-ending-in-colon",
        first_spelling="pkg:generic/a://b/N@1.0",
        first_coordinate=Coordinate("a:/b", "N", "1.0"),
        second_spelling="pkg:generic/a:b:/N@1.0",
        second_coordinate=Coordinate("a:b:", "N", "1.0"),
    ),
)


SPEC_PERMITTED_SPELLINGS = tuple(
    (material.label, spelling)
    for material in COLON_MATERIALS + AUTHORITY_LIKE_MATERIALS
    for spelling in material.spellings
)


@pytest.mark.parametrize("material", COLON_MATERIALS, ids=lambda material: material.label)
def test_same_material_has_one_coordinate_from_every_entry(material: Material) -> None:
    """Raw, percent-encoded and field-built spellings agree on all three fields.

    Requirement 1: a colon is an ordinary in-segment character, namespace
    segments are split on "/" and empty segments are discarded, so the SBOM
    spelling, its percent-encoded spelling, the ledger export and the scanner
    field entry must produce the same namespace, name and version.
    """
    expected = material.coordinate
    for spelling in material.spellings:
        assert fields_per_purl_specification(spelling) == expected, spelling
        assert fields_per_current_parser(spelling) == expected, spelling
    assert fields_per_field_entry(expected) == expected


@pytest.mark.parametrize("material", AUTHORITY_LIKE_MATERIALS, ids=lambda material: material.label)
def test_same_material_has_one_coordinate_when_path_contains_literal_double_slash(
    material: Material,
) -> None:
    """Requirement 1 for spellings whose path holds a literal "://".

    Current parser: these tests fail. ``Vendor://Product/Name@1.0`` and
    ``Vendor%3A//Product/Name@1.0`` are one material, but the first is stored
    with namespace ``Vendor:Product:`` and the second with ``Vendor:/Product``;
    the field entry agrees with the second. The ledger therefore splits this
    material into two records, one of them also holding the spec-distinct
    coordinate ``Vendor:Product:/Name@1.0``. ``a://b@1.0`` is stored as
    namespace ``None`` / name ``a:b`` / version ``1.0:`` instead of namespace
    ``a:`` / name ``b`` / version ``1.0``, changing all three fields.
    """
    expected = material.coordinate
    for spelling in material.spellings:
        assert fields_per_purl_specification(spelling) == expected, spelling
    for spelling in material.spellings:
        current = fields_per_current_parser(spelling)
        assert current == expected, (
            f"{spelling}: current parser stores {current}; "
            f"the purl specification requires {expected}"
        )


@pytest.mark.parametrize("pair", DISTINCT_SPEC_COORDINATES, ids=lambda pair: pair.label)
def test_spec_distinct_materials_do_not_share_one_coordinate(pair: DistinctPair) -> None:
    """Requirement 2: coordinates of different materials must stay separate.

    Current parser: these tests fail because each pair lands on one field set,
    so vulnerability data for one material is attached to the other. For
    example ``Vendor://Product/Name@1.0`` (namespace ``Vendor:/Product``) and
    ``Vendor:Product:/Name@1.0`` (namespace ``Vendor:Product:``) both become
    namespace ``Vendor:Product:``; ``a://b@1.0`` and ``a:b@1.0:`` both become
    name ``a:b`` / version ``1.0:`` with no namespace.
    """
    assert fields_per_purl_specification(pair.first_spelling) == pair.first_coordinate
    assert fields_per_purl_specification(pair.second_spelling) == pair.second_coordinate
    assert pair.first_coordinate != pair.second_coordinate
    assert fields_per_current_parser(pair.first_spelling) != fields_per_current_parser(
        pair.second_spelling
    ), (
        f"{pair.first_spelling} and {pair.second_spelling} are different materials "
        f"({pair.first_coordinate} vs {pair.second_coordinate}) but the current "
        "parser stores both as "
        f"{fields_per_current_parser(pair.first_spelling)}"
    )


@pytest.mark.parametrize(
    "label,spelling",
    SPEC_PERMITTED_SPELLINGS,
    ids=[case[0] for case in SPEC_PERMITTED_SPELLINGS],
)
def test_spec_permitted_spelling_is_accepted_on_every_entry(label: str, spelling: str) -> None:
    """Requirement 2: a spelling the specification allows is never rejected.

    The same string must be accepted by the SBOM string entry (with and
    without normalization), by validation, by the scanner field entry built
    from its parsed fields, and by re-reading the ledger export.
    """
    expected = fields_per_purl_specification(spelling)

    # SBOM string entry and the non-normalizing parser.
    parsed = PackageURL.from_string(spelling)
    PackageURL.from_string(spelling, normalize_purl=False)

    # Validation must not reject it as malformed.
    messages = PackageURL.validate_string(spelling)
    errors = [message for message in messages if message.severity == ValidationSeverity.ERROR]
    assert not errors, errors

    # Scanner field entry built from the parsed fields.
    assert fields_per_field_entry(expected) == expected

    # Ledger export read back by another system.
    reread = fields_per_current_parser(parsed.to_string())
    assert reread == fields_per_current_parser(spelling)


@pytest.mark.parametrize(
    "material",
    COLON_MATERIALS + AUTHORITY_LIKE_MATERIALS,
    ids=lambda material: material.label,
)
def test_exported_string_rereads_to_the_same_record(material: Material) -> None:
    """Requirement 4: an export roundtrip does not change the record fields.

    A record built from the specification fields exports a canonical string;
    reading that string back must return the same namespace, name and version,
    both when colons stay literal and when they are percent-encoded.
    """
    expected = material.coordinate
    for encode in (True, False):
        record = PackageURL(
            type="generic",
            namespace=expected.namespace,
            name=expected.name,
            version=expected.version,
        )
        reread = fields_per_current_parser(record.to_string(encode=encode))
        assert reread == expected, (encode, record.to_string(encode=encode), reread)


@pytest.mark.parametrize("encode", [True, False], ids=["percent-encoded", "plain"])
def test_record_with_colon_and_slash_in_name_survives_export(encode: bool) -> None:
    """Requirement 4 for a name that contains both a colon and an encoded slash.

    The specification allows any Unicode character in a name once it is
    percent-decoded (section 5.5 "name"), so ``pkg:generic/Name%3A%2FSub@1.0``
    is the record ``namespace=None``, ``name="Name:/Sub"``, ``version="1.0"``.
    Current parser: this test fails. The export leaves the "/" unencoded, and
    re-reading ``pkg:generic/Name:/Sub@1.0`` stores namespace ``Name:`` and
    name ``Sub``, so exporting and re-importing splits the record in two.
    """
    expected = Coordinate(None, "Name:/Sub", "1.0")
    source = "pkg:generic/Name%3A%2FSub@1.0"
    assert fields_per_purl_specification(source) == expected
    record = PackageURL.from_string(source)
    assert fields_per_current_parser(source) == expected

    exported = record.to_string(encode=encode)
    reread = fields_per_current_parser(exported)
    assert reread == expected, (
        f"exported {exported!r} was re-read as {reread}; "
        "the name must stay 'Name:/Sub' (the '/' must be percent-encoded)"
    )
