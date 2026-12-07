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
Conformance tests for the Django ``for_package_url`` default and exact matches.

The inventory stores one column per purl component (type, namespace, name,
version, qualifiers, subpath) and can hold several versions of the same
component. Two matching conventions are exercised here:

- The default match is the coarse alerting pass. It selects every inventory
  record whose ``type``, ``namespace`` and ``name`` are equal to the
  announcement. Version, qualifiers and subpath are not part of the selection:
  advisories usually omit a version and must still circle every version of the
  component, while a version, qualifier or subpath written in the announcement
  does not split the component into unrelated records.
- The exact match is the disposition pass. It selects only records whose
  components are field-by-field identical to the announcement, including an
  announcement without a version, which selects only records without a version.
  A disposition must never land on a record that differs in any component.

Both matches must treat two spellings as the same coordinate when the purl
normalization rules erase the difference (type and namespace casing, pypi name
case and underscores, qualifier key case and order, percent-encoding, dot and
empty subpath segments, and surrounding whitespace). Spelling that normalization
does not rewrite (for example maven name case, qualifier values and subpath case)
remains a distinct coordinate.

An announcement that cannot be parsed is not a match; its result must stay
distinguishable from the result of a well-formed announcement that simply has no
affected records in the inventory.

These tests execute real database queries against an in-memory SQLite database.
Django is optional for this repository, so the module is skipped when Django is
not installed.
"""

import pytest

django = pytest.importorskip("django")

from django.conf import settings  # noqa: E402

if not settings.configured:
    settings.configure(
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": ":memory:",
            }
        },
        INSTALLED_APPS=[],
        USE_TZ=False,
    )

django.setup()

from django.db import connection  # noqa: E402
from django.db import models  # noqa: E402
from django.db.models.query import EmptyQuerySet  # noqa: E402

from packageurl.contrib.django.models import PackageURLMixin  # noqa: E402


class InventoryItem(PackageURLMixin):
    """A concrete inventory record stored with one column per purl component."""

    id = models.BigAutoField(primary_key=True)

    class Meta:
        app_label = "packageurl_lookup_tests"


@pytest.fixture(scope="module", autouse=True)
def inventory_table():
    with connection.schema_editor() as editor:
        editor.create_model(InventoryItem)
    yield
    with connection.schema_editor() as editor:
        editor.delete_model(InventoryItem)


@pytest.fixture(autouse=True)
def clean_inventory(inventory_table):
    InventoryItem.objects.all().delete()


def store(purl_strings):
    """
    Store one inventory record per purl string and return the created objects.

    ``set_package_url`` is the documented way to fill the component columns, so
    the database holds the canonical component values for each coordinate.
    """
    items = []
    for purl_string in purl_strings:
        item = InventoryItem()
        item.set_package_url(purl_string)
        item.save()
        items.append(item)
    return items


def selected(queryset):
    """Evaluate the queryset against the database and return its canonical purls."""
    return sorted(item.package_url for item in queryset)


# One component registered with several versions, qualifiers and subpaths, plus
# records that share a name with another type, namespace or name.
BASE_INVENTORY = (
    "pkg:pypi/django@3.2",
    "pkg:pypi/django@4.2",
    "pkg:pypi/django@4.2?build=wheel",
    "pkg:pypi/django@4.2#docs",
    "pkg:pypi/django",
    "pkg:pypi/django?build=wheel",
    "pkg:pypi/django#docs",
    "pkg:pypi/company/django@4.2",
    "pkg:generic/django@4.2",
    "pkg:pypi/django-orm@4.2",
)

# Records of pkg:pypi/django with no namespace, at any version/qualifiers/subpath.
BASE_RECORDS = sorted(
    [
        "pkg:pypi/django@3.2",
        "pkg:pypi/django@4.2",
        "pkg:pypi/django@4.2?build=wheel",
        "pkg:pypi/django@4.2#docs",
        "pkg:pypi/django",
        "pkg:pypi/django?build=wheel",
        "pkg:pypi/django#docs",
    ]
)


@pytest.mark.parametrize(
    "announcement,expected",
    [
        pytest.param("pkg:pypi/django", BASE_RECORDS, id="type-name-only"),
        pytest.param("pkg:pypi/django@3.2", BASE_RECORDS, id="version-present"),
        pytest.param("pkg:pypi/django@4.2", BASE_RECORDS, id="other-version"),
        pytest.param("pkg:pypi/django@9.9", BASE_RECORDS, id="unknown-version"),
        pytest.param(
            "pkg:pypi/django@4.2?build=wheel",
            BASE_RECORDS,
            id="qualifiers-present",
        ),
        pytest.param("pkg:pypi/django@4.2#docs", BASE_RECORDS, id="subpath-present"),
        pytest.param("pkg:PyPI/Django@4.2", BASE_RECORDS, id="non-canonical-spelling"),
        pytest.param(
            "pkg:pypi/company/django@4.2",
            ["pkg:pypi/company/django@4.2"],
            id="other-namespace",
        ),
        pytest.param(
            "pkg:generic/django@4.2",
            ["pkg:generic/django@4.2"],
            id="other-type",
        ),
        pytest.param(
            "pkg:pypi/django-orm@4.2",
            ["pkg:pypi/django-orm@4.2"],
            id="other-name",
        ),
    ],
)
def test_default_match_selects_type_namespace_and_name(announcement, expected):
    """
    Default matching selects all records with the announced type/namespace/name.

    Version, qualifiers and subpath, whether omitted or written in the
    announcement, do not decide whether a record is selected. Records of another
    type, namespace or name are never selected.
    """
    store(BASE_INVENTORY)
    queryset = InventoryItem.objects.for_package_url(announcement)
    assert selected(queryset) == sorted(expected)


@pytest.mark.parametrize(
    "announcement,expected",
    [
        pytest.param("pkg:pypi/django", ["pkg:pypi/django"], id="no-version"),
        pytest.param("pkg:pypi/django@3.2", ["pkg:pypi/django@3.2"], id="version"),
        pytest.param("pkg:pypi/django@4.2", ["pkg:pypi/django@4.2"], id="version-no-extras"),
        pytest.param(
            "pkg:pypi/django?build=wheel",
            ["pkg:pypi/django?build=wheel"],
            id="qualifiers-only",
        ),
        pytest.param("pkg:pypi/django#docs", ["pkg:pypi/django#docs"], id="subpath-only"),
        pytest.param(
            "pkg:pypi/django@4.2?build=wheel",
            ["pkg:pypi/django@4.2?build=wheel"],
            id="version-and-qualifiers",
        ),
        pytest.param(
            "pkg:pypi/django@4.2#docs",
            ["pkg:pypi/django@4.2#docs"],
            id="version-and-subpath",
        ),
        pytest.param(
            "pkg:pypi/company/django@4.2",
            ["pkg:pypi/company/django@4.2"],
            id="namespace",
        ),
        pytest.param("pkg:generic/django@4.2", ["pkg:generic/django@4.2"], id="type"),
        pytest.param("pkg:pypi/django-orm@4.2", ["pkg:pypi/django-orm@4.2"], id="name"),
    ],
)
def test_exact_match_selects_only_identical_components(announcement, expected):
    """
    Exact matching selects records that are field-by-field identical.

    In particular an announcement without a version selects only the record
    without a version: records that carry a version, qualifiers or a subpath are
    not selected. A record that differs in type, namespace or name is never
    selected, even when the version and extras are identical.
    """
    store(BASE_INVENTORY)
    queryset = InventoryItem.objects.for_package_url(announcement, exact_match=True)
    assert selected(queryset) == sorted(expected)


@pytest.mark.parametrize(
    "stored_purl,equivalent_purl",
    [
        pytest.param(
            "pkg:pypi/django-rest-framework@4.2",
            "pkg:PyPI/Django_Rest_Framework@4.2",
            id="type-and-pypi-name",
        ),
        pytest.param(
            "pkg:pypi/company/django@4.2",
            "pkg:PyPI/Company/Django@4.2",
            id="type-namespace-and-name",
        ),
        pytest.param(
            "pkg:pypi/django-rest-framework@4.2",
            "pkg:pypi/django%2Drest%2Dframework@4.2",
            id="percent-encoded-name",
        ),
        pytest.param(
            "pkg:pypi/django@4.2?build=wheel&x=1",
            "pkg:pypi/django@4.2?X=1&Build=wheel",
            id="qualifier-key-case-and-order",
        ),
        pytest.param(
            "pkg:pypi/django@4.2?zz=A",
            "pkg:pypi/django@4.2?zz=%41",
            id="percent-encoded-qualifier-value",
        ),
        pytest.param(
            "pkg:pypi/django@4.2#docs",
            "pkg:pypi/django@4.2#./docs/",
            id="subpath-dot-segments",
        ),
        pytest.param(
            "pkg:pypi/django@4.2#a/b",
            "pkg:pypi/django@4.2#a//b/",
            id="subpath-empty-segments",
        ),
        pytest.param(
            "pkg:pypi/django@4.2",
            "pkg://pypi/django@4.2",
            id="scheme-slashes",
        ),
        pytest.param(
            "pkg:pypi/django@4.2",
            "pkg:pypi/django@ 4.2 ",
            id="version-whitespace",
        ),
        pytest.param(
            "pkg:pypi/company/django@4.2",
            "pkg:pypi//company//django@4.2",
            id="namespace-empty-segments",
        ),
    ],
)
@pytest.mark.parametrize("exact", [False, True], ids=["default", "exact"])
def test_normalized_spellings_are_the_same_coordinate(stored_purl, equivalent_purl, exact):
    """
    Both matches select the same record for equivalent canonical spellings.

    The stored record is canonical; the announcement uses a spelling that the
    purl normalization rules rewrite into the same components. Default and exact
    matching must return the same result as when the canonical spelling is used.
    """
    items = store([stored_purl])
    canonical = items[0].package_url

    canonical_result = selected(
        InventoryItem.objects.for_package_url(stored_purl, exact_match=exact)
    )
    equivalent_result = selected(
        InventoryItem.objects.for_package_url(equivalent_purl, exact_match=exact)
    )

    assert canonical_result == [canonical]
    assert equivalent_result == canonical_result


@pytest.mark.parametrize(
    "stored_purl,distinct_purl",
    [
        pytest.param(
            "pkg:maven/org.apache/django@4.2",
            "pkg:maven/org.apache/Django@4.2",
            id="maven-name-case",
        ),
        pytest.param(
            "pkg:maven/org.apache/django@4.2",
            "pkg:maven/Org.Apache/django@4.2",
            id="maven-namespace-case",
        ),
        pytest.param(
            "pkg:pypi/django@4.2",
            "pkg:generic/django@4.2",
            id="different-type",
        ),
        pytest.param(
            "pkg:pypi/django@4.2",
            "pkg:pypi/django-orm@4.2",
            id="different-name",
        ),
    ],
)
def test_base_coordinates_not_rewritten_are_distinct(stored_purl, distinct_purl):
    """
    Type, namespace and name spellings that normalization preserves stay distinct.

    Maven names and namespaces keep their case, so neither match may fold them
    together. A different type or name is a different component for both matches.
    """
    store([stored_purl])
    for exact in (False, True):
        queryset = InventoryItem.objects.for_package_url(distinct_purl, exact_match=exact)
        assert selected(queryset) == []


@pytest.mark.parametrize(
    "stored_purl,distinct_purl",
    [
        pytest.param(
            "pkg:pypi/django@4.2?zz=a",
            "pkg:pypi/django@4.2?zz=A",
            id="qualifier-value-case",
        ),
        pytest.param(
            "pkg:pypi/django@4.2#docs",
            "pkg:pypi/django@4.2#Docs",
            id="subpath-case",
        ),
        pytest.param(
            "pkg:pypi/django@4.2-rc1",
            "pkg:pypi/django@4.2-RC1",
            id="version-case",
        ),
    ],
)
def test_exact_match_keeps_values_normalization_does_not_rewrite(stored_purl, distinct_purl):
    """
    Exact matching does not merge components whose values normalization keeps.

    Qualifier values, subpaths and versions are opaque for these types. A record
    that differs only in the case of such a value is a different coordinate and
    must not receive a disposition recorded against the announced coordinate.
    """
    store([stored_purl])
    queryset = InventoryItem.objects.for_package_url(distinct_purl, exact_match=True)
    assert selected(queryset) == []


INVALID_PURLS = [
    pytest.param("", id="empty"),
    pytest.param("pkg:", id="missing-type"),
    pytest.param("pkg:nothing/", id="missing-name"),
    pytest.param("pkg:pypi/", id="missing-name-pypi"),
    pytest.param("pkg:123/name", id="type-starts-with-digit"),
    pytest.param("not-a-purl", id="not-a-purl"),
]


@pytest.mark.parametrize("exact", [False, True], ids=["default", "exact"])
@pytest.mark.parametrize("announcement", INVALID_PURLS)
def test_unparseable_announcement_returns_an_empty_queryset(announcement, exact):
    """
    An unparseable announcement selects nothing and is marked as such.

    The returned queryset must carry Django's empty/none marker, not merely
    evaluate to zero rows, so that a broken announcement can be told apart from
    an inventory without affected records.
    """
    store(["pkg:pypi/django@4.2"])
    queryset = InventoryItem.objects.for_package_url(announcement, exact_match=exact)

    assert selected(queryset) == []
    assert queryset.query.is_empty()
    assert isinstance(queryset, EmptyQuerySet)


@pytest.mark.parametrize("exact", [False, True], ids=["default", "exact"])
def test_valid_announcement_without_records_is_not_an_empty_queryset(exact):
    """
    A well-formed announcement that matches no inventory record is not a parse error.

    It also evaluates to zero rows, but it must not carry the empty/none marker
    reserved for an announcement that could not be parsed.
    """
    store(["pkg:pypi/django@4.2"])
    queryset = InventoryItem.objects.for_package_url(
        "pkg:pypi/not-installed@1.0", exact_match=exact
    )

    assert selected(queryset) == []
    assert not queryset.query.is_empty()
    assert not isinstance(queryset, EmptyQuerySet)


def test_unparseable_and_unmatched_announcements_are_distinguishable_on_empty_inventory():
    """
    The distinction must not depend on inventory contents.

    With an empty inventory both announcements select no rows; only the
    unparseable one is marked empty.
    """
    assert InventoryItem.objects.count() == 0

    unparseable = InventoryItem.objects.for_package_url("not-a-purl")
    unmatched = InventoryItem.objects.for_package_url("pkg:pypi/not-installed@1.0")

    assert selected(unparseable) == []
    assert selected(unmatched) == []
    assert isinstance(unparseable, EmptyQuerySet)
    assert not isinstance(unmatched, EmptyQuerySet)
