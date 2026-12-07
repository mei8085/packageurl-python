# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights to
# use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
# the Software, and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
# FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
# COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
# IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

# Visit https://github.com/package-url/packageurl-python for support and
# download.

"""
Tests for the identity of ``mlflow`` purl components.

These tests are derived from the purl type definition for ``mlflow``:

- The repository is the MLflow tracking URI and there is no default repository.
- The name is the model name. Its case sensitivity is a property of the server
  implementation identified by that tracking URI: for Azure ML the name is
  case-sensitive and must be kept as-is; for Databricks the name is
  case-insensitive and must be lowercased.
- ``repository_url`` is the only qualifier that carries the tracking URI.
  ``model_uuid`` and ``run_id`` are opaque identifiers defined by MLflow and do
  not describe a registry.
- A version is a plain, opaque string.

Consequently, two model names that differ only in case are two distinct
components when ``repository_url`` points at Azure ML, but a single component
when it points at Databricks. That registry identity must be derived solely from
the canonical ``repository_url`` value and must not change when the same model
is built from fields, parsed from a string, or serialized and parsed again.
"""

from urllib.parse import quote

import pytest

from packageurl import PackageURL

MLFLOW = "mlflow"

# Canonical examples of MLflow tracking URIs, as documented by the mlflow purl
# type definition.
AZURE_ML_REPOSITORY = (
    "https://westus2.api.azureml.ms/mlflow/v1.0/subscriptions/"
    "a50f2011-fab8-4164-af23-c62881ef8c95/resourceGroups/TestResourceGroup/"
    "providers/Microsoft.MachineLearningServices/workspaces/TestWorkspace"
)
DATABRICKS_AZURE_REPOSITORY = "https://adb-5245952564735461.0.azuredatabricks.net/api/2.0/mlflow"
DATABRICKS_AWS_REPOSITORY = "https://dbc-abc123-def456.cloud.databricks.com/api/2.0/mlflow"
DATABRICKS_GCP_REPOSITORY = "https://1234567890.1.gcp.databricks.com/api/2.0/mlflow"

DATABRICKS_REPOSITORIES = [
    pytest.param(DATABRICKS_AZURE_REPOSITORY, id="azure-databricks"),
    pytest.param(DATABRICKS_AWS_REPOSITORY, id="aws-databricks"),
    pytest.param(DATABRICKS_GCP_REPOSITORY, id="gcp-databricks"),
]


def canonical_purl(name, version, qualifiers):
    """
    Return the expected canonical purl string for the given component values.

    Qualifier keys are sorted lexicographically, as required by the purl
    canonicalization rules. Values are used as-is: ``mlflow`` defines no
    additional normalization for qualifier values.
    """
    purl = "pkg:mlflow/" + name
    if version:
        purl += "@" + version
    if qualifiers:
        pairs = "&".join(f"{key}={value}" for key, value in sorted(qualifiers.items()))
        purl += "?" + pairs
    return purl


def representations(name, version, qualifiers):
    """
    Return the same logical component built through every supported route.

    The routes are: construction from fields with a qualifiers mapping,
    construction from fields with a qualifiers string (in both key orders),
    parsing of a purl string (in both key orders), and a serialization
    round-trip of each of those.
    """
    qualifiers = dict(qualifiers)
    items = list(qualifiers.items())
    reversed_items = list(reversed(items))

    def qualifiers_string(pairs):
        return "&".join(f"{key}={value}" for key, value in pairs)

    def purl_string(pairs):
        purl = f"pkg:mlflow/{name}"
        if version:
            purl += f"@{version}"
        if pairs:
            purl += "?" + qualifiers_string(pairs)
        return purl

    routed = {
        "fields-dict": PackageURL(
            type=MLFLOW,
            namespace=None,
            name=name,
            version=version,
            qualifiers=dict(items),
            subpath=None,
        ),
        "fields-string": PackageURL(
            type=MLFLOW,
            namespace=None,
            name=name,
            version=version,
            qualifiers=qualifiers_string(items),
            subpath=None,
        ),
        "fields-string-reordered": PackageURL(
            type=MLFLOW,
            namespace=None,
            name=name,
            version=version,
            qualifiers=qualifiers_string(reversed_items),
            subpath=None,
        ),
        "parsed": PackageURL.from_string(purl_string(items)),
        "parsed-reordered": PackageURL.from_string(purl_string(reversed_items)),
    }

    for label, purl in list(routed.items()):
        routed[label + "-roundtrip"] = PackageURL.from_string(purl.to_string())

    return routed


def assert_one_identity(purls):
    """
    Assert that every purl in ``purls`` denotes the same component.

    Equality, hashing, canonical serialization, and repeated parsing must all
    agree; otherwise a component could be split or merged when records are
    combined in a set or inventory.
    """
    labels = list(purls)
    reference_label = labels[0]
    reference = purls[reference_label]

    for label in labels:
        purl = purls[label]
        assert purl == reference, f"{label} differs from {reference_label}"
        assert (
            purl.to_dict() == reference.to_dict()
        ), f"{label} has different components than {reference_label}"
        assert hash(purl) == hash(reference), f"{label} hashes differently from {reference_label}"
        assert (
            purl.to_string() == reference.to_string()
        ), f"{label} serializes differently than {reference_label}"

        reparsed = PackageURL.from_string(purl.to_string())
        assert reparsed == purl, f"{label} does not survive a parse round-trip"
        assert (
            reparsed.to_string() == purl.to_string()
        ), f"{label} changes canonical form after a parse round-trip"
        assert (
            PackageURL.from_string(reparsed.to_string()) == reparsed
        ), f"{label} is not stable after a second parse round-trip"


@pytest.mark.parametrize("repository_url", DATABRICKS_REPOSITORIES)
@pytest.mark.parametrize("given_name", ["CreditFraud", "creditfraud", "CREDITFRAUD"])
def test_databricks_folds_name_case_into_one_identity(repository_url, given_name):
    """Databricks names are case-insensitive and lowercased."""
    qualifiers = {"repository_url": repository_url}
    purls = representations(given_name, "3", qualifiers)

    for label, purl in purls.items():
        assert purl.name == "creditfraud", label
        assert purl.to_string() == canonical_purl("creditfraud", "3", qualifiers), label

    assert_one_identity(purls)


@pytest.mark.parametrize("repository_url", DATABRICKS_REPOSITORIES)
def test_databricks_models_differing_only_in_case_are_one_component(repository_url):
    """On Databricks, CreditFraud and creditfraud are the same model."""
    qualifiers = {"repository_url": repository_url}

    purls = {}
    for given_name in ("CreditFraud", "creditfraud", "CREDITFRAUD"):
        for label, purl in representations(given_name, "3", qualifiers).items():
            purls[f"{given_name}:{label}"] = purl

    assert_one_identity(purls)
    assert len(set(purls.values())) == 1


@pytest.mark.parametrize("given_name", ["CreditFraud", "creditfraud"])
def test_azure_ml_preserves_name_case(given_name):
    """Azure ML names are case-sensitive and kept as-is."""
    qualifiers = {"repository_url": AZURE_ML_REPOSITORY}
    purls = representations(given_name, "3", qualifiers)

    for label, purl in purls.items():
        assert purl.name == given_name, label
        assert purl.to_string() == canonical_purl(given_name, "3", qualifiers), label

    assert_one_identity(purls)


def test_azure_ml_models_differing_only_in_case_are_two_components():
    """On Azure ML, CreditFraud and creditfraud are two distinct models."""
    qualifiers = {"repository_url": AZURE_ML_REPOSITORY}

    upper = representations("CreditFraud", "3", qualifiers)
    lower = representations("creditfraud", "3", qualifiers)

    assert_one_identity(upper)
    assert_one_identity(lower)

    combined = dict(upper)
    combined.update({f"lower:{label}": purl for label, purl in lower.items()})

    assert len(set(combined.values())) == 2
    assert upper["fields-dict"] != lower["fields-dict"]
    assert upper["parsed"] != lower["parsed"]


def test_same_name_spelling_across_registries_merges_only_within_registry():
    """
    Merging two inventories must key on the registry as well as the model name.

    The identically spelled "CreditFraud" is one component per tracking URI: it
    stays distinct between Azure ML and Databricks, and it collapses with the
    lowercased spelling only inside Databricks.
    """
    azure = representations("CreditFraud", "3", {"repository_url": AZURE_ML_REPOSITORY})
    databricks_upper = representations(
        "CreditFraud", "3", {"repository_url": DATABRICKS_AZURE_REPOSITORY}
    )
    databricks_lower = representations(
        "creditfraud", "3", {"repository_url": DATABRICKS_AZURE_REPOSITORY}
    )

    assert_one_identity(azure)
    assert_one_identity(databricks_upper)
    assert_one_identity(databricks_lower)

    assert azure["parsed"] != databricks_upper["parsed"]
    assert databricks_upper["parsed"] == databricks_lower["parsed"]

    merged = dict(azure)
    merged.update({f"upper:{label}": purl for label, purl in databricks_upper.items()})
    merged.update({f"lower:{label}": purl for label, purl in databricks_lower.items()})

    assert len(set(merged.values())) == 2


def test_databricks_identity_is_not_overridden_by_azureml_in_other_qualifiers():
    """
    Registry words must be taken from repository_url only.

    A Databricks tracking URI keeps the name case-insensitive even when the
    MLflow-defined model_uuid or run_id values happen to contain "azureml".
    """
    qualifiers = {
        "model_uuid": "azureml-tracked-model",
        "run_id": "azureml-tracked-run",
        "repository_url": DATABRICKS_AZURE_REPOSITORY,
    }
    purls = representations("CreditFraud", "3", qualifiers)

    for label, purl in purls.items():
        assert purl.name == "creditfraud", label
        assert purl.to_string() == canonical_purl("creditfraud", "3", qualifiers), label

    assert_one_identity(purls)


def test_azure_ml_identity_is_not_overridden_by_databricks_in_other_qualifiers():
    """
    Registry words must be taken from repository_url only.

    An Azure ML tracking URI keeps the name case-sensitive even when the
    MLflow-defined model_uuid or run_id values happen to contain "databricks".
    """
    qualifiers = {
        "model_uuid": "databricks-tracked-model",
        "run_id": "databricks-tracked-run",
        "repository_url": AZURE_ML_REPOSITORY,
    }
    purls = representations("CreditFraud", "3", qualifiers)

    for label, purl in purls.items():
        assert purl.name == "CreditFraud", label
        assert purl.to_string() == canonical_purl("CreditFraud", "3", qualifiers), label

    assert_one_identity(purls)


@pytest.mark.parametrize(
    "registry_word",
    ["databricks", "Databricks", "azureml", "AzureML"],
    ids=["databricks", "Databricks", "azureml", "AzureML"],
)
def test_registry_words_outside_repository_url_do_not_establish_registry(registry_word):
    """
    Without a repository_url no registry can be attributed.

    The mlflow type has no default repository, and only a Databricks server
    mandates lowercasing. Registry-looking text in model_uuid must therefore
    not change the name case or the component identity.
    """
    qualifiers = {"model_uuid": f"{registry_word}-model"}
    purls = representations("CreditFraud", "3", qualifiers)

    for label, purl in purls.items():
        assert purl.name == "CreditFraud", label
        assert purl.to_string() == canonical_purl("CreditFraud", "3", qualifiers), label

    assert_one_identity(purls)


def test_databricks_registry_is_identified_by_repository_endpoint_not_path_text():
    """
    A Databricks tracking URI stays Databricks even if its path mentions azureml.
    """
    repository_url = (
        "https://adb-5245952564735461.0.azuredatabricks.net/api/2.0/mlflow/azureml-models"
    )
    qualifiers = {"repository_url": repository_url}
    purls = representations("CreditFraud", "3", qualifiers)

    for label, purl in purls.items():
        assert purl.name == "creditfraud", label
        assert purl.to_string() == canonical_purl("creditfraud", "3", qualifiers), label

    assert_one_identity(purls)


def test_azure_ml_registry_is_identified_by_repository_endpoint_not_path_text():
    """
    An Azure ML tracking URI stays Azure ML even if a workspace mentions Databricks.
    """
    repository_url = AZURE_ML_REPOSITORY.replace("TestWorkspace", "DatabricksModels")
    qualifiers = {"repository_url": repository_url}
    purls = representations("CreditFraud", "3", qualifiers)

    for label, purl in purls.items():
        assert purl.name == "CreditFraud", label
        assert purl.to_string() == canonical_purl("CreditFraud", "3", qualifiers), label

    assert_one_identity(purls)


@pytest.mark.parametrize(
    "repository_url,given_name,expected_name",
    [
        pytest.param(AZURE_ML_REPOSITORY, "CreditFraud", "CreditFraud", id="azure-ml"),
        pytest.param(DATABRICKS_AZURE_REPOSITORY, "CreditFraud", "creditfraud", id="databricks"),
    ],
)
def test_percent_encoded_repository_url_keeps_registry_identity(
    repository_url, given_name, expected_name
):
    """
    Qualifier values are interpreted after percent-decoding.

    The registry must be determined from the decoded, canonical repository_url,
    and the parsed purl must be identical to the one carrying the plain URL.
    """
    encoded_repository_url = quote(repository_url, safe="")
    parsed = PackageURL.from_string(
        f"pkg:mlflow/{given_name}@3?repository_url={encoded_repository_url}"
    )

    assert parsed.name == expected_name
    assert parsed.qualifiers["repository_url"] == repository_url

    plain = PackageURL.from_string(f"pkg:mlflow/{given_name}@3?repository_url={repository_url}")
    assert parsed == plain
    assert parsed.to_string() == plain.to_string()


def test_databricks_repository_host_case_does_not_change_registry_identity():
    """
    A URL host is case-insensitive; the qualifier value itself is not rewritten.
    """
    repository_url = "https://ADB-5245952564735461.0.AZUREDATABRICKS.NET/API/2.0/MLFLOW"
    qualifiers = {"repository_url": repository_url}
    purls = representations("CreditFraud", "3", qualifiers)

    for label, purl in purls.items():
        assert purl.name == "creditfraud", label
        assert purl.to_string() == canonical_purl("creditfraud", "3", qualifiers), label

    assert_one_identity(purls)


@pytest.mark.parametrize(
    "repository_url",
    [
        pytest.param(AZURE_ML_REPOSITORY, id="azure-ml"),
        pytest.param(DATABRICKS_AZURE_REPOSITORY, id="databricks"),
    ],
)
def test_qualifier_order_does_not_change_model_identity(repository_url):
    """
    Canonical qualifier ordering must neither split nor merge components.

    The same model with the same qualifier values written in any order is one
    component, with one canonical serialization.
    """
    qualifiers = {"model_uuid": "m-1", "run_id": "r-1", "repository_url": repository_url}
    purls = representations("CreditFraud", "3", qualifiers)

    expected_name = "creditfraud" if "databricks" in repository_url else "CreditFraud"
    for label, purl in purls.items():
        assert purl.name == expected_name, label
        assert purl.to_string() == canonical_purl(expected_name, "3", qualifiers), label

    assert_one_identity(purls)

    reordered = PackageURL(
        type=MLFLOW,
        namespace=None,
        name="CreditFraud",
        version="3",
        qualifiers={
            "run_id": "r-1",
            "repository_url": repository_url,
            "model_uuid": "m-1",
        },
        subpath=None,
    )
    assert reordered == purls["fields-dict"]


@pytest.mark.parametrize(
    "repository_url",
    [
        pytest.param(AZURE_ML_REPOSITORY, id="azure-ml"),
        pytest.param(DATABRICKS_AZURE_REPOSITORY, id="databricks"),
    ],
)
def test_different_versions_are_distinct_components(repository_url):
    """The version is part of component identity and must not be normalized away."""
    base_qualifiers = {"repository_url": repository_url}
    given_name = "CreditFraud"

    version_3 = PackageURL(
        type=MLFLOW,
        name=given_name,
        version="3",
        qualifiers=base_qualifiers,
    )
    version_4 = PackageURL(
        type=MLFLOW,
        name=given_name,
        version="4",
        qualifiers=base_qualifiers,
    )

    assert version_3 != version_4
    assert len({version_3, version_4}) == 2

    for purl in (version_3, version_4):
        assert PackageURL.from_string(purl.to_string()) == purl
        assert PackageURL.from_string(purl.to_string()).to_string() == purl.to_string()


def test_mlflow_version_case_is_opaque():
    """
    mlflow defines no case folding for versions: only the name of a Databricks
    model is lowercased, so Release and release are distinct versions.
    """
    qualifiers = {"repository_url": DATABRICKS_AZURE_REPOSITORY}

    upper_version = PackageURL(
        type=MLFLOW, name="CreditFraud", version="Release", qualifiers=qualifiers
    )
    lower_version = PackageURL(
        type=MLFLOW, name="CreditFraud", version="release", qualifiers=qualifiers
    )

    assert upper_version.version == "Release"
    assert lower_version.version == "release"
    assert upper_version != lower_version
    assert len({upper_version, lower_version}) == 2


@pytest.mark.parametrize(
    "changed_qualifier",
    ["model_uuid", "run_id"],
    ids=["model_uuid", "run_id"],
)
def test_evidence_qualifiers_keep_distinct_model_records_apart(changed_qualifier):
    """
    MLflow model_uuid and run_id identify records of the same model name/version.

    Components differing only in one of those qualifiers must remain distinct so
    that records are not merged when a set or inventory is built.
    """
    base_qualifiers = {
        "model_uuid": "m-1",
        "run_id": "r-1",
        "repository_url": DATABRICKS_AZURE_REPOSITORY,
    }
    changed_value = "m-2" if changed_qualifier == "model_uuid" else "r-2"
    changed_qualifiers = dict(base_qualifiers)
    changed_qualifiers[changed_qualifier] = changed_value

    base = PackageURL(type=MLFLOW, name="CreditFraud", version="3", qualifiers=base_qualifiers)
    changed = PackageURL(
        type=MLFLOW, name="CreditFraud", version="3", qualifiers=changed_qualifiers
    )

    assert base != changed
    assert len({base, changed}) == 2
    assert base.to_string() != changed.to_string()

    for purl in (base, changed):
        assert PackageURL.from_string(purl.to_string()) == purl
