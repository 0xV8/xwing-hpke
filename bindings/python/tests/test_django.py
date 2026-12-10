"""``xwing_hpke.django`` with the Django test client and a SQLite file (Contract 02 acceptance 5)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from django.core.wsgi import get_wsgi_application
from django.db import connection
from django.test import Client
from django.test.utils import override_settings
from werkzeug.test import Client as WsgiClient
from xwing_hpke import (
    DecryptionError,
    InvalidArgumentError,
    InvalidFormatError,
    Keyring,
    SecretKey,
    UnknownKeyError,
    inspect,
)
from xwing_hpke.django import EncryptedBinaryField, EncryptedJSONField, EncryptedTextField
from xwing_hpke.http import seal_request
from xwing_hpke.wsgi import XWingHPKEMiddleware

from .conftest import armor_bytes
from .djapp.models import Person, Tagged


@pytest.fixture(scope="module", autouse=True)
def tables() -> Iterator[None]:
    with connection.schema_editor() as editor:
        editor.create_model(Person)
        editor.create_model(Tagged)
    yield
    with connection.schema_editor() as editor:
        editor.delete_model(Tagged)
        editor.delete_model(Person)


@pytest.fixture(autouse=True)
def clean(secret_key: SecretKey) -> Iterator[None]:
    with override_settings(XWING_HPKE_KEYRING=Keyring([secret_key])):
        yield
        Person.objects.all().delete()
        Tagged.objects.all().delete()


def raw(sql: str, params: list[Any] | None = None) -> list[Any]:
    with connection.cursor() as cursor:
        cursor.execute(sql, params or [])
        return cursor.fetchall()


def test_round_trip_and_ciphertext_at_rest() -> None:
    person = Person.objects.create(
        name="Ada", ssn="123-45-6789", photo=b"\x00\xffpng", profile={"k": [1, "café"]}, notes="n"
    )
    loaded = Person.objects.get(pk=person.pk)
    assert (loaded.ssn, loaded.photo, loaded.profile, loaded.notes) == (
        "123-45-6789",
        b"\x00\xffpng",
        {"k": [1, "café"]},
        "n",
    )
    ((ssn, photo, profile),) = raw("select ssn, photo, profile from djapp_person")
    assert ssn.startswith("pqe1m:") and b"123-45-6789" not in armor_bytes(ssn)
    assert bytes(photo).startswith(b"PQEM") and profile.startswith("pqe1m:")
    refreshed = Person.objects.get(pk=person.pk)
    refreshed.name = "Ada L."
    refreshed.save()  # saving again re-encrypts the loaded plaintext
    assert Person.objects.get(pk=person.pk).ssn == "123-45-6789"


def test_null_passes_through() -> None:
    person = Person.objects.create(name="Null")
    assert raw("select ssn, photo, profile, notes from djapp_person") == [(None, None, None, None)]
    loaded = Person.objects.get(pk=person.pk)
    assert (loaded.ssn, loaded.photo, loaded.profile, loaded.notes) == (None, None, None, None)
    assert Person.objects.filter(ssn__isnull=True).count() == 1  # isnull is the one supported lookup
    Person.objects.create(name="Full", ssn="x")
    assert Person.objects.filter(ssn__isnull=False).count() == 1


@pytest.mark.parametrize(
    "lookup", ["ssn", "ssn__exact", "ssn__contains", "ssn__in", "ssn__startswith", "profile", "photo"]
)
def test_filtering_by_encrypted_columns_is_an_error(lookup: str) -> None:
    value: Any = ["x"] if lookup.endswith("__in") else ("x" if lookup != "profile" else {"a": 1})
    with pytest.raises(InvalidArgumentError, match="isnull"):
        list(Person.objects.filter(**{lookup: value}))


def test_transforms_are_an_error() -> None:
    with pytest.raises(InvalidArgumentError, match="transform"):
        list(Person.objects.filter(ssn__length__gt=3))


def test_rotation_keeps_old_rows_readable(secret_key: SecretKey) -> None:
    person = Person.objects.create(name="Old", ssn="old row")
    newer = SecretKey.generate()
    with override_settings(XWING_HPKE_KEYRING=lambda: Keyring([newer, secret_key])):  # a callable source
        assert Person.objects.get(pk=person.pk).ssn == "old row"
        fresh = Person.objects.create(name="New", ssn="new row")
        assert Person.objects.get(pk=fresh.pk).ssn == "new row"
    old_token, new_token = (row[0] for row in raw("select ssn from djapp_person order by id"))
    assert inspect(old_token).key_id == secret_key.id and inspect(new_token).key_id == newer.id


def test_copying_ciphertext_between_columns_fails() -> None:
    person = Person.objects.create(name="Copy", ssn="a secret", profile={"x": 1})
    raw("update djapp_person set notes = ssn")
    with pytest.raises(DecryptionError):
        Person.objects.get(pk=person.pk)
    raw("update djapp_person set notes = null, photo = ssn")  # text where binary is expected
    with pytest.raises(InvalidFormatError):
        Person.objects.get(pk=person.pk)
    raw("update djapp_person set photo = null")
    other = Person.objects.create(name="Other", ssn="b")
    raw(
        "update djapp_person set ssn = (select ssn from djapp_person where id = %s) where id = %s",
        [person.pk, other.pk],
    )
    assert Person.objects.get(pk=other.pk).ssn == "a secret"  # same table and column: valid


def test_encrypt_only_keyring_writes_but_cannot_read(secret_key: SecretKey) -> None:
    with override_settings(XWING_HPKE_KEYRING=Keyring([secret_key.public_key])):
        person = Person.objects.create(name="Producer", ssn="written", photo=b"b", profile=[1])
        with pytest.raises(UnknownKeyError):
            Person.objects.get(pk=person.pk)
    assert Person.objects.get(pk=person.pk).ssn == "written"  # the full keyring reads it back


def test_keyring_from_the_environment(monkeypatch: pytest.MonkeyPatch, secret_key: SecretKey) -> None:
    with override_settings():
        from django.conf import settings

        del settings.XWING_HPKE_KEYRING
        monkeypatch.setenv("XWING_HPKE_KEYS", secret_key.to_text())
        person = Person.objects.create(name="Env", ssn="from env")
        assert Person.objects.get(pk=person.pk).ssn == "from env"
        monkeypatch.delenv("XWING_HPKE_KEYS")
        with pytest.raises(InvalidArgumentError):
            Person.objects.get(pk=person.pk)
    with override_settings(XWING_HPKE_KEYRING=lambda: "not a keyring"), pytest.raises(InvalidArgumentError):
        Person.objects.create(name="Bad", ssn="x")


def test_bad_values_and_stored_data() -> None:
    with pytest.raises(InvalidArgumentError):
        Person.objects.create(name="Bad", photo="text")  # binary fields take bytes
    ring = Keyring([SecretKey.generate()])
    person = Person.objects.create(name="Raw")
    with override_settings(XWING_HPKE_KEYRING=ring):
        binary_text = ring.encrypt_text(b"\xff\xfe", ["djapp_person", "notes"], "xwing-hpke:db")
        raw("update djapp_person set notes = %s where id = %s", [binary_text, person.pk])
        with pytest.raises(InvalidFormatError):
            Person.objects.get(pk=person.pk)


def test_field_methods_directly() -> None:
    field = Person._meta.get_field("photo")
    assert isinstance(field, EncryptedBinaryField)
    ring = Keyring([SecretKey.generate()])
    with override_settings(XWING_HPKE_KEYRING=ring):
        sealed = ring.encrypt(b"memoryview data", ["djapp_person", "photo"], "xwing-hpke:db")
        assert field.from_db_value(memoryview(sealed), None, connection) == b"memoryview data"
        assert field.get_db_prep_value(None, connection) is None
        assert field.from_db_value(None, None, connection) is None
        assert isinstance(Person._meta.get_field("ssn"), EncryptedTextField)
        assert isinstance(Person._meta.get_field("profile"), EncryptedJSONField)
        for not_text in (12, 1.5, b"bytes", ["x"]):  # strict inputs: never coerced
            with pytest.raises(InvalidArgumentError):
                Person._meta.get_field("ssn").get_db_prep_value(not_text, connection)
        assert Person._meta.get_field("profile").get_db_prep_value(None, connection) is None
        assert Person._meta.get_field("profile").from_db_value(None, None, connection) is None
        assert Person._meta.get_field("ssn").from_db_value(None, None, connection) is None


def test_django_test_client_end_to_end() -> None:
    client = Client()
    created = client.post(
        "/people/",
        data=json.dumps({"name": "Via client", "ssn": "999", "profile": {"a": 1}}),
        content_type="application/json",
    )
    assert created.status_code == 201
    listed = client.get("/people/").json()
    assert listed == {"people": [{"name": "Via client", "ssn": "999", "profile": {"a": 1}}]}
    assert raw("select ssn from djapp_person")[0][0].startswith("pqe1m:")


def test_django_behind_the_wsgi_middleware(secret_key: SecretKey) -> None:
    ring = Keyring([secret_key])
    client = WsgiClient(XWingHPKEMiddleware(get_wsgi_application(), ring))
    body = json.dumps({"name": "Wrapped", "ssn": "42"}).encode()
    sealed = seal_request(ring.primary_public_key, "POST", "/people/", body, "application/json")  # type: ignore[arg-type]
    reply = client.post("/people/", data=sealed.body, headers=sealed.headers)
    assert reply.status_code == 201
    assert json.loads(sealed.open_response(201, reply.get_data())[1]) == {"id": Person.objects.get().pk}
    listing = seal_request(ring.primary_public_key, "GET", "/people/")  # type: ignore[arg-type]
    reply = client.get("/people/", headers=listing.headers)
    assert (
        json.loads(listing.open_response(reply.status_code, reply.get_data())[1])["people"][0]["ssn"] == "42"
    )
    assert client.get("/people/").status_code == 400  # plaintext is refused


def test_aad_extra_is_part_of_the_aad(secret_key: SecretKey) -> None:
    ring = Keyring([secret_key])
    row = Tagged.objects.create(name="t", secret="s3", doc={"d": 1}, blob=b"b")
    ((secret, doc, blob),) = raw("select secret, doc, blob from djapp_tagged")
    context = "xwing-hpke:db"
    assert ring.decrypt_text(secret, ["djapp_tagged", "secret", "tenant-1", 7], context) == b"s3"
    assert ring.decrypt_text(doc, ["djapp_tagged", "doc", b"raw"], context) == b'{"d":1}'
    assert ring.decrypt(bytes(blob), ["djapp_tagged", "blob", "b"], context) == b"b"
    with pytest.raises(DecryptionError):  # without the extra parts the ciphertext does not open
        ring.decrypt_text(secret, ["djapp_tagged", "secret"], context)
    assert Tagged.objects.get(pk=row.pk).secret == "s3"
    raw("update djapp_tagged set secret = %s", [ring.encrypt_text(b"x", ["djapp_tagged", "secret"], context)])
    with pytest.raises(DecryptionError):  # a ciphertext made without aad_extra is refused
        Tagged.objects.get(pk=row.pk)


def test_aad_extra_survives_deconstruct_and_clone() -> None:
    field = Tagged._meta.get_field("secret")
    assert field.deconstruct()[3]["aad_extra"] == ["tenant-1", 7]
    assert field.clone().aad_extra == ("tenant-1", 7)  # type: ignore[attr-defined]
    assert "aad_extra" not in Person._meta.get_field("ssn").deconstruct()[3]  # absent when not set
    assert Person._meta.get_field("ssn").aad_extra == ()  # type: ignore[attr-defined]


def test_an_encrypt_only_keyring_can_update(secret_key: SecretKey) -> None:
    person = Person.objects.create(name="Row", ssn="first", notes="keep")
    with override_settings(XWING_HPKE_KEYRING=Keyring([secret_key.public_key])):
        assert Person.objects.filter(pk=person.pk).update(ssn="updated by a producer") == 1
        partial = Person.objects.only("id", "name").get(pk=person.pk)  # nothing encrypted is loaded
        partial.ssn = "second update"
        partial.save(update_fields=["ssn"])
    loaded = Person.objects.get(pk=person.pk)
    assert (loaded.ssn, loaded.notes) == ("second update", "keep")


def test_model_repr_shows_no_plaintext() -> None:
    person = Person.objects.create(name="Visible", ssn="123-45-6789", notes="private note")
    assert "123-45-6789" not in repr(person) and "private note" not in repr(person)
    assert "123-45-6789" not in str(person)


def test_filter_equal_to_none_means_isnull_and_any_other_value_is_refused() -> None:
    Person.objects.create(name="Null")
    Person.objects.create(name="Full", ssn="x")
    assert Person.objects.filter(ssn=None).count() == 1  # Django turns it into isnull
    assert Person.objects.exclude(ssn=None).count() == 1
    with pytest.raises(InvalidArgumentError, match="isnull"):
        list(Person.objects.filter(ssn="x"))


def test_aad_extra_does_not_stop_ciphertext_moving_between_rows(secret_key: SecretKey) -> None:
    """The documented limitation (README): every row of a column shares the AAD, so a ciphertext
    copied from one row to another of the same column decrypts there."""
    first = Tagged.objects.create(name="a", secret="IBAN-OF-ALICE")
    second = Tagged.objects.create(name="b", secret="IBAN-OF-MALLORY")
    rows = dict(raw("select id, secret from djapp_tagged"))
    raw("update djapp_tagged set secret = %s where id = %s", [rows[second.pk], first.pk])
    assert Tagged.objects.get(pk=first.pk).secret == "IBAN-OF-MALLORY"


def test_a_system_check_rejects_meta_ordering_on_an_encrypted_field() -> None:
    from django.core.checks import Error
    from django.db import models
    from django.db.models.functions import Lower
    from django.test.utils import isolate_apps
    from xwing_hpke.django import EncryptedTextField, check_no_ordering_on_encrypted_fields

    with isolate_apps("tests.djapp") as registry:

        class Owner(models.Model):
            ssn = EncryptedTextField()
            name = models.TextField()

            class Meta:
                app_label = "djapp"

        class Boss(models.Model):
            owner = models.ForeignKey(Owner, on_delete=models.CASCADE)

            class Meta:
                app_label = "djapp"

        class Plain(models.Model):
            ssn = EncryptedTextField()
            name = models.TextField()
            owner = models.ForeignKey(Owner, on_delete=models.CASCADE)

            class Meta:
                app_label = "djapp"
                ordering = ("name", "?", models.F("name").asc(), "missing__lookup", "owner__name")
                ordering += (
                    "name__lower",
                    3,
                )  # a transform and a value that is neither a name nor an expression

        class Sorted(models.Model):
            ssn = EncryptedTextField()
            name = models.TextField()

            class Meta:
                app_label = "djapp"
                ordering = ("name", "-ssn")

        class Expressed(models.Model):
            ssn = EncryptedTextField()

            class Meta:
                app_label = "djapp"
                ordering = (models.F("ssn").asc(), models.F("ssn").desc(), Lower("ssn"), models.Value(1))

        class Related(models.Model):
            owner = models.ForeignKey(Owner, on_delete=models.CASCADE)

            class Meta:
                app_label = "djapp"
                ordering = ("owner__ssn", "-owner__ssn", "owner__name")

        class Deep(models.Model):
            boss = models.ForeignKey(Boss, on_delete=models.CASCADE)

            class Meta:
                app_label = "djapp"
                ordering = ("boss__owner__ssn",)

        errors = check_no_ordering_on_encrypted_fields(app_configs=registry.get_app_configs())
    found = sorted((e.obj.__name__, e.msg.split("'")[3]) for e in errors)
    assert found == [
        ("Deep", "boss__owner__ssn"),
        ("Expressed", "ssn"),
        ("Expressed", "ssn"),
        ("Expressed", "ssn"),
        ("Related", "owner__ssn"),
        ("Related", "owner__ssn"),
        ("Sorted", "ssn"),
    ]
    assert all(isinstance(e, Error) and e.id == "xwing_hpke.E001" for e in errors)
    from django.db.models import Window
    from django.db.models.functions import Rank
    from xwing_hpke.django import _expression_names

    assert _expression_names(Window(Rank(), order_by=models.F("ssn").asc())) == [
        "ssn"
    ]  # unset parts are None
    assert check_no_ordering_on_encrypted_fields() == []  # the project's own models are fine


@pytest.mark.parametrize("value", [{"a": ["\ud800SECRETSURROGATE"]}, {"kSECRETSURROGATE\udcff": 1}])
def test_a_json_field_refuses_a_lone_surrogate_without_echoing_it(value: Any) -> None:
    with pytest.raises(InvalidArgumentError) as caught:
        Person.objects.create(name="x", profile=value)
    shown = str(caught.value) + repr(caught.value) + str(caught.value.args)
    assert "SECRETSURROGATE" not in shown
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_a_text_field_refuses_a_lone_surrogate_without_echoing_it_or_chaining_it() -> None:
    with pytest.raises(InvalidArgumentError) as caught:
        Person.objects.create(name="x", ssn="\ud800SECRETSURROGATE")
    assert "SECRETSURROGATE" not in str(caught.value) + repr(caught.value.args)
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_a_json_field_follows_the_shared_json_profile() -> None:
    from django.conf import settings
    from xwing_hpke import _db

    ring = settings.XWING_HPKE_KEYRING
    deep = lambda n: "[" * n + "null" + "]" * n  # noqa: E731
    person = Person.objects.create(name="d", profile=json.loads(deep(512)))
    assert Person.objects.get(pk=person.pk).profile is not None
    nest: Any = [None]
    for _ in range(512):
        nest = [nest]  # 513 deep
    with pytest.raises(InvalidArgumentError) as write:
        Person.objects.create(name="w", profile=nest)
    assert write.value.__context__ is None and write.value.__cause__ is None
    aad = _db.db_aad("djapp_person", "profile")
    for text, outcome in (
        (deep(513), InvalidFormatError),
        ('{"k":"first","k":"last"}', None),
        ("NaN", InvalidFormatError),
    ):
        token = ring.encrypt_text(text.encode(), aad, _db.DB_CONTEXT)
        raw("update djapp_person set profile = %s where id = %s", [token, person.pk])
        if outcome is None:
            assert Person.objects.get(pk=person.pk).profile == {"k": "last"}
        else:
            with pytest.raises(outcome) as read:
                Person.objects.get(pk=person.pk)
            assert read.value.__context__ is None and read.value.__cause__ is None
