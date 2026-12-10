"""``xwing_hpke.sqlalchemy`` on a real SQLite file (Contract 02 acceptance check 5)."""

from __future__ import annotations

import json
import traceback
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import (
    Column,
    DateTime,
    Engine,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    literal,
    select,
    text,
    update,
)
from sqlalchemy.exc import StatementError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, load_only, mapped_column
from xwing_hpke import (
    DataKey,
    DecryptionError,
    InvalidArgumentError,
    InvalidFormatError,
    Keyring,
    SecretKey,
    UnknownKeyError,
)
from xwing_hpke.sqlalchemy import EncryptedBytes, EncryptedJSON, EncryptedText

from .conftest import armor_bytes

ENGINES: list[Engine] = []


@pytest.fixture(autouse=True)
def dispose_engines() -> Iterator[None]:
    yield
    while ENGINES:
        ENGINES.pop().dispose()


def build(ring: Keyring | Any, tmp_path: Path, name: str = "db.sqlite3") -> tuple[Engine, type, type]:
    class Base(DeclarativeBase):
        pass

    class User(Base):
        __tablename__ = "users"
        id: Mapped[int] = mapped_column(primary_key=True)
        email: Mapped[str | None] = mapped_column(EncryptedText(ring), nullable=True)
        backup_email: Mapped[str | None] = mapped_column(EncryptedText(ring), nullable=True)
        photo: Mapped[bytes | None] = mapped_column(EncryptedBytes(ring), nullable=True)
        profile: Mapped[Any] = mapped_column(EncryptedJSON(ring, aad_extra=["tenant-1", 7]), nullable=True)

    class Archive(Base):
        __tablename__ = "archive"
        id: Mapped[int] = mapped_column(primary_key=True)
        email: Mapped[str | None] = mapped_column(EncryptedText(ring), nullable=True)

    engine = create_engine(f"sqlite:///{tmp_path / name}")
    ENGINES.append(engine)
    Base.metadata.create_all(engine)
    return engine, User, Archive


def raw(engine: Engine, sql: str) -> list[Any]:
    with engine.connect() as conn:
        return list(conn.execute(text(sql)).all())


def test_round_trip_and_ciphertext_at_rest(ring: Keyring, tmp_path: Path) -> None:
    engine, User, _ = build(ring, tmp_path)
    with Session(engine) as session:
        session.add(
            User(id=1, email="ada@example.com", photo=b"\x00\x01png", profile={"k": ["v", 1], "u": "café"})
        )
        session.commit()
    with Session(engine) as session:
        user = session.get(User, 1)
        assert user.email == "ada@example.com" and user.photo == b"\x00\x01png"
        assert user.profile == {"k": ["v", 1], "u": "café"}
    ((email, photo, profile),) = raw(engine, "select email, photo, profile from users")
    assert email.startswith("pqe1m:") and "ada@example.com" not in email
    assert bytes(photo).startswith(b"PQEM") and b"\x00\x01png" not in bytes(photo)
    assert profile.startswith("pqe1m:") and "café".encode() not in armor_bytes(profile)


def test_null_passes_through(ring: Keyring, tmp_path: Path) -> None:
    engine, User, _ = build(ring, tmp_path)
    with Session(engine) as session:
        session.add(User(id=1))
        session.commit()
    assert raw(engine, "select email, backup_email, photo, profile from users") == [(None, None, None, None)]
    with Session(engine) as session:
        user = session.get(User, 1)
        assert (user.email, user.photo, user.profile) == (None, None, None)


def test_rotation_keeps_old_rows_readable(secret_key: SecretKey, tmp_path: Path) -> None:
    current = Keyring([secret_key])
    engine, User, _ = build(lambda: current, tmp_path)  # a callable keyring source
    with Session(engine) as session:
        session.add(User(id=1, email="old row"))
        session.commit()
    newer = SecretKey.generate()
    current = Keyring([newer, secret_key])  # new primary first, old key kept
    with Session(engine) as session:
        session.add(User(id=2, email="new row"))
        session.commit()
        assert session.get(User, 1).email == "old row" and session.get(User, 2).email == "new row"
    old_id, new_id = (r[0] for r in raw(engine, "select email from users order by id"))
    from xwing_hpke import inspect

    assert inspect(old_id).key_id == secret_key.id and inspect(new_id).key_id == newer.id


def test_data_key_rows(secret_key: SecretKey, tmp_path: Path) -> None:
    ring = Keyring([secret_key, DataKey.generate()])
    engine, User, _ = build(ring, tmp_path)
    with Session(engine) as session:
        session.add(User(id=1, email="field", photo=b"p"))
        session.commit()
        assert session.get(User, 1).email == "field"
    assert raw(engine, "select email from users")[0][0].startswith("pqe1f:")


def test_copying_ciphertext_between_columns_or_tables_fails(ring: Keyring, tmp_path: Path) -> None:
    engine, User, Archive = build(ring, tmp_path)
    with Session(engine) as session:
        session.add(User(id=1, email="a@b.c", profile={"x": 1}))
        session.commit()
    with engine.begin() as conn:
        conn.execute(text("update users set backup_email = email"))
        conn.execute(text("insert into archive (id, email) select id, email from users"))
    with Session(engine) as session, pytest.raises(DecryptionError):
        session.get(User, 1).backup_email
    with Session(engine) as session, pytest.raises(DecryptionError):
        session.get(Archive, 1).email


def test_aad_extra_is_part_of_the_aad(ring: Keyring, tmp_path: Path) -> None:
    engine, User, _ = build(ring, tmp_path)
    with Session(engine) as session:
        session.add(User(id=1, profile={"x": 1}))
        session.commit()
    with engine.begin() as conn:
        other = ring.encrypt_text(b'{"x":1}', ["users", "profile"], "xwing-hpke:db")  # no aad_extra
        conn.execute(text("update users set profile = :p"), {"p": other})
    with Session(engine) as session, pytest.raises(DecryptionError):
        session.get(User, 1).profile


def test_encrypt_only_keyring_writes_but_cannot_read(secret_key: SecretKey, tmp_path: Path) -> None:
    producer = Keyring([secret_key.public_key])
    engine, User, _ = build(producer, tmp_path)
    with Session(engine) as session:
        session.add(User(id=1, email="written by a producer", photo=b"b", profile=[1]))
        session.commit()
    with Session(engine) as session, pytest.raises(UnknownKeyError):
        session.get(User, 1).email
    with Session(engine) as session:
        assert session.execute(text("select count(*) from users")).scalar() == 1
    full_engine, FullUser, _ = build(Keyring([secret_key]), tmp_path)  # same file, a reader's keyring
    with Session(full_engine) as session:
        assert session.get(FullUser, 1).email == "written by a producer"


def test_non_utf8_text_and_wrong_python_type(ring: Keyring, tmp_path: Path) -> None:
    engine, User, _ = build(ring, tmp_path)
    binary = ring.encrypt_text(b"\xff\xfe", ["users", "email"], "xwing-hpke:db")
    with engine.begin() as conn:
        conn.execute(text("insert into users (id, email) values (1, :e)"), {"e": binary})
    with Session(engine) as session, pytest.raises(InvalidFormatError) as undecodable:
        session.get(User, 1).email
    assert undecodable.value.__context__ is None and undecodable.value.__cause__ is None
    with Session(engine) as session:
        session.add(User(id=2, email=123))  # type: ignore[arg-type]
        with pytest.raises(StatementError) as caught:
            session.commit()
    assert isinstance(caught.value.orig, InvalidArgumentError)
    with Session(engine) as session:
        session.add(User(id=3, photo="text"))  # type: ignore[arg-type]
        with pytest.raises(StatementError) as caught:
            session.commit()
    assert isinstance(caught.value.orig, InvalidArgumentError)


def test_using_a_type_without_a_table_column_raises_at_bind_time(ring: Keyring, tmp_path: Path) -> None:
    engine, _, _ = build(ring, tmp_path)
    with engine.connect() as conn, pytest.raises(StatementError) as caught:
        conn.execute(select(literal("value", EncryptedText(ring))))
    assert isinstance(caught.value.orig, InvalidArgumentError)
    with pytest.raises(InvalidArgumentError):  # the result side raises the error directly
        EncryptedText(ring).process_result_value("pqe1m:AAAA", engine.dialect)


def test_core_tables_and_to_metadata_copies(ring: Keyring, tmp_path: Path) -> None:
    metadata = MetaData()
    notes = Table(
        "notes", metadata, Column("id", Integer, primary_key=True), Column("body", EncryptedText(ring))
    )
    engine = create_engine(f"sqlite:///{tmp_path / 'core.sqlite3'}")
    ENGINES.append(engine)
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(notes.insert().values(id=1, body="core text"))
    with engine.connect() as conn:
        assert conn.execute(select(notes.c.body)).scalar_one() == "core text"
    copy_metadata = MetaData()
    copied = notes.to_metadata(copy_metadata, name="notes_copy")  # copy() must rebind to the new table
    assert copied.c.body.type._binding == ("notes_copy", "body")  # type: ignore[attr-defined]
    assert notes.c.body.type._binding == ("notes", "body")  # type: ignore[attr-defined]


def test_a_type_instance_cannot_be_shared_between_columns(ring: Keyring) -> None:
    shared = EncryptedText(ring)
    metadata = MetaData()
    Table("one", metadata, Column("a", shared))
    with pytest.raises(InvalidArgumentError):
        Table("two", metadata, Column("a", shared))
    again = EncryptedText(ring)
    table = Table("three", metadata, Column("a", again), Column("b", String))
    assert table.c.a.type is again  # the same column attached again is fine


def test_keyring_from_the_environment_and_bad_sources(
    monkeypatch: pytest.MonkeyPatch, secret_key: SecretKey, tmp_path: Path
) -> None:
    monkeypatch.setenv("XWING_HPKE_KEYS", secret_key.to_text())
    engine, User, _ = build(None, tmp_path)  # no keyring given: XWING_HPKE_KEYS
    with Session(engine) as session:
        session.add(User(id=1, email="env keyed"))
        session.commit()
        assert session.get(User, 1).email == "env keyed"
    with Session(engine) as session:  # the parsed keyring is reused while the variable is unchanged
        assert session.get(User, 1).email == "env keyed"
    other = SecretKey.generate()
    monkeypatch.setenv("XWING_HPKE_KEYS", other.to_text())  # a changed variable is re-read
    with Session(engine) as session, pytest.raises(UnknownKeyError):
        session.get(User, 1).email
    monkeypatch.delenv("XWING_HPKE_KEYS")
    with Session(engine) as session, pytest.raises(InvalidArgumentError):
        session.get(User, 1).email
    engine2, User2, _ = build(lambda: "not a keyring", tmp_path, "bad.sqlite3")
    with Session(engine2) as session:
        session.add(User2(id=1, email="x"))
        with pytest.raises(StatementError) as caught:
            session.commit()
    assert isinstance(caught.value.orig, InvalidArgumentError)


PLAINTEXT = "987-65-4321"


def everything_said_about(exc: BaseException) -> str:
    return "\n".join([str(exc), repr(exc), "".join(traceback.format_exception(exc))])


def bind_failure(engine: Engine, user_class: type, **values: Any) -> StatementError:
    with Session(engine) as session:
        session.add(user_class(id=9, **values))
        with pytest.raises(StatementError) as caught:
            session.commit()
    return caught.value


def test_a_failed_bind_never_puts_plaintext_into_the_exception(
    ring: Keyring, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, User, _ = build(ring, tmp_path)
    cases = {
        "wrong type": {"email": 12345, "backup_email": PLAINTEXT},
        "wrong binary type": {"photo": "text", "backup_email": PLAINTEXT},
        "not json": {"profile": {"ssn": PLAINTEXT, "bad": object()}},
        "not utf-8": {"email": "\ud800" + PLAINTEXT, "backup_email": PLAINTEXT},
    }
    for name, values in cases.items():
        error = bind_failure(engine, User, **values)
        assert isinstance(error.orig, InvalidArgumentError), name
        assert PLAINTEXT not in everything_said_about(error) and "[parameters" not in str(error), name
        assert error.params is None, name
    monkeypatch.delenv("XWING_HPKE_KEYS", raising=False)  # a missing keyring is a routine misconfiguration
    unset_engine, UnsetUser, _ = build(None, tmp_path, "unset.sqlite3")
    error = bind_failure(unset_engine, UnsetUser, email=PLAINTEXT)
    assert PLAINTEXT not in everything_said_about(error) and isinstance(error.orig, InvalidArgumentError)

    def broken_keyring() -> Keyring:
        raise RuntimeError(f"vault said no for {PLAINTEXT}")

    broken_engine, BrokenUser, _ = build(broken_keyring, tmp_path, "broken.sqlite3")
    error = bind_failure(broken_engine, BrokenUser, email=PLAINTEXT)
    assert isinstance(error.orig, InvalidArgumentError) and "RuntimeError" in str(error)
    assert PLAINTEXT not in everything_said_about(error).replace(f"vault said no for {PLAINTEXT}", "")

    def refusing_keyring() -> Keyring:
        raise UnknownKeyError("no such key")  # an xwing-hpke error from the callable passes through as it is

    refusing_engine, RefusingUser, _ = build(refusing_keyring, tmp_path, "refusing.sqlite3")
    error = bind_failure(refusing_engine, RefusingUser, email=PLAINTEXT)
    assert isinstance(error.orig, UnknownKeyError) and PLAINTEXT not in everything_said_about(error)


def test_other_statement_errors_keep_their_parameters(ring: Keyring, tmp_path: Path) -> None:
    engine, _, _ = build(ring, tmp_path)
    with engine.connect() as conn, pytest.raises(StatementError) as caught:
        conn.execute(text("select :n"), {"n": object()}).all()  # not an xwing-hpke failure
    assert "[parameters" in str(caught.value) and "[SQL: select ?]" in str(caught.value)


def test_hide_parameters_engines_report_no_values_either(ring: Keyring, tmp_path: Path) -> None:
    engine, User, _ = build(ring, tmp_path)
    hidden = create_engine(engine.url, hide_parameters=True)
    ENGINES.append(hidden)
    error = bind_failure(hidden, User, email=1, backup_email=PLAINTEXT)
    assert PLAINTEXT not in everything_said_about(error)


def test_filtering_by_an_encrypted_column_is_an_error(ring: Keyring, tmp_path: Path) -> None:
    engine, User, _ = build(ring, tmp_path)
    with Session(engine) as session:
        session.add_all([User(id=1, email="a@example.com"), User(id=2)])
        session.commit()
    refused = {
        "==": lambda: User.email == "a@example.com",
        "!=": lambda: User.email != "a@example.com",
        "reflected ==": lambda: "a@example.com" == User.email,  # noqa: SIM300
        "like": lambda: User.email.like("a%"),
        "contains": lambda: User.email.contains("a"),
        "in_": lambda: User.email.in_(["a@example.com"]),
        "bytes ==": lambda: User.photo == b"x",
        "json ==": lambda: User.profile == {"a": 1},
        "order": lambda: User.email.desc(),
        "lt": lambda: User.email < "b",
        "reverse operator": lambda: "prefix" + User.__table__.c.email,
    }
    for name, build_expression in refused.items():
        try:
            build_expression()
        except InvalidArgumentError as error:
            assert "IS NULL" in str(error)
        else:
            pytest.fail(f"{name} on an encrypted column was not refused")
    with Session(engine) as session:
        assert session.scalars(select(User.id).where(User.email.is_(None))).all() == [2]
        assert session.scalars(select(User.id).where(User.email.is_not(None))).all() == [1]
        assert session.scalars(select(User.id).where(User.email == None)).all() == [2]  # noqa: E711
        assert session.scalars(select(User.id).where(User.email != None)).all() == [1]  # noqa: E711
        assert session.scalars(select(User.id).where(User.id == 1)).all() == [
            1
        ]  # plain columns are unaffected


def test_an_encrypt_only_keyring_can_update(secret_key: SecretKey, tmp_path: Path) -> None:
    engine, User, _ = build(Keyring([secret_key]), tmp_path)
    with Session(engine) as session:
        session.add(User(id=1, email="first", backup_email="keep"))
        session.commit()
    producer_engine, ProducerUser, _ = build(Keyring([secret_key.public_key]), tmp_path)
    with producer_engine.begin() as conn:  # Core update: only binds
        conn.execute(update(ProducerUser).where(ProducerUser.id == 1).values(email="core update"))
    with Session(producer_engine) as session:  # ORM update without loading the encrypted columns
        user = session.get(ProducerUser, 1, options=[load_only(ProducerUser.id)])
        user.backup_email = "orm update"
        session.commit()
    with Session(engine) as session:
        user = session.get(User, 1)
        assert (user.email, user.backup_email) == ("core update", "orm update")


def test_model_repr_shows_no_plaintext(ring: Keyring, tmp_path: Path) -> None:
    engine, User, _ = build(ring, tmp_path)
    with Session(engine) as session:
        user = User(id=1, email="ada@example.com", photo=b"secret-bytes", profile={"k": "secret-json"})
        session.add(user)
        session.commit()
        text_form = repr(user) + str(user)
        assert "ada@example.com" not in text_form and "secret" not in text_form


def test_a_bind_failure_on_a_plain_column_never_puts_encrypted_plaintext_into_the_error(
    ring: Keyring, tmp_path: Path
) -> None:
    class Base(DeclarativeBase):
        pass

    class Record(Base):
        __tablename__ = "records"
        id: Mapped[int] = mapped_column(primary_key=True)
        ssn: Mapped[str | None] = mapped_column(EncryptedText(ring))
        meta: Mapped[Any] = mapped_column(EncryptedJSON(ring))
        when: Mapped[Any] = mapped_column(DateTime)

    engine = create_engine(f"sqlite:///{tmp_path / 'records.sqlite3'}")
    ENGINES.append(engine)
    Base.metadata.create_all(engine)
    secret = "123-45-6789"

    with Session(engine) as session:
        session.add(Record(ssn=secret, meta={"k": secret}, when="2026-01-01"))  # a str for a DateTime
        with pytest.raises(StatementError) as orm:
            session.commit()
    with engine.begin() as conn, pytest.raises(StatementError) as core:
        conn.execute(Record.__table__.insert(), [{"ssn": secret, "meta": {"k": secret}, "when": "yesterday"}])
    for error in (orm.value, core.value):
        assert isinstance(error.orig, TypeError)
        assert secret not in everything_said_about(error) and error.params is None
        assert "[SQL:" in str(error)  # the statement itself is still reported


def test_ciphertext_moves_between_rows_of_the_same_column_even_with_aad_extra(
    ring: Keyring, tmp_path: Path
) -> None:
    """The documented limitation (README): the AAD is per column, not per row."""
    engine, User, _ = build(ring, tmp_path)
    with Session(engine) as session:
        session.add_all([User(id=1, profile={"iban": "ALICE"}), User(id=2, profile={"iban": "MALLORY"})])
        session.commit()
    with engine.begin() as conn:
        stolen = conn.execute(text("select profile from users where id = 2")).scalar_one()
        conn.execute(text("update users set profile = :p where id = 1"), {"p": stolen})
    with Session(engine) as session:
        assert session.get(User, 1).profile == {"iban": "MALLORY"}


def test_the_hook_hides_bind_phase_parameters_on_every_engine_and_only_those(tmp_path: Path) -> None:
    """Documented (README): any bind-phase error loses its parameters, whatever the table."""
    engine = create_engine(f"sqlite:///{tmp_path / 'plain.sqlite3'}")  # no xwing-hpke column anywhere
    ENGINES.append(engine)
    plain = Table("plain", MetaData(), Column("id", Integer), Column("when", DateTime))
    plain.metadata.create_all(engine)
    with engine.begin() as conn, pytest.raises(StatementError) as bind:
        conn.execute(plain.insert(), [{"id": 7, "when": "not a datetime"}])
    assert bind.value.params is None and "not a datetime" not in str(bind.value)
    with engine.connect() as conn, pytest.raises(StatementError) as execute:
        conn.execute(text("select :n"), {"n": object()}).all()  # an execute-phase error keeps them
    assert execute.value.params is not None


@pytest.mark.parametrize("value", [{"a": ["\ud800" + PLAINTEXT]}, {"k" + PLAINTEXT + "\udcff": 1}])
def test_a_json_column_refuses_a_lone_surrogate_without_echoing_it(
    ring: Keyring, tmp_path: Path, value: Any
) -> None:
    engine, User, _ = build(ring, tmp_path)
    error = bind_failure(engine, User, profile=value)
    assert isinstance(error.orig, InvalidArgumentError)
    assert PLAINTEXT not in everything_said_about(error) and PLAINTEXT not in repr(error.orig.args)
    assert error.orig.__cause__ is None and error.orig.__context__ is None


@pytest.mark.parametrize("value", [{"k": {1, 2}}, {"n": float("nan")}])
def test_an_unserialisable_json_value_is_refused_without_chaining_the_original(
    ring: Keyring, tmp_path: Path, value: Any
) -> None:
    engine, User, _ = build(ring, tmp_path)
    error = bind_failure(engine, User, profile=value)
    assert isinstance(error.orig, InvalidArgumentError)
    assert error.orig.__cause__ is None and error.orig.__context__ is None


def test_a_text_column_refuses_a_lone_surrogate_without_echoing_or_chaining_it(
    ring: Keyring, tmp_path: Path
) -> None:
    engine, User, _ = build(ring, tmp_path)
    error = bind_failure(engine, User, email="\ud800" + PLAINTEXT)
    assert isinstance(error.orig, InvalidArgumentError)
    assert PLAINTEXT not in everything_said_about(error) and PLAINTEXT not in repr(error.orig.args)
    assert error.orig.__cause__ is None and error.orig.__context__ is None


def test_a_json_column_follows_the_shared_json_profile(ring: Keyring, tmp_path: Path) -> None:
    from xwing_hpke import _db

    engine, User, _ = build(ring, tmp_path)
    deep = lambda n: "[" * n + "null" + "]" * n  # noqa: E731
    with Session(engine) as session:
        session.add(User(id=1, profile=json.loads(deep(512))))
        session.commit()
    nest: Any = [None]
    for _ in range(512):
        nest = [nest]  # 513 deep
    error = bind_failure(engine, User, profile=nest)
    assert isinstance(error.orig, InvalidArgumentError)
    assert error.orig.__context__ is None and error.orig.__cause__ is None
    aad = _db.db_aad("users", "profile", ["tenant-1", 7])
    for plain, outcome in (
        (deep(513), InvalidFormatError),
        ('{"k":"first","k":"last"}', None),
        ("NaN", InvalidFormatError),
    ):
        token = ring.encrypt_text(plain.encode(), aad, _db.DB_CONTEXT)
        with engine.begin() as conn:
            conn.execute(text("update users set profile = :p where id = 1"), {"p": token})
        with Session(engine) as session:
            if outcome is None:
                assert session.get(User, 1).profile == {"k": "last"}
            else:
                with pytest.raises(outcome) as read:
                    session.get(User, 1)
                assert read.value.__context__ is None and read.value.__cause__ is None
