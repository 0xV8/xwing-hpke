"""SQLAlchemy app (impl py-sqlalchemy). Run: python db_sqlalchemy.py --db f.db write --rows 3 --tag T | read"""
import argparse
import json
import sys

from xwing_hpke import XWingHPKEError
from xwing_hpke.sqlalchemy import EncryptedJSON, EncryptedText
from sqlalchemy import Integer, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

DDL = "CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, profile TEXT)"


class Base(DeclarativeBase):
    pass


class Person(Base):
    __tablename__ = "people"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str | None] = mapped_column(Text)
    ssn: Mapped[str | None] = mapped_column(EncryptedText())  # keyring from XWING_HPKE_KEYS
    profile = mapped_column(EncryptedJSON())


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    w.add_argument("--rows", type=int, required=True)
    w.add_argument("--tag", required=True)
    sub.add_parser("read")
    a = p.parse_args()
    try:
        engine = create_engine(f"sqlite:///{a.db}", hide_parameters=True)
        with engine.begin() as con:
            con.exec_driver_sql(DDL)
        with Session(engine) as s:
            if a.cmd == "write":
                for i in range(a.rows):
                    s.add(Person(name=f"{a.tag}-{i}", ssn=f"{a.tag}-ssn-{i}", profile={"impl": a.tag, "i": i}))
                s.commit()
                print(json.dumps({"impl": "py-sqlalchemy", "wrote": a.rows}))
            else:
                rows = [
                    {"id": r.id, "name": r.name, "ssn": r.ssn, "profile": r.profile}
                    for r in s.query(Person).order_by(Person.id)
                ]
                print(json.dumps(rows))
    except XWingHPKEError as e:
        print(f"error: {e.code}", file=sys.stderr)
        sys.exit(1)


main()
