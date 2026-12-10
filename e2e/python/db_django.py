"""Django ORM app (impl py-django-orm). Run: python db_django.py --db f.db write --rows 3 --tag T | read"""
import argparse
import json
import sys

import django
from django.conf import settings
from xwing_hpke import XWingHPKEError

DDL = "CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, profile TEXT)"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    w.add_argument("--rows", type=int, required=True)
    w.add_argument("--tag", required=True)
    sub.add_parser("read")
    a = p.parse_args()
    settings.configure(
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": a.db}},
        INSTALLED_APPS=[], USE_TZ=True, DEFAULT_AUTO_FIELD="django.db.models.AutoField",
    )
    django.setup()
    from django.db import connection, models
    from xwing_hpke.django import EncryptedJSONField, EncryptedTextField

    class Person(models.Model):
        id = models.AutoField(primary_key=True)
        name = models.TextField(null=True)
        ssn = EncryptedTextField(null=True)  # keyring from XWING_HPKE_KEYS
        profile = EncryptedJSONField(null=True)

        class Meta:
            app_label = "e2e"
            db_table = "people"

    try:
        with connection.cursor() as cur:
            cur.execute(DDL)
        if a.cmd == "write":
            for i in range(a.rows):
                Person.objects.create(name=f"{a.tag}-{i}", ssn=f"{a.tag}-ssn-{i}", profile={"impl": a.tag, "i": i})
            print(json.dumps({"impl": "py-django-orm", "wrote": a.rows}))
        else:
            rows = [
                {"id": r.id, "name": r.name, "ssn": r.ssn, "profile": r.profile}
                for r in Person.objects.order_by("id")
            ]
            print(json.dumps(rows))
    except XWingHPKEError as e:
        print(f"error: {e.code}", file=sys.stderr)
        sys.exit(1)


main()
