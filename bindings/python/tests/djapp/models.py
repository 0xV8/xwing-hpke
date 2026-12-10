from django.db import models
from xwing_hpke.django import EncryptedBinaryField, EncryptedJSONField, EncryptedTextField


class Person(models.Model):
    name = models.CharField(max_length=50, default="")
    ssn = EncryptedTextField(null=True)
    photo = EncryptedBinaryField(null=True)
    profile = EncryptedJSONField(null=True)
    notes = EncryptedTextField(null=True)


class Tagged(models.Model):
    name = models.CharField(max_length=50, default="")
    secret = EncryptedTextField(null=True, aad_extra=["tenant-1", 7])
    doc = EncryptedJSONField(null=True, aad_extra=[b"raw"])
    blob = EncryptedBinaryField(null=True, aad_extra=["b"])
