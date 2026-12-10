"""Django on gunicorn behind the WSGI middleware (impl py-django).
Run: gunicorn -b 127.0.0.1:8080 django_server:application"""
import json

import django
from common import middleware_options
from django.conf import settings

settings.configure(
    DEBUG=False, ALLOWED_HOSTS=["*"], SECRET_KEY="e2e-not-a-secret", ROOT_URLCONF=__name__,
    MIDDLEWARE=[], DATABASES={}, USE_TZ=True,
)
django.setup()

from django.core.wsgi import get_wsgi_application  # noqa: E402
from django.http import HttpResponse, JsonResponse  # noqa: E402
from django.urls import path  # noqa: E402
from xwing_hpke.wsgi import XWingHPKEMiddleware  # noqa: E402

IMPL = "py-django"


def healthz(request):
    return HttpResponse("ok", content_type="text/plain")


def echo(request):
    if request.method == "POST":
        body = request.body
        return JsonResponse({"echo": json.loads(body), "server": IMPL, "len": len(body)})
    return JsonResponse({"query": request.GET.dict(), "server": IMPL})


urlpatterns = [path("healthz", healthz), path("echo", echo)]
application = XWingHPKEMiddleware(get_wsgi_application(), **middleware_options())
