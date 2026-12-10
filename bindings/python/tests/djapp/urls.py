from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt

from .models import Person


@csrf_exempt
def people(request: HttpRequest) -> HttpResponse:
    if request.method == "POST":
        import json

        data = json.loads(request.body)
        person = Person.objects.create(name=data["name"], ssn=data["ssn"], profile=data.get("profile"))
        return JsonResponse({"id": person.pk}, status=201)
    return JsonResponse(
        {
            "people": [
                {"name": p.name, "ssn": p.ssn, "profile": p.profile} for p in Person.objects.order_by("pk")
            ]
        }
    )


def big(request: HttpRequest) -> HttpResponse:
    return JsonResponse({"data": "x" * 5000, "n": 1})


urlpatterns = [path("people/", people), path("big/", big)]
