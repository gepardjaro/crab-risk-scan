from database import lookup


def request_term(request):
    return request.args.get("term")


def handle(request):
    term = request_term(request)
    lookup(term)
