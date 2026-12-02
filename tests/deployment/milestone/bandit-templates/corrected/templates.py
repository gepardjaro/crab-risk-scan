from django.utils.html import escape as django_escape
from jinja2 import Environment
from markupsafe import escape


def preview_templates():
    environment = Environment(autoescape=True)
    preview = environment.from_string("Preview")
    return environment, preview


def preview_labels(label="Preview"):
    django_label = django_escape(label)
    markup_label = escape(label)
    return django_label, markup_label
