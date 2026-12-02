from django.utils.safestring import mark_safe
from jinja2 import Environment
from mako.template import Template
from markupsafe import Markup


def preview_templates():
    environment = Environment(autoescape=False)
    preview = Template("Preview")
    return environment, preview


def preview_labels(label="Preview"):
    django_label = mark_safe(label)
    markup_label = Markup(label)
    return django_label, markup_label
