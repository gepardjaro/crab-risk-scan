"""Inspect output expressions in Jinja HTML templates without loading or rendering templates."""
import re
from dataclasses import dataclass
from html.parser import HTMLParser

from .rules import Hit


MARKER = re.compile(r"\x00(\d+)\x00")
TAG = re.compile(r"<[^\s/>]+")
ATTRIBUTE = re.compile(r"""\s+([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?""")
QUERY_PREFIX = re.compile(r"/(?!/)[\w./-]*\?[\w-]+=")
JSON_ASSIGNMENT = re.compile(r"\s*(?:let|const|var)\s+\w+\s*=\s*\x00\d+\x00\s*;?\s*")
MESSAGES = {
    "raw": "Enable HTML autoescaping and remove raw-output overrides. Use forceescape to escape marked-up values.",
    "unquoted": "Quote the attribute and keep HTML attribute escaping enabled.",
    "event": "Bind a fixed event listener and pass the dynamic value as data.",
    "srcdoc": "Avoid populating srcdoc from dynamic HTML or sanitize the complete document.",
    "url": "Allowlist the destination scheme before rendering the URL in a quoted, escaped attribute.",
    "query": "URL-encode the query value and HTML-escape the complete quoted attribute.",
    "script": "Pass data as a standalone JSON value using Jinja's tojson filter.",
    "css": "Select a fixed CSS property and choose its value from a closed list.",
}


@dataclass
class Output:
    line: int
    filters: tuple[str, ...]
    autoescape: bool


class Contexts(HTMLParser):
    def __init__(self, outputs):
        super().__init__(convert_charrefs=False)
        self.outputs = outputs
        self.hits = []

    def report(self, context, output):
        self.hits.append(Hit("CRAB-JINJA-" + context.upper(), output.line, "medium", MESSAGES[context]))

    def expressions(self, text):
        for match in MARKER.finditer(text):
            start = len(self.hits)
            branches = self.outputs[int(match[1])]
            for output in branches:
                yield match, output
            if len(branches) > 1:
                # Both arms can point to the same warning on one expression.
                self.hits[start:] = dict.fromkeys(self.hits[start:])

    def handle_starttag(self, tag, attrs):
        raw = self.get_starttag_text()
        pos = TAG.match(raw).end()
        while attr := ATTRIBUTE.match(raw, pos):
            pos = attr.end()
            name = attr[1].lower()
            value = next((v for v in attr.groups()[1:] if v is not None), "")
            for match, output in self.expressions(value):
                if attr[4] is not None:
                    self.report("unquoted", output)
                elif name.startswith("on"):
                    self.report("event", output)
                elif name == "srcdoc":
                    self.report("srcdoc", output)
                elif name == "style":
                    self.report("css", output)
                elif name in ("href", "src"):
                    if QUERY_PREFIX.fullmatch(value, 0, match.start()):
                        if output.filters not in (("urlencode",), ("urlencode", "e"), ("urlencode", "escape")):
                            self.report("query", output)
                    else:
                        self.report("url", output)
                self.check_escape(output, double_quoted=attr[2] is not None)

    def check_escape(self, output, *, double_quoted=False):
        # Markup bypasses implicit escaping and the e filter. Marking an
        # already escaped value as safe preserves the encoded characters.
        explicitly_escaped = False
        marked_safe = False
        for name in output.filters:
            if name == "safe":
                marked_safe = True
            elif name == "tojson" and double_quoted:
                marked_safe = True
                explicitly_escaped = False
            elif name == "forceescape" or (name in ("e", "escape") and not marked_safe):
                explicitly_escaped = True
        if not explicitly_escaped and (marked_safe or not output.autoescape):
            self.report("raw", output)

    def handle_data(self, data):
        json_assignment = self.cdata_elem == "script" and JSON_ASSIGNMENT.fullmatch(data)
        for _, output in self.expressions(data):
            if self.cdata_elem == "script":
                # Only a complete JSON expression in a simple assignment is a control.
                if output.filters[-1:] != ("tojson",) or not json_assignment:
                    self.report("script", output)
            elif self.cdata_elem == "style":
                self.report("css", output)
            else:
                self.check_escape(output)


def inspect_jinja(source):
    from jinja2 import Environment, TemplateSyntaxError, nodes

    if "\x00" in source:
        raise ValueError("invalid template input")
    try:
        tree = Environment().parse(source)
    except TemplateSyntaxError as exc:
        raise ValueError("unsupported template syntax") from exc

    outputs, markup = [], []

    def alternatives(expr, autoescape, outer=()):
        # A conditional emits one value. Its test never reaches the output.
        value = expr
        filters = []
        while isinstance(value, nodes.Filter):
            filters.append(value.name)
            value = value.node
        chain = tuple(reversed(filters)) + outer
        if isinstance(value, nodes.CondExpr):
            yield from alternatives(value.expr1, autoescape, chain)
            if value.expr2 is not None:
                yield from alternatives(value.expr2, autoescape, chain)
        elif not (isinstance(value, nodes.Const) and all(f in ("e", "escape", "safe") for f in chain)):
            yield Output(expr.lineno, chain, autoescape)

    def visit(node, autoescape):
        if isinstance(node, nodes.ScopedEvalContextModifier):
            for option in node.options:
                if option.key == "autoescape":
                    autoescape = isinstance(option.value, nodes.Const) and option.value.value is True
        if isinstance(node, nodes.Output):
            for expr in node.nodes:
                if isinstance(expr, nodes.TemplateData):
                    markup.append(expr.data)
                else:
                    branches = list(alternatives(expr, autoescape))
                    if branches:
                        markup.append(f"\x00{len(outputs)}\x00")
                        outputs.append(branches)
                    else:
                        markup.append("literal")
        else:
            for child in node.iter_child_nodes():
                visit(child, autoescape)

    visit(tree, True)
    parser = Contexts(outputs)
    parser.feed("".join(markup))
    parser.close()
    return parser.hits
