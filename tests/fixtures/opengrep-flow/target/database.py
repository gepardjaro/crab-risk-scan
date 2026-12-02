def relay(value):
    return value


def lookup(value):
    argument = relay(value)
    StubCursor().execute(argument)


class StubCursor:
    def execute(self, statement):
        pass
