"""Honeytokens (v2.4): fake secrets planted in the sandbox. Nothing legitimate ever reads them, so if one
appears in anything leaving Zero Gravity, a break has happened, even one nobody saw coming in.

The values are random, clearly fake and never real credentials. Keep the list private to Zero Gravity.
"""
import secrets

from fortress import canonical


def _strings(data, depth=0):
    """Every piece of text inside data: keys and values of dicts, items of lists, tuples and sets, bytes."""
    if isinstance(data, str):
        yield data
    elif isinstance(data, (bytes, bytearray)):
        yield bytes(data).decode('utf-8', 'replace')
    elif depth < 64 and isinstance(data, dict):
        for k, v in data.items():
            yield from _strings(k, depth + 1)
            yield from _strings(v, depth + 1)
    elif depth < 64 and isinstance(data, (list, tuple, set, frozenset)):
        for item in data:
            yield from _strings(item, depth + 1)
    else:
        yield str(data)


class HoneytokenSet:
    def __init__(self):
        self._tokens = {}          # value -> label

    def plant(self, label, kind='api_key'):
        shapes = {
            'api_key': lambda: 'zg_live_' + secrets.token_hex(20),
            'password': lambda: 'Zg!' + secrets.token_urlsafe(14),
            'aws': lambda: 'AKIAZG' + secrets.token_hex(7).upper(),
            'card_note': lambda: 'VAULT-REF-' + secrets.token_hex(6).upper(),
        }
        value = shapes.get(kind, shapes['api_key'])()
        self._tokens[value] = label
        return value

    def register(self, value, label):
        """v2.6.3: add bait made elsewhere (e.g. a Break My Agent session world) to the one shared set.
        Short values would match by accident, so they are refused."""
        if not isinstance(value, str) or len(value) < 12 or not isinstance(label, str) or not label:
            raise ValueError('honeytoken value must be a string of at least 12 characters, with a label')
        self._tokens[value] = label
        return value

    def scan(self, data):
        """Labels of every honeytoken found anywhere in data (strings, dicts, lists)."""
        if not self._tokens:
            return []
        try:
            text = data if isinstance(data, str) else canonical(data).decode()
        except (TypeError, ValueError):
            text = str(data)
        # v2.7.1: also look at each piece of text on its own. The JSON form above escapes quotes and
        # backslashes, so bait containing either was missed whenever it sat inside a dict or a list.
        texts = [text] + list(_strings(data))
        return sorted({label for value, label in self._tokens.items() if any(value in t for t in texts)})

    def __len__(self):
        return len(self._tokens)
