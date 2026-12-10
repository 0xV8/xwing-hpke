"""The one JSON profile (Contract 02 section A): shared by ``Keyring`` and the ORM columns.

- UTF-8 text, no NaN and no infinities, in both directions.
- Nesting deeper than ``MAX_DEPTH`` is refused: ``InvalidArgumentError`` when writing,
  ``InvalidFormatError`` when reading. The depth is measured without recursion, so Python's own
  recursion limit never decides the outcome.
- Duplicate member names: the last one wins (what ``json.loads`` does).
- An error never echoes the input and never chains the original exception: each one is raised after
  its ``except`` block, because the chained exceptions (``UnicodeEncodeError``, ``JSONDecodeError``)
  hold the whole document.
"""

from __future__ import annotations

import json
from typing import Any, NoReturn

from .errors import InvalidArgumentError, InvalidFormatError

MAX_DEPTH = 512


def too_deep(value: Any) -> bool:
    """True if arrays and objects nest deeper than ``MAX_DEPTH`` (iterative; a cycle counts as too deep)."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            children = list(item.values())
        elif isinstance(item, list | tuple):
            children = list(item)
        else:
            continue
        if depth > MAX_DEPTH:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def _refuse_constant(name: str) -> NoReturn:
    raise ValueError(name)  # NaN, Infinity and -Infinity are not JSON


def dumps(value: Any) -> bytes:
    """Compact UTF-8 JSON for ``value``, or ``InvalidArgumentError``."""
    failure = ""
    document = b""
    if too_deep(value):
        failure = f"nesting is deeper than {MAX_DEPTH}"
    else:
        try:
            document = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode(
                "utf-8"
            )
        except UnicodeEncodeError:
            failure = "text is not valid UTF-8"  # a lone surrogate somewhere in the value
        except (TypeError, ValueError, RecursionError) as error:
            # only the class: the message can quote the value
            failure = f"value is not JSON serializable ({type(error).__name__})"
    if failure:
        raise InvalidArgumentError(failure)
    return document


def loads(plain: bytes) -> Any:
    """The value of authentic UTF-8 JSON text, or ``InvalidFormatError``."""
    failure = ""
    value: Any = None
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError:
        failure = "stored value is not UTF-8 text"
    else:
        try:
            value = json.loads(text, parse_constant=_refuse_constant)
        except RecursionError:
            failure = f"nesting is deeper than {MAX_DEPTH}"
        except ValueError:  # JSONDecodeError, a refused constant, an integer with too many digits
            failure = "stored value is not valid JSON"
        else:
            if too_deep(value):
                failure = f"nesting is deeper than {MAX_DEPTH}"
    if failure:
        raise InvalidFormatError(failure)
    return value
