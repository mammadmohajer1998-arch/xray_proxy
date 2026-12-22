from __future__ import annotations

from typing import Any

try:
    import orjson as _orjson  # type: ignore[import-not-found]

    HAS_ORJSON: bool = True
    OPT_INDENT_2: int = _orjson.OPT_INDENT_2

    def loads(data: bytes | bytearray | memoryview | str) -> Any:
        return _orjson.loads(data)

    def dumps(obj: Any, *, option: int = 0) -> bytes:
        return _orjson.dumps(obj, option=option)

except ImportError:
    import json as _json

    HAS_ORJSON = False
    OPT_INDENT_2 = 1

    def loads(data: bytes | bytearray | memoryview | str) -> Any:
        if isinstance(data, memoryview):
            data = data.tobytes()
        return _json.loads(data)

    def dumps(obj: Any, *, option: int = 0) -> bytes:
        if option & OPT_INDENT_2:
            return _json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")
        return _json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
