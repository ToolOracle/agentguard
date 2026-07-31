import ast
from collections import Counter
from pathlib import Path

import server


def test_no_duplicate_top_level_functions():
    source = Path("server.py").read_text(encoding="utf-8")
    tree = ast.parse(source)

    names = [
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]

    duplicates = {
        name: count
        for name, count in Counter(names).items()
        if count > 1
    }

    assert duplicates == {}


def test_registered_tool_names_are_unique():
    names = [tool["name"] for tool in server.TOOLS]

    assert len(names) == len(set(names))
