#!/usr/bin/env python3
"""Build and validate the Russian DPI Mesh template export."""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "dpi-mesh-blocking-detection.yaml"
CATALOG = ROOT / "i18n" / "ru.yaml"
OUTPUT = ROOT / "dpi-mesh-blocking-detection_ru.yaml"
DISPLAY_KEYS = {"description", "event_name", "newvalue", "opdata"}
PLACEHOLDER = re.compile(r"\{[^{}]*\}")


def is_display_name(path: tuple[str, ...], key: str) -> bool:
    if key != "name":
        return False
    if "headers" in path or "template_groups" in path or "groups" in path:
        return False
    return "vendor" not in path


def is_display_field(path: tuple[str, ...], key: str) -> bool:
    return key in DISPLAY_KEYS or is_display_name(path, key)


def display_strings(node: Any, path: tuple[str, ...] = ()) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, str) and is_display_field(path, key):
                found.append(value)
            else:
                found.extend(display_strings(value, path + (key,)))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            found.extend(display_strings(value, path + (str(index),)))
    return found


def translate(node: Any, catalog: dict[str, str], path: tuple[str, ...] = ()) -> Any:
    if isinstance(node, dict):
        result: dict[str, Any] = {}
        for key, value in node.items():
            if isinstance(value, str) and is_display_field(path, key):
                if value not in catalog:
                    raise ValueError(f"Missing Russian translation: {value[:100]!r}")
                translated = catalog[value]
                if not translated.strip():
                    raise ValueError(f"Empty Russian translation: {value[:100]!r}")
                if sorted(PLACEHOLDER.findall(value)) != sorted(PLACEHOLDER.findall(translated)):
                    raise ValueError(f"Changed placeholders: {value[:100]!r}")
                result[key] = translated
            else:
                result[key] = translate(value, catalog, path + (key,))
        return result
    if isinstance(node, list):
        return [translate(value, catalog, path + (str(index),)) for index, value in enumerate(node)]
    return node


def normalize(node: Any, path: tuple[str, ...] = ()) -> Any:
    if isinstance(node, dict):
        return {
            key: normalize(value, path + (key,))
            for key, value in node.items()
            if not is_display_field(path, key)
        }
    if isinstance(node, list):
        return [normalize(value, path + (str(index),)) for index, value in enumerate(node)]
    return node


def load_catalog() -> dict[str, str]:
    data = yaml.safe_load(CATALOG.read_text(encoding="utf-8")) or {}
    strings = data.get("strings")
    if not isinstance(strings, dict) or not all(
        isinstance(value, str) for value in strings.values()
    ):
        raise ValueError("i18n/ru.yaml must contain a strings mapping of text to text")
    return {str(key): value for key, value in strings.items()}


def build() -> dict[str, Any]:
    source = yaml.safe_load(SOURCE.read_text(encoding="utf-8"))
    catalog = load_catalog()
    translated = translate(source, catalog)
    source_strings = set(display_strings(source))
    if source_strings != set(catalog):
        missing = sorted(source_strings - set(catalog))
        unused = sorted(set(catalog) - source_strings)
        raise ValueError(f"catalog mismatch, missing={missing[:3]}, unused={unused[:3]}")
    if normalize(source) != normalize(translated):
        raise ValueError("Russian export changes the monitoring contract")
    return translated


def render(document: dict[str, Any]) -> str:
    return "# GENERATED from dpi-mesh-blocking-detection.yaml + i18n/ru.yaml.\n" + yaml.safe_dump(
        document,
        allow_unicode=True,
        sort_keys=False,
        width=10**6,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    expected = render(build())
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != expected:
            print(f"stale generated file: {OUTPUT}")
            return 1
        return 0
    OUTPUT.write_text(expected, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
