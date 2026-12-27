"""UiAutomator / Appium UI hierarchy parsing (the same attributes appear in `uiautomator dump` and in the Appium page source)."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")


@dataclass
class UiNode:
    cls: str
    resource_id: str = ""
    text: str = ""
    desc: str = ""
    package: str = ""
    bounds: tuple[int, int, int, int] = (0, 0, 0, 0)
    clickable: bool = False
    enabled: bool = True
    focusable: bool = False
    scrollable: bool = False
    checkable: bool = False
    checked: bool = False
    password: bool = False
    depth: int = 0
    parent: int = -1  # index of the parent in the node list
    index: int = 0
    children: list[int] = field(default_factory=list)

    @property
    def width(self) -> int:
        return max(0, self.bounds[2] - self.bounds[0])

    @property
    def height(self) -> int:
        return max(0, self.bounds[3] - self.bounds[1])

    @property
    def center(self) -> tuple[int, int]:
        return (self.bounds[0] + self.bounds[2]) // 2, (self.bounds[1] + self.bounds[3]) // 2

    @property
    def testid(self) -> str:
        """React Native `testID` is exposed as the resource-id (without package prefix); fall back to the content description."""
        rid = self.resource_id.split(":id/")[-1] if self.resource_id else ""
        return rid or self.desc

    @property
    def label(self) -> str:
        return self.text or self.desc

    @property
    def is_input(self) -> bool:
        return self.cls.endswith("EditText")


def _b(v: str | None) -> bool:
    return (v or "").lower() == "true"


def parse_hierarchy(xml: str) -> list[UiNode]:
    """Flat list in document order. Elements without bounds (the root <hierarchy>) are skipped."""
    root = ET.fromstring(xml)
    nodes: list[UiNode] = []

    def walk(el: ET.Element, depth: int, parent: int) -> None:
        idx = parent
        m = BOUNDS_RE.fullmatch(el.get("bounds", "")) if el.get("bounds") else None
        if m:
            n = UiNode(
                cls=el.get("class") or el.tag,
                resource_id=el.get("resource-id", ""),
                text=el.get("text", ""),
                desc=el.get("content-desc", ""),
                package=el.get("package", ""),
                bounds=(int(m[1]), int(m[2]), int(m[3]), int(m[4])),
                clickable=_b(el.get("clickable")),
                enabled=el.get("enabled") is None or _b(el.get("enabled")),
                focusable=_b(el.get("focusable")),
                scrollable=_b(el.get("scrollable")),
                checkable=_b(el.get("checkable")),
                checked=_b(el.get("checked")),
                password=_b(el.get("password")),
                depth=depth,
                parent=parent,
                index=len(nodes),
            )
            nodes.append(n)
            idx = n.index
            if parent >= 0:
                nodes[parent].children.append(idx)
        for ch in el:
            walk(ch, depth + (1 if m else 0), idx)

    walk(root, 0, -1)
    return nodes


def screen_size(nodes: list[UiNode]) -> tuple[int, int]:
    """Display size from the root node (the largest bounds)."""
    if not nodes:
        return 0, 0
    r = max(nodes, key=lambda n: n.width * n.height)
    return r.bounds[2], r.bounds[3]


def screen_signature(nodes: list[UiNode], activity: str = "") -> str:
    """Stable id of a screen: ids/classes/static labels of interactive nodes (dynamic text of inputs is excluded)."""
    parts = [activity]
    for n in nodes:
        if n.clickable or n.is_input or n.testid:
            parts.append(f"{n.cls}|{n.testid}|{'' if n.is_input else n.text[:30]}")
    return hashlib.sha1("\n".join(parts).encode()).hexdigest()[:12]  # noqa: S324 - identifier, not security


def find(nodes: list[UiNode], testid: str) -> UiNode | None:
    for n in nodes:
        if n.testid == testid:
            return n
    return None


def px_to_dp(px: float, density_dpi: int) -> float:
    return px * 160.0 / density_dpi if density_dpi else float(px)
