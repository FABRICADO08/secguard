import re
from pathlib import Path


CSS = Path("frontend/css/shell.css").read_text(encoding="utf-8")


def _variables():
    blocks = re.findall(r":root\s*\{([^}]*)\}", CSS, re.DOTALL)
    assert blocks, "shared theme root variables must exist"
    return dict(re.findall(r"--([\w-]+)\s*:\s*(#[0-9a-fA-F]{6})", blocks[-1]))


def _rule(selector, required_property=None):
    blocks = re.findall(re.escape(selector) + r"\s*(?:,[^{}]*)?\s*\{([^}]*)\}", CSS, re.DOTALL)
    if required_property:
        blocks = [
            block for block in blocks
            if re.search(rf"{re.escape(required_property)}\s*:", block)
        ]
    assert blocks, f"missing CSS rule: {selector}"
    return blocks[-1]


def _color(rule, property_name):
    match = re.search(
        rf"{re.escape(property_name)}\s*:\s*(#[0-9a-fA-F]{{6}}|#[0-9a-fA-F]{{3}})",
        rule,
        re.IGNORECASE,
    )
    assert match, f"missing {property_name} color in rule: {rule}"
    value = match.group(1)
    if len(value) == 4:
        return "#" + "".join(character * 2 for character in value[1:])
    return value


def _luminance(color):
    channels = [int(color[index:index + 2], 16) / 255 for index in (1, 3, 5)]
    linear = [
        value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4
        for value in channels
    ]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(foreground, background):
    first = _luminance(foreground)
    second = _luminance(background)
    lighter, darker = max(first, second), min(first, second)
    return (lighter + 0.05) / (darker + 0.05)


def test_shared_theme_text_tokens_meet_wcag_aa():
    variables = _variables()
    pairs = (
        ("ink", "surface-muted"),
        ("ink-muted", "surface"),
        ("ink-muted", "surface-muted"),
        ("ink-faint", "surface"),
    )
    for foreground, background in pairs:
        assert _contrast(variables[foreground], variables[background]) >= 4.5


def test_navigation_text_and_interactive_states_meet_contrast():
    nav_background = _color(_rule(".nav"), "background")
    nav_group = _color(_rule(".nav__group"), "color")
    nav_link = _color(_rule(".nav__link"), "color")
    hover_rule = _rule(".nav__link:hover")
    active_rule = _rule(".nav__link.is-active")

    assert _contrast(nav_group, nav_background) >= 4.5
    assert _contrast(nav_link, nav_background) >= 4.5
    assert _contrast(_color(hover_rule, "color"), _color(hover_rule, "background")) >= 4.5
    assert _contrast(_color(active_rule, "color"), _color(active_rule, "background")) >= 4.5


def test_keyboard_focus_and_skip_link_meet_non_text_and_text_thresholds():
    focus_rule = _rule(".nav__link:focus-visible", "outline-color")
    active_background = _color(_rule(".nav__link.is-active"), "background")
    nav_background = _color(_rule(".nav"), "background")
    focus_color = _color(focus_rule, "outline-color")
    variables = _variables()
    skip_link = _rule(".skip-link", "background")

    assert _contrast(focus_color, nav_background) >= 3.0
    assert _contrast(focus_color, active_background) >= 3.0
    assert _contrast(variables["accent"], variables["surface-muted"]) >= 3.0
    assert _contrast(_color(skip_link, "color"), _color(skip_link, "background")) >= 4.5
