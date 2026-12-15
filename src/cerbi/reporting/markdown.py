"""Readable Markdown rendering of existing statements and evidence references."""

import html


def text(value: object) -> str:
    value = html.escape(str(value), quote=False)
    for char in ("\\", "`", "*", "_", "[", "]", "|", "#", ">"):
        value = value.replace(char, "\\" + char)
    return value.replace("\r", "").replace("\n", "<br>")


def table(rows: list[dict], columns: tuple[str, ...]) -> str:
    if not rows:
        return "No submitted entries. Evidence or human review may still be required.\n"
    output = ["| " + " | ".join(text(c.replace("_", " ")) for c in columns) + " |",
              "| " + " | ".join("---" for _ in columns) + " |"]
    for row in rows:
        output.append("| " + " | ".join(text("unknown" if row.get(c) is None else row[c]) for c in columns) + " |")
    return "\n".join(output) + "\n"


def details(value: object, depth: int = 0) -> str:
    """Render structured review facts as labeled nested lists, without inventing prose."""
    indent = "  " * depth
    if isinstance(value, dict):
        output = []
        for key, item in value.items():
            label = text(key.replace("_", " "))
            if isinstance(item, (list, dict)) and item:
                output.append(f"{indent}- **{label}**:\n" + details(item, depth + 1))
            else:
                output.append(f"{indent}- **{label}**: {text('unknown / not submitted' if item is None else item)}\n")
        return "".join(output)
    if isinstance(value, list):
        return "".join(f"{indent}- Entry {i}\n" + details(item, depth + 1) if isinstance(item, dict)
                       else f"{indent}- {text(item)}\n" for i, item in enumerate(value, 1)) or f"{indent}- No submitted entries.\n"
    return f"{indent}- {text(value)}\n"


def report(title: str, sections: list[tuple[str, object]], *, demo: bool) -> bytes:
    output = [f"# {title}\n\n", "**SYNTHETIC DEMONSTRATION — no actual laboratory findings or human approval.**\n\n" if demo
              else "Investigation report; processing success does not establish academic completion or owner approval.\n\n"]
    for heading, body in sections:
        output.append(f"## {heading}\n\n")
        output.append(body if isinstance(body, str) else details(body))
        output.append("\n")
    return "".join(output).encode("utf-8")
