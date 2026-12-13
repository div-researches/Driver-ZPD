from io import StringIO
from pathlib import Path
import tokenize


ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT.parent / "code.tex"


# @ref: https://datafireball.com/2019/11/28/python-remove-comment/
def strip_comments(code: str) -> str:
    lines = code.splitlines(keepends=True)

    for token in tokenize.generate_tokens(StringIO(code).readline):
        if token.type != tokenize.COMMENT:
            continue

        row, col = token.start
        line = lines[row - 1]
        ending = line[len(line.rstrip("\r\n")):]

        lines[row - 1] = line[:col].rstrip() + ending

    return "".join(lines)


def compact(code: str) -> str:
    return "\n".join(
        line.rstrip()
        for line in code.splitlines()
        if line.strip()
    )


def minted(code: str, size: str, stretch: float) -> str:
    return f"""\
\\begin{{minted}}[
fontsize=\\{size},
baselinestretch={stretch},
breaklines,
breakanywhere,
tabsize=2
]{{python}}
{code}
\\end{{minted}}"""


def render(path: Path) -> str:
    code = compact(strip_comments(path.read_text(encoding="utf-8")))
    name = path.relative_to(ROOT).as_posix()

    if len(code.splitlines()) <= 70: # хз вродь норм
        listing = minted(code, "footnotesize", 0.9)
    else:
        listing = f"""\
\\setlength{{\\columnsep}}{{0.6cm}}
\\begin{{multicols}}{{2}}
{minted(code, "scriptsize", 0.72)}
\\end{{multicols}}"""

    return f"""\
\\clearpage
\\subsection*{{\\texttt{{\\detokenize{{Viss kods:}}}}}}

{listing}"""


files = (
    path
    for path in sorted(ROOT.rglob("*.py"))
    if path.resolve() != Path(__file__).resolve()
)

OUTPUT.write_text(
    "\n\n".join(map(render, files)) + "\n",
    encoding="utf-8",
)