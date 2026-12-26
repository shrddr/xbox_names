"""Heuristics for distinguishing known names from numeric placeholders."""

import re

# True for partial, False for full. Key by name so a rename drops an old exception.
OVERRIDES = {}
SLOT = re.compile(r"_(?:q|vf|vfunc|virtual)(?:0x)?[0-9a-fA-F]+(?:_|$)")
HASH = re.compile(
    r"(?:^|_)(?:0x)?[0-9A-Fa-f]{6,16}(?:_|$)|[a-z][0-9A-F]{7,10}(?=$|_|[A-Z][a-z])"
)
ECS = re.compile(r"ECS_\w*?[CG][0-9A-F]{2}(?:$|_|[A-Z][a-z])")
# Tokens seen in class names, methods and global variables. Allow hex offsets
# starting with letters (OffsetE0Record), stopping at the next CamelCase word.
ID = re.compile(
    r"(?:Offset|Field|Sub|Slot|DataFile(?:Type)?|Kind|Handler|Listener|Mode|Phase[s]?|"
    r"Structure|Section(?:Header)?|Table|Usage|Component|SrvData|Pass|Class|Type|"
    r"Block|Dword|Scalar|Flag|Object|Constants|Registry|Option|Buffer|Queue|CbvData|Tunable|TaskList)"
    r"(?:0x)?[0-9A-F]+?(?=$|_|[A-Z][a-z])"
)
HEX_OFFSET = re.compile(r"(?<=[a-z])[A-F0-9]{3,6}?(?=$|_|[A-Z][a-z])")
OPERAND = re.compile(
    r"^(?:j_)?(?:call_virtual|call_vfunc|return|store|load|get|set|test|zero|copy|add|sub|is)_"
)


def classify(name):
    """Return (is_partial, evidence). A number alone is insufficient evidence."""
    if name in OVERRIDES:
        return OVERRIDES[name], "manual override"
    if name.startswith(("?", "__IMPORT_DESCRIPTOR_")):
        return False, "linker symbol"
    if OPERAND.match(name):
        return False, "helper operands"
    s = name.removeprefix("g_")
    if SLOT.search(s):
        return True, "virtual slot"
    if ECS.search(s):
        return True, "ECS identifier"
    if HASH.search(s):
        return True, "hash or address"
    # BC7 defines block modes 0 through 7 by number.
    s = re.sub(r"(?i:BC7)Mode[0-7](?=Block|_|$)", "Bc7Mode", s)
    for m in ID.finditer(s):
        if any(c.isdigit() for c in m[0]):
            return True, "numeric identifier"
    for token in HEX_OFFSET.findall(s):
        if token.startswith("D3D"):
            continue
        if not token.isdecimal() and any(c.isdigit() for c in token):
            return True, "hex offset"
    if re.search(r"[0-9]{3,}(?:AtExit|AtShutdown)$", s):
        return True, "numeric cleanup target"
    # ADD and DEAD are ordinary words in script names. Require a digit or
    # explicit hex prefix for short tokens, preserving all-letter long hashes.
    if re.search(r"_(?:0x|(?=[A-F]*[0-9]))[0-9A-F]{3,5}(?:_|$)", s):
        return True, "numeric suffix"
    return False, "no placeholder detected"
