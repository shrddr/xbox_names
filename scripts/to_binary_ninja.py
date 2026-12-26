"""Run from Binary Ninja's File > Run Script menu to apply names.tsv."""

from pathlib import Path
from runpy import run_path

from binaryninja.demangle import demangle_generic
from binaryninja.enums import SymbolType
from binaryninja.types import Symbol

OVERWRITE_EXISTING = False
# Also name unnamed jump thunks j_<target>, as IDA does. The exporter skips these names.
NAME_JUMP_THUNKS = True


def same_name(view, current, name):
    """Whether the existing symbol is the requested name, possibly in demangled form."""
    existing = {current.raw_name, current.short_name, current.full_name}
    if name in existing:
        return True
    if view.arch is None:
        return False
    for simplify in (False, True):
        try:
            _, parts = demangle_generic(view.arch, name, view, simplify)
        except Exception:
            return False
        if parts == [name]:
            return False
        if "::".join(parts) in existing:
            return True
    return False


def apply_name(view, address, name, current):
    if current is None:
        kind = SymbolType.FunctionSymbol if view.get_functions_at(address) else SymbolType.DataSymbol
        new_symbol = Symbol(kind, address, name)
    elif current.type == SymbolType.ImportAddressSymbol:
        new_symbol = Symbol(SymbolType.DataSymbol, address, name, binding=current.binding, ordinal=current.ordinal)
    elif current.type == SymbolType.ImportedFunctionSymbol:
        # At an import stub, Binary Ninja shows the symbol with the lowest type value,
        # so a second ImportedFunctionSymbol never replaces the import's own name.
        new_symbol = Symbol(SymbolType.FunctionSymbol, address, name)
    else:
        new_symbol = Symbol(current.type, address, name, binding=current.binding,
                            namespace=current.namespace, ordinal=current.ordinal)

    # Replace the active user symbol while leaving automatic symbols available to analysis.
    replace_user_symbol = current is not None and not current.auto
    if replace_user_symbol:
        view.undefine_user_symbol(current)
    view.define_user_symbol(new_symbol)
    active = view.get_symbol_at(address)
    if active is not None and active.raw_name == name:
        return True

    view.undefine_user_symbol(new_symbol)
    if replace_user_symbol:
        view.define_user_symbol(current)
    return False


def name_jump_thunks(view, is_default_symbol):
    """Name functions that start with a direct jump after the function they jump to.

    Binary Ninja can merge a thunk with its target, and then it never derives this name.
    The names are automatic symbols, so they are not exported and a user name replaces them.
    """
    if view.arch is None or view.arch.name not in {"x86", "x86_64"}:
        return 0
    mask = (1 << (8 * view.arch.address_size)) - 1
    jumps = {}
    for function in view.functions:
        code = view.read(function.start, 5)
        if len(code) == 5 and code[0] == 0xE9:
            displacement = int.from_bytes(code[1:], "little", signed=True)
            jumps[function.start] = (function.start + 5 + displacement) & mask

    def has_name(address):
        symbol = view.get_symbol_at(address)
        return symbol is not None and not is_default_symbol(view, symbol)

    named = 0
    for address, target in jumps.items():
        current = view.get_symbol_at(address)
        if current is not None and (not current.auto or has_name(address)):
            continue
        prefix = "j_"
        visited = {address}
        while target in jumps and target not in visited and not has_name(target):
            visited.add(target)
            target = jumps[target]
            prefix += "j_"
        if not has_name(target):
            continue
        name = prefix + view.get_symbol_at(target).raw_name
        if current is not None and current.raw_name == name:
            continue
        # Equal symbols are ranked by name, so a stale j_sub_<address> could hide the new one.
        for symbol in view.get_symbols(address, 1):
            if symbol.auto and symbol.type == SymbolType.FunctionSymbol and symbol.raw_name.startswith("j_"):
                view.undefine_auto_symbol(symbol)
        view.define_auto_symbol(Symbol(SymbolType.FunctionSymbol, address, name))
        named += 1
    return named


def import_binary_ninja_names(view):
    if view is None:
        raise RuntimeError("Open a binary view before importing names.")

    directory = Path(__file__).resolve().parent
    read_names = run_path(str(directory / "names_tsv.py"))["read_names"]
    names = read_names(directory.parent / "names.tsv")
    is_default_symbol = run_path(str(directory / "from_binary_ninja.py"))["is_default_symbol"]
    base = view.image_base
    applied = unchanged = skipped = replaced_auto = 0

    with view.undoable_transaction():
        for rva, name in names.items():
            address = base + rva
            if address >= 1 << 64 or view.get_segment_at(address) is None:
                print(f"Skipped RVA 0x{rva:x}: outside the mapped image")
            else:
                current = view.get_symbol_at(address)
                if current is not None and current.raw_name == name and not current.auto:
                    unchanged += 1
                    continue
                if current is not None and current.type in {SymbolType.ExternalSymbol, SymbolType.LocalLabelSymbol}:
                    print(f"Skipped RVA 0x{rva:x}: existing symbol is external or function-local")
                elif current is not None and current.raw_name == name:
                    # Store a matching automatic name as a user name, so the exporter
                    # treats it as reviewed rather than as a signature guess.
                    if apply_name(view, address, name, current):
                        unchanged += 1
                        continue
                    print(f"Skipped RVA 0x{rva:x}: Binary Ninja could not apply the name {name!r}")
                # Names that Binary Ninja assigned automatically give way to reviewed names.
                # A user name in demangled form is replaced by the mangled one, which
                # Binary Ninja still displays demangled.
                elif (current is not None and not current.auto and not OVERWRITE_EXISTING
                      and not same_name(view, current, name) and not is_default_symbol(view, current)):
                    print(f"Skipped RVA 0x{rva:x}: existing name {current.raw_name!r}, requested {name!r}")
                elif apply_name(view, address, name, current):
                    applied += 1
                    if current is not None and current.auto and not is_default_symbol(view, current):
                        replaced_auto += 1
                    continue
                else:
                    print(f"Skipped RVA 0x{rva:x}: Binary Ninja could not apply the name {name!r}")
            skipped += 1

    print(f"Applied {applied} names ({replaced_auto} over Binary Ninja's automatic names), "
          f"{unchanged} already matched, {skipped} skipped (image base 0x{base:x})")
    if NAME_JUMP_THUNKS:
        print(f"Named {name_jump_thunks(view, is_default_symbol)} jump thunks after their targets")


if __name__ == "__main__":
    import_binary_ninja_names(globals().get("bv"))
