"""Run from IDA's File > Script file menu to export address names."""

import re
from pathlib import Path
from runpy import run_path
from tempfile import NamedTemporaryFile

import ida_auto
import ida_bytes
import ida_funcs
import ida_idaapi
import ida_nalt
import ida_name
import ida_segment
import idautils


def is_decorated_thunk_name(address, name):
    """Whether name is IDA's j_<target> or <target>_<N> spelling on a thunk.

    IDA cannot reuse a name, so a second stub for an import such as malloc
    becomes malloc_0. Other tools name every stub after the import itself.
    """
    func = ida_funcs.get_func(address)
    if func is None or func.start_ea != address or not func.flags & ida_funcs.FUNC_THUNK:
        # A direct jump that IDA has not made a thunk function can still have an imported j_<target> name.
        if not name.startswith("j_") or ida_bytes.get_byte(address) != 0xE9:
            return False
        displacement = int.from_bytes(ida_bytes.get_bytes(address + 1, 4) or b"", "little", signed=True)
        target_name = ida_name.get_name(address + 5 + displacement)
        return bool(target_name) and name == "j_" + target_name
    target, pointer = ida_funcs.calc_thunk_func_target(func)
    reference = target if target != ida_idaapi.BADADDR else pointer
    if reference == ida_idaapi.BADADDR:
        return False
    target_name = ida_name.get_name(reference)
    if target_name.startswith("__imp_"):
        target_name = target_name[len("__imp_"):]
    if not target_name or name == target_name:
        return False
    return re.fullmatch(rf"(?:j_)*{re.escape(target_name)}(?:_[0-9]+)?", name) is not None


def is_default_name(address, name):
    flags = ida_bytes.get_flags(address)
    if not ida_bytes.has_name(flags):
        return True
    # IDA's placeholder for an unidentified library function, even when imported as a user name.
    if re.fullmatch(r"unknown_libname_[0-9]+", name):
        return True
    if ida_bytes.has_auto_name(flags):
        if ida_bytes.is_strlit(flags) or re.fullmatch(r"nullsub_[0-9]+", name):
            return True
    if is_decorated_thunk_name(address, name):
        return True

    # IDA stores switch labels as regular names. Their suffix is the address
    # of the switch instruction, which is different from the labelled address.
    label = re.fullmatch(r"(def|jpt)_([0-9a-fA-F]+)", name)
    if label is None:
        return False
    switch_address = int(label[2], 16)
    if switch_address >= ida_idaapi.BADADDR:
        return False
    switch = ida_nalt.get_switch_info(switch_address)
    if switch is None:
        return False
    return address == (switch.defjump if label[1] == "def" else switch.jumps)


def export_ida_names():
    if ida_segment.get_segm_qty() == 0:
        raise RuntimeError("Open an analysis database before exporting names.")
    if ida_auto.is_auto_enabled() and not ida_auto.auto_wait():
        return

    directory = Path(__file__).resolve().parent
    output = directory.parent / "names.tsv"
    excluded = set((directory / "excluded_names.txt").read_text(encoding="utf-8").splitlines())
    base = ida_nalt.get_imagebase()
    baseline = run_path(str(directory / "names_tsv.py"))["read_names"](output) if output.exists() else {}
    names = dict(idautils.Names())
    # A non-default function name can be hidden from IDA's name list.
    for address in idautils.Functions():
        if address not in names and ida_bytes.has_name(ida_bytes.get_flags(address)):
            names[address] = ida_funcs.get_func_name(address)

    count = 0
    temp_path = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                dir=output.parent, delete=False) as tsv:
            temp_path = Path(tsv.name)
            tsv.write("rva\tname\n")
            for address, name in sorted(names.items()):
                if address < base or not name or name in excluded:
                    continue
                if is_default_name(address, name):
                    continue
                if ida_segment.get_segm_num(address) < 0:
                    continue
                if ida_segment.is_spec_ea(address) and baseline.get(address - base) != name:
                    continue
                name = (name.replace("\\", "\\\\").replace("\t", "\\t")
                        .replace("\r", "\\r").replace("\n", "\\n"))
                tsv.write(f"0x{address - base:016x}\t{name}\n")
                count += 1
        temp_path.replace(output)
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()

    print(f"Exported {count} names to {output} (image base 0x{base:x})")


if __name__ == "__main__":
    export_ida_names()
