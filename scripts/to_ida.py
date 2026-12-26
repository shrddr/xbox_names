"""Run from IDA's File > Script file menu to apply names.tsv."""

from pathlib import Path
from runpy import run_path

import ida_auto
import ida_bytes
import ida_idaapi
import ida_name
import ida_nalt
import ida_segment
import ida_undo

OVERWRITE_EXISTING = False


def import_thunk_slot(address, name, slots):
    """Before analysis, IDA can give the IAT slot the thunk's bare name."""
    owner = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    if owner not in slots or ida_name.get_name(owner) != name:
        return None
    # Only move the label for a direct x64 jmp [rip + disp32] to that exact slot.
    jump = address + (ida_bytes.get_byte(address) == 0x48)
    if ida_bytes.get_bytes(jump, 2) != b"\xff\x25":
        return None
    disp = int.from_bytes(ida_bytes.get_bytes(jump + 2, 4) or b"", "little", signed=True)
    return owner if jump + 6 + disp == owner else None


def import_ida_names():
    if ida_segment.get_segm_qty() == 0:
        raise RuntimeError("Open an analysis database before importing names.")

    directory = Path(__file__).resolve().parent
    read_names = run_path(str(directory / "names_tsv.py"))["read_names"]
    names = read_names(directory.parent / "names.tsv")
    is_default_name = run_path(str(directory / "from_ida.py"))["is_default_name"]
    if ida_auto.is_auto_enabled() and not ida_auto.auto_wait():
        return

    base = ida_nalt.get_imagebase()
    slots = {}

    def collect(ea, imported, ordinal):
        slots[ea] = imported
        return True

    for module in range(ida_nalt.get_import_module_qty()):
        ida_nalt.enum_import_names(module, collect)

    applied = unchanged = skipped = 0
    undo_attempted = False
    for rva, name in names.items():
        address = base + rva
        imported = slots.get(address)
        verified = imported is not None and name == "__imp_" + imported
        if (address >= ida_idaapi.BADADDR or ida_segment.get_segm_num(address) < 0
                or (ida_segment.is_spec_ea(address) and not verified)):
            print(f"Skipped RVA 0x{rva:x}: outside the mapped image")
        else:
            current = ida_name.get_name(address)
            if current == name:
                unchanged += 1
                continue
            # IDA may use the bare import name when there is no separate thunk.
            if (current and not OVERWRITE_EXISTING and not (verified and current == imported)
                    and not is_default_name(address, current)):
                print(f"Skipped RVA 0x{rva:x}: existing name {current!r}, requested {name!r}")
            else:
                if not undo_attempted:
                    if not ida_undo.create_undo_point("Import names.tsv", "Before importing names.tsv"):
                        print("IDA undo is unavailable for this import.")
                    undo_attempted = True
                flags = ida_name.SN_CHECK | ida_name.SN_NON_AUTO | ida_name.SN_NOWARN
                slot = import_thunk_slot(address, name, slots)
                if slot is not None and not ida_name.set_name(slot, "__imp_" + name, flags):
                    slot = None
                if ida_name.set_name(address, name, flags):
                    applied += 1
                    continue
                if slot is not None:
                    ida_name.set_name(slot, name, flags)
                print(f"Skipped RVA 0x{rva:x}: IDA rejected the name {name!r}")
        skipped += 1

    print(f"Applied {applied} names, {unchanged} already matched, {skipped} skipped (image base 0x{base:x})")


if __name__ == "__main__":
    import_ida_names()
