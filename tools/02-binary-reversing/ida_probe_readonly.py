# Read-only IDAPython probe for the Pwn Adventure 3 GameLogic.dll IDB.
#
# Run inside IDA's Python console after replacing the placeholder with the
# absolute path to this public-repository checkout:
#   exec(open(r"<REPO>\tools\02-binary-reversing\ida_probe_readonly.py", "r", encoding="utf-8").read())
#
# This mirrors the kind of read-only queries we first performed through
# ida-pro-mcp: health metadata, string regex searches, and function name filters.

import re

import ida_auto
import ida_funcs
import ida_hexrays
import ida_nalt
import idaapi
import idautils
import idc


def print_header(title):
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def health_probe():
    print_header("IDA / IDB Health")

    # Wait for analysis to finish before querying function and string indexes.
    ida_auto.auto_wait()

    print("Root filename:", ida_nalt.get_root_filename())
    print("Input file:", ida_nalt.get_input_file_path())
    print("IDB path:", idc.get_idb_path())
    print("Image base:", hex(idaapi.get_imagebase()))
    print("Auto-analysis ready: yes")
    print("Hex-Rays available:", bool(ida_hexrays.init_hexrays_plugin()))


def find_strings(pattern, limit=20):
    print_header(f"Strings matching regex: {pattern!r}")
    regex = re.compile(pattern, re.IGNORECASE)
    count = 0

    # idautils.Strings() is the core IDAPython API behind this query.
    for s in idautils.Strings():
        text = str(s)
        if regex.search(text):
            print(f"{s.ea:#010x}  {text}")
            count += 1
            if count >= limit:
                print(f"... stopped after {limit} matches")
                break

    if count == 0:
        print("(no matches)")


def list_functions(filter_regex, limit=30):
    print_header(f"Functions matching regex: {filter_regex!r}")
    regex = re.compile(filter_regex, re.IGNORECASE)
    count = 0

    # idautils.Functions() enumerates function entry addresses.
    # ida_funcs.get_func_name() resolves the analyzed symbol name.
    for ea in idautils.Functions():
        name = ida_funcs.get_func_name(ea) or idc.get_func_name(ea) or ""
        if regex.search(name):
            fn = idaapi.get_func(ea)
            size = fn.end_ea - fn.start_ea if fn else 0
            print(f"{ea:#010x}  size={size:#x}  {name}")
            count += 1
            if count >= limit:
                print(f"... stopped after {limit} matches")
                break

    if count == 0:
        print("(no matches)")


def xrefs_to_string(pattern, max_strings=5, max_xrefs=10):
    print_header(f"Xrefs to strings matching regex: {pattern!r}")
    regex = re.compile(pattern, re.IGNORECASE)
    seen_strings = 0

    for s in idautils.Strings():
        text = str(s)
        if not regex.search(text):
            continue

        print(f"\nString {s.ea:#010x}: {text}")
        seen_strings += 1
        xref_count = 0

        # idautils.XrefsTo() lists code/data xrefs to the string address.
        for xr in idautils.XrefsTo(s.ea):
            func = idaapi.get_func(xr.frm)
            func_name = ida_funcs.get_func_name(func.start_ea) if func else "<no function>"
            print(f"  from {xr.frm:#010x} in {func_name}")
            xref_count += 1
            if xref_count >= max_xrefs:
                print(f"  ... stopped after {max_xrefs} xrefs")
                break

        if xref_count == 0:
            print("  (no xrefs)")

        if seen_strings >= max_strings:
            print(f"\n... stopped after {max_strings} strings")
            break

    if seen_strings == 0:
        print("(no matching strings)")


def main():
    health_probe()

    # These mirror the initial protocol-related MCP checks.
    for pattern in [
        r"^mv$",
        r"^mk$",
        r"^jp$",
        r"hello baseline",
        r"GoldenEgg",
        r"GameServer",
        r"Chat",
        r"Move",
    ]:
        find_strings(pattern)

    # Function-name filters that were more useful than short string searches.
    for pattern in [
        r"Chat",
        r"GameServer",
        r"Move",
        r"Network",
        r"Player",
    ]:
        list_functions(pattern)

    # Example of the next level of analysis: link string evidence to code.
    xrefs_to_string(r"GoldenEgg", max_strings=5, max_xrefs=10)


if __name__ == "__main__":
    main()
