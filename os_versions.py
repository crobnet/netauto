"""
Software version report with Nornir.

Connects to each switch, runs `show version`, and lists every piece of
software on it that you might have to upgrade, plus model, serial, uptime and
last reload reason. What "every piece" means depends on the platform:

    Cisco IOS     (Nornir platform "ios")   IOS image, boot loader
    Cisco IOS-XE  (also platform "ios")     IOS-XE image + install/bundle mode, ROMMON
    Cisco NX-OS   (Nornir platform "nxos")  NX-OS image, BIOS, and kickstart on
                                            older Nexus (5000/6000/7000)
    Arista EOS    (Nornir platform "eos")   EOS image, Aboot (Arista's boot loader)

On a Cisco stack (IOS or IOS-XE) it lists every member's model, serial,
version, ROMMON and boot mode, not just the switch you logged in to. On an
IOS-XE stack the ROMMON of each member comes from `show rom-monitor`. Classic IOS
stacks (2960-X, 3750...) only show the boot loader of the switch you're logged
in to, so the other members' boot loaders are reported as "not shown" rather
than guessed, and boot mode is "n/a" (classic IOS has no install mode).

Hosts on any other platform are skipped and listed as skipped.

At the end a summary groups the hosts by OS, component and version, and flags
any component running more than one version across your switches. If you fill
in TARGET_VERSIONS below, each host's main OS version is also checked against
the version it should be running.

Run it:
    python os_versions.py                      # every host in hosts.yaml
    python os_versions.py core-sw1 dc-leaf2    # just these hosts
    python os_versions.py core-sw1,dc-leaf2    # commas work too

The password is never stored: it comes from the NET_PASS environment variable
for this shell session, or you are prompted for it.
"""

import getpass
import os
import re
import sys
from collections import defaultdict

from nornir import InitNornir
from nornir.core.exceptions import NornirSubTaskError
from nornir.core.task import Result, Task
from nornir_netmiko.tasks import netmiko_send_command
from ntc_templates.parse import parse_output

# ---------------------------------------------------------------------------
# 1. Settings
# ---------------------------------------------------------------------------
COMMAND = "show version"

# EOS only shows the Aboot version in `show version detail`. That output is
# long, so we just ask for the one line we need.
EOS_ABOOT_COMMAND = "show version detail | include Aboot"

# On an IOS-XE stack, `show version` only gives the ROMMON of the switch you're
# logged in to. This command gives the ROMMON of one member; the script runs it
# once per member, putting the switch number in place of {number}. There is no
# "switch all" option. (Older releases also listed it in `show platform`, but
# 17.15 doesn't.)
IOSXE_ROMMON_COMMAND = "show rom-monitor switch {number} r0"

# Nornir platform -> the platform name ntc-templates uses for its templates.
# IOS-XE uses the same "cisco_ios" template as classic IOS.
SUPPORTED = {"ios": "cisco_ios", "nxos": "cisco_nxos", "eos": "arista_eos"}

# Optional: the version each OS *should* run. Leave a value as None to skip
# the check for that OS. Write versions the way the report prints them.
# Example: {"IOS": "15.2(7)E8", "IOS-XE": "17.9.4a", "NX-OS": "10.3(5)", "EOS": "4.31.2F"}
TARGET_VERSIONS = {"IOS": None, "IOS-XE": None, "NX-OS": None, "EOS": None}


# ---------------------------------------------------------------------------
# 2. Parsing helpers
# ---------------------------------------------------------------------------
# Why we parse here instead of passing use_textfsm=True to Netmiko: the
# ntc-templates give us the main OS version, model, serial and uptime, but not
# the boot loader / ROMMON / kickstart versions, nor whether a box is IOS or
# IOS-XE. Those are in the raw text, so we ask Netmiko for the raw output, run
# the same ntc-templates parser Netmiko would have used, and pick the extra
# lines out with a few regular expressions.


def textfsm_parse(netmiko_platform, raw):
    """Parse with ntc-templates. Returns a list of dicts, or None if it fails.

    TextFSM can fail two ways: raise an error (a line the template doesn't
    expect), or return the raw string / an empty list. Both mean "no match".
    """
    try:
        parsed = parse_output(platform=netmiko_platform, command=COMMAND, data=raw)
    except Exception:  # textfsm.TextFSMError and friends
        return None
    if isinstance(parsed, str) or not parsed:
        return None
    return parsed


def first(value):
    """Some template fields are lists (e.g. one serial per stack member).
    Return the first entry, or the value itself if it isn't a list."""
    if isinstance(value, list):
        return value[0] if value else ""
    return value or ""


def find(pattern, raw):
    """Return the first regex group found in the raw output, or "" if none."""
    match = re.search(pattern, raw, re.MULTILINE)
    return match.group(1) if match else ""


def cisco_boot_version(raw):
    """The boot loader / ROMMON version on IOS and IOS-XE.

    It turns up in different places depending on the hardware:
      BOOTLDR: C2960X Boot Loader (C2960X-HBOOT-M) Version 15.2(7r)E2, ...   (Catalyst)
      BOOTLDR: System Bootstrap, Version 17.11.1r, RELEASE SOFTWARE (P)      (Catalyst 9000)
      ROM: System Bootstrap, Version 15.0(1r)M15, RELEASE SOFTWARE (fc1)      (ISR G2)
      ROM: 16.9(4r)                                                           (ISR 4000)
    Lines like "ROM: Bootstrap program is ..." or "ROM: IOS-XE ROMMON" carry
    no version, so they are ignored.
    """
    return (find(r"^BOOTLDR:.*?Version\s+([^,\s]+)", raw)
            or find(r"^ROM:\s+(?:.*?Version\s+)?(\d[^,\s]*)", raw))


def is_ios_xe(raw):
    """True if `show version` output is from IOS-XE rather than classic IOS."""
    match = re.search(r"IOS[ -]XE Software", raw)
    if match is None:
        return False
    return True


def stack_rommons(rommon_raw):
    """ROMMON per stack member from IOS-XE `show rom-monitor switch N r0`.

    rommon_raw is a dictionary {switch number: that command's output}. Each
    output looks like this:
        ==========================================================
        System Bootstrap, Version 17.12.1r, RELEASE SOFTWARE (P)
        Compiled Mon 04/24/2023 22:21:00.36 by rel

    Returns {switch number: ROMMON version}, e.g. {1: "17.12.1r", 2: "17.12.1r"},
    or an empty dictionary {} if we have no output (not a stack, or not IOS-XE).
    """
    rommons = {}
    if rommon_raw is None:
        return rommons

    for switch_number, output in rommon_raw.items():
        # Capture what comes after "Version", up to the next comma or space.
        # If the command failed (e.g. "% Invalid input"), nothing is found.
        version = find(r"Version\s+([^,\s]+)", output)
        if version != "":
            rommons[switch_number] = version
    return rommons


SERIAL_LINE = r"^System\s+[Ss]erial\s+[Nn]umber\s*:\s*(\S+)"


# This is used for IOS/IOS-XE only - not required for NX-OS or EOS
def stack_members(raw, rommon_raw=None):
    """Every switch in a Catalyst stack, with its model, serial, version,
    ROMMON / boot loader and boot mode.

    Catalyst `show version` is laid out like this:

        ...details of the switch you are logged in to (the active one)...
        System Serial Number : FOC2318L0XY
        Switch Ports Model     SW Version  SW Image     Mode     <- one row per member;
             1 41    C9300-24P 17.09.04a   CAT9K_IOSXE  INSTALL     "*" marks the active one
        *    2 64    C9300-48P 17.09.04a   CAT9K_IOSXE  INSTALL     (no Mode column on classic IOS)
        Switch 01                                       <- then one block per
        ---------                                          *other* member
        System Serial Number : FOC2317L1AA

    The TextFSM template collects serials in the order they appear: the active
    switch first, then the others. That isn't switch-number order, so pairing
    that list with the table could give a switch another member's serial.
    Instead we match each serial to its switch number using the "Switch 0N"
    headings, and give the active switch the serial printed before the table.

    ROMMON per member comes from `show rom-monitor` (rommon_raw, IOS-XE only).
    Without it, only the active switch's ROMMON / boot loader is known (from
    `show version`); the others are "not shown".

    Returns a list of dicts (number, model, serial, version, rommon, boot_mode,
    active), one per member, in switch-number order. Empty on boxes without
    the table (routers).
    """
    if "Switch Ports" not in raw:
        return []
    before_table, table_and_after = raw.split("Switch Ports", 1) # Split raw at the first instance of "Swtich Ports"

    # The last group is the optional Mode column: INSTALL or BUNDLE. If a row
    # has no Mode column (classic IOS), findall gives "" for it.
    rows = re.findall(r"^(\*?)\s+(\d+)\s+\d+\s+(\S+)\s+(\S+)\s+\S+(?:\s+(INSTALL|BUNDLE))?",
                      table_and_after, re.MULTILINE | re.IGNORECASE)

    # Serial per switch number from the "Switch 0N" blocks after the table.
    # re.split with a (group) returns [text, "1", block 1, "3", block 3, ...].
    serials = {}
    parts = re.split(r"^Switch\s+0*(\d+)\s*$", table_and_after, flags=re.MULTILINE) # re.MULTILINE ensures that ^ and $ mean the start and end of each line
    for num, block in zip(parts[1::2], parts[2::2]):
        serials[int(num)] = find(SERIAL_LINE, block)

    # The active switch's serial is in the part before the table.
    active_serial = (find(SERIAL_LINE, before_table)
                     or find(r"^[Pp]rocessor\s+board\s+ID\s+(\S+)", before_table))

    # ROMMON per switch number from `show rom-monitor` ({} if we don't have it),
    # and the active switch's own ROMMON / boot loader from `show version`.
    rommons = stack_rommons(rommon_raw)
    active_rommon = cisco_boot_version(before_table)

    members = []
    for star, num, model, version, mode in rows:
        num = int(num)
        active = star == "*" # sets active to True if star is "*"
        serial = active_serial if active else serials.get(num, "")

        # ROMMON: from `show rom-monitor` if we have it. Otherwise only the
        # active switch's is known.
        rommon = rommons.get(num, "")
        if rommon == "" and active:
            rommon = active_rommon
        if rommon == "":
            rommon = "not shown"

        # Boot mode: classic IOS has no install mode, so no Mode column.
        if mode == "":
            boot_mode = "n/a"
        else:
            boot_mode = mode.lower()   # "INSTALL" -> "install"

        members.append({"number": num, "model": model, "serial": serial or "not shown",
                        "version": version, "rommon": rommon, "boot_mode": boot_mode,
                        "active": active})
    return sorted(members, key=lambda m: m["number"]) # returns members sorted by number


# ---------------------------------------------------------------------------
# 3. One summariser per platform: parsed + raw output -> one simple dict
# ---------------------------------------------------------------------------
# Each returns the same keys, so the report code doesn't care which platform
# the data came from. "software" is an ordered dict of
# component name -> version, the main OS first. "stack" lists the members of a
# Cisco stack (empty for a single switch and on NX-OS/EOS).


def summarise_ios(entry, raw, rommon_raw=None):
    """IOS and IOS-XE: template cisco_ios_show_version, plus raw-text checks.

    Fields used: VERSION, HOSTNAME, HARDWARE (list), SERIAL (list), UPTIME,
    RELOAD_REASON, RUNNING_IMAGE.
    """
    is_xe = is_ios_xe(raw)
    os_name = "IOS-XE" if is_xe else "IOS"
    software = {os_name: entry["version"]}

    if is_xe:
        # Install mode boots from packages.conf; bundle mode boots the .bin
        # file directly. It matters for how you upgrade (install add/activate
        # vs. copying a new .bin and changing the boot variable).
        image = entry["running_image"]
        software["Boot mode"] = ("install" if image.endswith(".conf")
                                 else "bundle" if image.endswith(".bin") else "unknown")

    software["ROMMON" if is_xe else "Boot loader"] = cisco_boot_version(raw) or "not shown"

    # On a stack, keep every member's model, serial and version (for the
    # asset inventory, and to spot members left on an old version). A single
    # switch has a one-row table too; we don't need it then.
    members = stack_members(raw, rommon_raw)
    stack = members if len(members) > 1 else []

    return {
        "os": os_name,
        "version": entry["version"],
        "software": software,
        "stack": stack,
        # Model and serial of the switch you're logged in to (the active one
        # on a stack). Stack members are listed in "stack".
        "model": first(entry["hardware"]),
        "serial": first(entry["serial"]),
        "device_hostname": entry["hostname"],
        "uptime": entry["uptime"],
        "reload_reason": entry["reload_reason"],
    }


def summarise_nxos(entry, raw):
    """Cisco NX-OS: template cisco_nxos_show_version, plus raw-text checks.

    Fields used: OS (the version), BIOS, PLATFORM (model), SERIAL, HOSTNAME,
    UPTIME, LAST_REBOOT_REASON.

    Nexus 9000/3000 run one NX-OS image ("NXOS: version ..."). Older Nexus
    (5000/6000/7000) run two images, kickstart and system; the template stores
    the system one in OS, and we read the kickstart line ourselves.
    """
    # OS can carry a note after the version, e.g. "10.3(5) [Maintenance Release]".
    # Keep just the version so hosts on the same release group together.
    version = entry["os"].split()[0] if entry["os"] else ""
    software = {"NX-OS": version}
    kickstart = find(r"^\s*kickstart:\s+version\s+(\S+)", raw)
    if kickstart:
        software["Kickstart"] = kickstart
    software["BIOS"] = entry["bios"].split()[0] if entry["bios"] else "not shown"

    return {
        "os": "NX-OS",
        "version": version,
        "software": software,
        "model": entry["platform"],
        "stack": [],
        "serial": entry["serial"],
        "device_hostname": entry["hostname"],
        "uptime": entry["uptime"],
        "reload_reason": entry["last_reboot_reason"],
    }


def eos_aboot_version(aboot_raw):
    """Pull the Aboot version out of `show version detail | include Aboot`.

    The line looks like "Aboot   Aboot-norcal9-9.0.3-4core-14281254". The
    middle part ("norcal9") is the hardware family; 9.0.3 is the version.
    """
    full = find(r"^\s*Aboot\s+(\S+)", aboot_raw or "")
    if not full:
        return "not shown"
    return find(r"(\d+\.\d+\.\d+)", full) or full


def summarise_eos(entry, raw, aboot_raw=""):
    """Arista EOS: template arista_eos_show_version, plus the Aboot line.

    Fields used: IMAGE (the version, e.g. 4.31.2F), MODEL, SERIAL_NUMBER,
    UPTIME. EOS `show version` has no hostname or reload reason.
    """
    return {
        "os": "EOS",
        "version": entry["image"],
        "software": {"EOS": entry["image"], "Aboot": eos_aboot_version(aboot_raw)},
        "model": entry["model"],
        "stack": [],
        "serial": entry["serial_number"],
        "device_hostname": "", # This only impacts device calls itself
        "uptime": entry["uptime"],
        "reload_reason": "",
    }


def parse_show_version(platform, raw, aboot_raw="", rommon_raw=None):
    """Raw output -> summary dict. Raises ValueError if it can't be parsed.

    aboot_raw is only used on EOS (the output of EOS_ABOOT_COMMAND).
    rommon_raw is only used on IOS-XE stacks: {switch number: output of
    IOSXE_ROMMON_COMMAND for that switch}.
    """
    parsed = textfsm_parse(SUPPORTED[platform], raw)
    if parsed is None:
        raise ValueError("TextFSM could not parse the output. First lines:\n"
                         + "\n".join(raw.strip().splitlines()[:5])) # Returns first 5 lines of the output
    if platform == "eos":
        return summarise_eos(parsed[0], raw, aboot_raw)
    if platform == "nxos":
        return summarise_nxos(parsed[0], raw)
    return summarise_ios(parsed[0], raw, rommon_raw)


# ---------------------------------------------------------------------------
# 4. The Nornir task: runs once per host, in parallel
# ---------------------------------------------------------------------------
def get_os_version(task: Task) -> Result:
    raw = task.run(task=netmiko_send_command, command_string=COMMAND).result

    aboot_raw = ""
    if task.host.platform == "eos":
        aboot_raw = task.run(task=netmiko_send_command,
                             command_string=EOS_ABOOT_COMMAND).result

    # IOS-XE stack: one more command per member, for its ROMMON.
    rommon_raw = {}
    if task.host.platform == "ios" and is_ios_xe(raw):
        members = stack_members(raw)
        if len(members) > 1:
            for member in members:
                # e.g. "show rom-monitor switch 2 r0"
                command = IOSXE_ROMMON_COMMAND.format(number=member["number"])
                reply = task.run(task=netmiko_send_command, command_string=command)
                rommon_raw[member["number"]] = reply.result

    try:
        info = parse_show_version(task.host.platform, raw, aboot_raw, rommon_raw)
    except ValueError as err:
        return Result(host=task.host, failed=True, result=str(err))
    return Result(host=task.host, result=info)


# ---------------------------------------------------------------------------
# 5. Helpers for main()
# ---------------------------------------------------------------------------
def names_from_args(args):
    """Accept "a b", "a,b" or "a, b" and return ["a", "b"]."""
    return [name for arg in args for name in re.split(r"[,\s]+", arg) if name]


def failure_reason(multi_result):
    """Find the real error behind a failed host.

    When Netmiko fails (timeout, wrong password, no shared SSH algorithm...)
    our task only sees a generic NornirSubTaskError. The underlying exception
    sits on the Netmiko sub-result, so look there first.
    """
    for r in multi_result:
        if r.exception and not isinstance(r.exception, NornirSubTaskError):
            lines = [line for line in str(r.exception).splitlines() if line.strip()] # Add lines that are not empty after stripping whitespace
            # Netmiko messages can be long; the first few lines say what happened.
            return f"{type(r.exception).__name__}: " + "\n    ".join(lines[:4]) # returns the name of the type of exception and joings the first four lines with new lines and indentation
    return str(multi_result[0].result)


def stack_mismatches(info):
    """What the members of a stack disagree on, e.g.
        [("version", ["17.06.05", "17.09.04a"]), ("boot mode", ["bundle", "install"])]
    An empty list means they all agree (or it isn't a stack).
    "not shown" and "n/a" don't count as a disagreement.
    """
    checks = [
        # (key in each member's dictionary, name to show in the warning)
        ("version", "version"),
        ("rommon", "ROMMON / boot loader"),
        ("boot_mode", "boot mode"),
    ]
    mismatches = []
    for key, label in checks:
        # Collect the different values the members have, once each.
        values = []
        for member in info["stack"]:
            value = member[key]
            if value == "not shown" or value == "n/a":
                continue
            if value not in values:
                values.append(value)
        if len(values) > 1:
            mismatches.append((label, sorted(values)))
    return mismatches


def print_host(name, info):
    print(f"\n=== {name} ===")
    if info["stack"]:
        # One line per member, so every model and serial is in the report.
        print(f"  Stack of {len(info['stack'])}:")
        print(f"    {'Switch':<8}{'Model':<20}{'Serial':<16}{'Version':<14}"
              f"{'ROMMON':<14}{'Boot mode'}") # Prints the header row of the stack table
        for m in info["stack"]:
            switch = f"{m['number']}{' *' if m['active'] else ''}"
            print(f"    {switch:<8}{m['model']:<20}{m['serial']:<16}{m['version']:<14}"
                  f"{m['rommon']:<14}{m['boot_mode']}")
        print("    (* = active switch)")
    else:
        print(f"  Model:    {info['model']}")
        print(f"  Serial:   {info['serial']}")
    print(f"  Uptime:   {info['uptime']}")
    if info["reload_reason"]:
        print(f"  Reloaded: {info['reload_reason']}")
    if info["device_hostname"] and info["device_hostname"] != name:
        # The device's own hostname differs from its inventory name.
        print(f"  Note:     device calls itself '{info['device_hostname']}'")
    print("  Software:")
    for component, version in info["software"].items():
        print(f"    {component:<12}{version}")


def print_summary(found, failed, skipped):
    print("\n" + "=" * 60)
    print("SUMMARY")

    # (OS, component) -> version -> [hosts]
    # Stack members aren't listed here (they're in each host's own section);
    # a stack whose members disagree gets its own warning below.
    table = defaultdict(lambda: defaultdict(list))
    for name, info in found.items():
        for component, version in info["software"].items():
            table[(info["os"], component)][version].append(name)

    current_os = None
    for (os_name, component) in sorted(table, key=lambda k: (k[0], k[1] != k[0], k[1])):
        if os_name != current_os:  # sorted so the OS line itself comes first
            print(f"\n  {os_name}")
            current_os = os_name
        versions = table[(os_name, component)]
        flag = "  <-- MIXED" if len(versions) > 1 else "" # this is applied to standalone and switch stacks
        print(f"    {component}{flag}")
        for version, hosts in sorted(versions.items()):
            print(f"      {version:<16}{len(hosts):>3} host(s): {', '.join(sorted(hosts))}")

    # A stack whose members don't all match (version, ROMMON or boot mode)
    # needs fixing.
    for name, info in sorted(found.items()):
        for label, values in stack_mismatches(info):
            print(f"\n  WARNING: {name} stack members differ in {label}: "
                  f"{', '.join(values)}")

    # Optional check against TARGET_VERSIONS.
    off_target = [(name, info) for name, info in found.items()
                  if TARGET_VERSIONS.get(info["os"])
                  and info["version"] != TARGET_VERSIONS[info["os"]]]
    if any(TARGET_VERSIONS.values()):
        print("\n  Target version check:")
        if not off_target:
            print("    all checked hosts are on their target version")
        for name, info in sorted(off_target):
            print(f"    {name}: running {info['version']}, "
                  f"target {TARGET_VERSIONS[info['os']]}")

    if failed:
        print(f"\n  Failed ({len(failed)}): {', '.join(sorted(failed))}")
    if skipped:
        print(f"  Skipped ({len(skipped)}): {', '.join(sorted(skipped))}")


# ---------------------------------------------------------------------------
# 6. Main
# ---------------------------------------------------------------------------
def main():
    nr = InitNornir(inventory={
        "plugin": "SimpleInventory",
        "options": {"host_file": "hosts.yaml",
                    "group_file": "groups.yaml",
                    "defaults_file": "defaults.yaml"},
    })

    # Optional: only the hosts named on the command line.
    wanted = names_from_args(sys.argv[1:]) #sys.argv[1:] is everything after the script name
    if wanted:
        unknown = [n for n in wanted if n not in nr.inventory.hosts]
        for n in unknown:
            print(f"WARNING: '{n}' is not in hosts.yaml, ignoring it")
        nr = nr.filter(filter_func=lambda host: host.name in wanted) # filters wanted so only hosts in the inventory remain
        if not nr.inventory.hosts:
            sys.exit("None of the hosts you named are in hosts.yaml.")

    # Leave out platforms this script doesn't cover (e.g. a Juniper host), but say so.
    skipped = {name: host.platform for name, host in nr.inventory.hosts.items()
               if host.platform not in SUPPORTED}
    for name, platform in skipped.items():
        print(f"Skipping {name}: platform '{platform}' is not covered (ios, nxos and eos only)")
    nr = nr.filter(filter_func=lambda host: host.platform in SUPPORTED)
    if not nr.inventory.hosts:
        sys.exit("No IOS, IOS-XE, NX-OS or EOS hosts to check.")

    # Password from this session's environment, or ask. Nothing is saved to disk.
    nr.inventory.defaults.password = os.environ.get("NET_PASS") or getpass.getpass("Password: ")

    results = nr.run(task=get_os_version)

    found, failed = {}, []
    for name in sorted(results):
        multi_result = results[name]
        if multi_result.failed: # True is anything went wrong for that switch
            failed.append(name)
            print(f"\n=== {name} === FAILED")
            print("  " + failure_reason(multi_result))
            continue
        # multi_result[0] is our task's own Result; the rest are Netmiko sub-tasks.
        found[name] = multi_result[0].result
        print_host(name, found[name])

    print_summary(found, failed, list(skipped))


if __name__ == "__main__":
    main()
