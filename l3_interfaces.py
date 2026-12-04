"""
Layer 3 interface report with Nornir.

For every device in hosts.yaml this script lists each interface that has an
IPv4 address configured, with its IP, subnet mask and state:

    up             admin up and line protocol up
    protocol-down  admin up, but the line protocol is down (cable, peer, no active VLAN port...)
    admin-down     shut down in the config ("shutdown")

It works on Cisco IOS/IOS-XE, Cisco NX-OS and Arista EOS. The command is
chosen from each host's Nornir `platform` (ios, nxos or eos), and the output
is parsed with TextFSM using the ntc-templates library.

Run it:
    python run.py                  # every host in hosts.yaml
    python run.py core-sw1         # just the hosts you name

The password is never stored: it comes from the NET_PASS environment variable
for this shell session, or you are prompted for it.
"""

import getpass
import ipaddress
import os
import sys

from nornir import InitNornir
from nornir.core.task import Result, Task
from nornir_netmiko.tasks import netmiko_send_command

# ---------------------------------------------------------------------------
# 1. Which command to run on each platform
# ---------------------------------------------------------------------------
# `show ip interface brief` on IOS and NX-OS has no subnet mask, so we use the
# longer `show ip interface` there. EOS's brief output already shows the
# address in CIDR form (10.1.1.1/24), so the brief version is enough.
#
# NX-OS only shows the default VRF unless you add "vrf all". IOS and EOS show
# interfaces in every VRF by default.
COMMANDS = {
    "ios": "show ip interface",
    "nxos": "show ip interface vrf all",
    "eos": "show ip interface brief",
}


# ---------------------------------------------------------------------------
# 2. Small helpers
# ---------------------------------------------------------------------------
def prefix_to_mask(prefix_len):
    """Turn a prefix length like 24 into a dotted mask like 255.255.255.0."""
    return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix_len}").netmask)


def make_row(interface, ip, prefix_len, state, secondary=False, vrf=""):
    """Build one report row. Every platform parser returns rows in this shape."""
    return {
        "interface": interface,
        "ip": ip,
        "prefix": int(prefix_len),
        "mask": prefix_to_mask(prefix_len),
        "state": state,
        "secondary": secondary,
        "vrf": vrf,
    }


# ---------------------------------------------------------------------------
# 3. One normaliser per platform
# ---------------------------------------------------------------------------
# TextFSM gives back a list of dicts (Netmiko lower-cases the template's field
# names, so INTERFACE becomes "interface"), but every template uses different
# field names and status words. Each function below turns its platform's parsed
# output into the same simple rows, so the report code doesn't care which
# platform the data came from.


def normalise_ios(parsed):
    """IOS/IOS-XE: template cisco_ios_show_ip_interface.

    Fields used: INTERFACE, LINK_STATUS ("up", "down", "administratively down"),
    PROTOCOL_STATUS ("up", "down"), IP_ADDRESS and PREFIX_LENGTH (lists: the
    first entry is the primary address, the rest are secondaries), VRF.
    """
    rows = []
    for entry in parsed:
        # Interfaces with no IP ("Internet protocol processing disabled") come
        # back with an empty list. They aren't layer 3 interfaces, so skip them.
        if not entry["ip_address"]:
            continue

        if entry["link_status"].startswith("administratively"):
            state = "admin-down"
        elif entry["protocol_status"].startswith("up"):  # can be "up (looped)"
            state = "up"
        else:
            state = "protocol-down"

        for i, (ip, plen) in enumerate(zip(entry["ip_address"], entry["prefix_length"])):
            rows.append(make_row(entry["interface"], ip, plen, state,
                                 secondary=(i > 0), vrf=entry["vrf"]))
    return rows


def normalise_nxos(parsed):
    """NX-OS: template cisco_nxos_show_ip_interface_vrf_all.

    The status line looks like "protocol-up/link-up/admin-up" and is split into
    PROTO, LINK and STATUS (the admin state). SUBNET is the network in CIDR
    form (10.1.1.0/24), so the prefix length is taken from after the "/".
    """
    rows = []
    for entry in parsed:
        if not entry["ip_address"]:
            continue

        if entry["status"] == "admin-down":
            state = "admin-down"
        elif entry["proto"] == "protocol-up":
            state = "up"
        else:
            state = "protocol-down"

        plen = entry["subnet"].split("/")[1]
        rows.append(make_row(entry["interface"], entry["ip_address"], plen, state,
                             vrf=entry["vrf"]))

        # Secondary addresses come back as parallel lists.
        for ip, subnet in zip(entry["secondary_ip_address"], entry["secondary_ip_subnet"]):
            rows.append(make_row(entry["interface"], ip, subnet.split("/")[1], state,
                                 secondary=True, vrf=entry["vrf"]))
    return rows


def normalise_eos(parsed):
    """Arista EOS: template arista_eos_show_ip_interface_brief.

    IP_ADDRESS is "10.1.1.1/24" or "unassigned". STATUS is "up", "down" or
    "adminDown". Note: EOS's brief output does not list secondary addresses.
    """
    rows = []
    for entry in parsed:
        if "/" not in entry["ip_address"]:  # "unassigned" = no IP configured
            continue

        if entry["status"].lower() == "admindown":
            state = "admin-down"
        elif entry["protocol"] == "up":
            state = "up"
        else:
            state = "protocol-down"

        ip, plen = entry["ip_address"].split("/")
        rows.append(make_row(entry["interface"], ip, plen, state))
    return rows


NORMALISERS = {"ios": normalise_ios, "nxos": normalise_nxos, "eos": normalise_eos}


# ---------------------------------------------------------------------------
# 4. The Nornir task: runs once per host, in parallel
# ---------------------------------------------------------------------------
def get_l3_interfaces(task: Task) -> Result:
    platform = task.host.platform
    if platform not in COMMANDS:
        # failed=True makes Nornir mark this host as failed without stopping the others.
        return Result(host=task.host, failed=True,
                      result=f"platform '{platform}' not supported (use ios, nxos or eos)")

    # A sub-task: send the command and let Netmiko parse it with ntc-templates.
    reply = task.run(task=netmiko_send_command,
                     command_string=COMMANDS[platform],
                     use_textfsm=True)
    parsed = reply.result

    # If no template matched or parsing failed, Netmiko hands back the raw
    # text (a str) instead of a list of dicts.
    if isinstance(parsed, str):
        return Result(host=task.host, failed=True,
                      result="could not parse the output with TextFSM:\n" + parsed[:500])

    return Result(host=task.host, result=NORMALISERS[platform](parsed))


# ---------------------------------------------------------------------------
# 5. Printing the report
# ---------------------------------------------------------------------------
def print_report(hostname, rows):
    print(f"\n=== {hostname} ===")
    if not rows:
        print("  no layer 3 interfaces with an IPv4 address")
        return

    # Show "up" first, then protocol-down, then admin-down.
    order = {"up": 0, "protocol-down": 1, "admin-down": 2}
    rows = sorted(rows, key=lambda r: (order[r["state"]], r["interface"]))

    print(f"  {'Interface':<22}{'IP address':<21}{'Mask':<17}{'Prefix':<8}{'State':<15}{'VRF'}")
    for r in rows:
        ip = r["ip"] + (" (sec)" if r["secondary"] else "")
        print(f"  {r['interface']:<22}{ip:<21}{r['mask']:<17}/{r['prefix']:<7}{r['state']:<15}{r['vrf']}")

    counts = {s: sum(1 for r in rows if r["state"] == s) for s in order}
    print(f"  Totals: {counts['up']} up, {counts['protocol-down']} protocol-down, "
          f"{counts['admin-down']} admin-down")


def main():
    nr = InitNornir(inventory={
        "plugin": "SimpleInventory",
        "options": {"host_file": "hosts.yaml",
                    "group_file": "groups.yaml",
                    "defaults_file": "defaults.yaml"},
    })

    # Password from this session's environment, or ask. Nothing is saved to disk.
    nr.inventory.defaults.password = os.environ.get("NET_PASS") or getpass.getpass("Password: ")

    # Optional: only the hosts named on the command line.
    wanted = sys.argv[1:]
    if wanted:
        nr = nr.filter(filter_func=lambda host: host.name in wanted)

    results = nr.run(task=get_l3_interfaces)

    for hostname, multi_result in results.items():
        # multi_result[0] is our task's own Result; [1] would be the netmiko sub-task.
        if multi_result.failed:
            print(f"\n=== {hostname} === FAILED")
            failed = [r for r in multi_result if r.failed]
            err = failed[-1].exception or failed[-1].result
            print("  " + str(err))
            continue
        print_report(hostname, multi_result[0].result)


if __name__ == "__main__":
    main()
