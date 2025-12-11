#!/usr/bin/env python3
"""Compare confine's report of one process against the kernel's own, field
by field, and check that the rig built the state it declared.

Two separate questions, and keeping them apart is the point.

The first is whether the rig got what it asked for. `unshare --net` can
fail and leave the process in the old network namespace, and a check that
only compares confine against /proc agrees with itself in that case and
passes having established nothing. So the intent is stated as a list of
KEY=VALUE and tested against /proc directly, with confine not involved.

The second is whether confine read it correctly. Per field: every
capability set, every namespace link the kernel lists, the name, the uid
line, no_new_privs, the seccomp mode and the filter count.

The capability names are turned back into a bitmask using
/usr/include/linux/capability.h, not caps.h, so confine's own table is
not its own oracle. A name decoded one bit out turns back into the wrong
bit and the mask stops matching; counting the names alone would not see
it, and naming one bit twice gives the right mask with the wrong count,
so both are required.

Usage: cmp.py PID ./confine [KEY=VALUE ...]

  KEY is a field name in /proc/PID/status (CapBnd, NoNewPrivs,
  Seccomp_filters, Name, ...), or ns:KIND, whose value is "moved" or
  "same", meaning the target's namespace inode differs from or equals
  this process's.

One line per check, for the shell to count:

  REFUSED reason      confine or /proc would not answer at all
  INTENT-OK/BAD text  the rig did or did not build what it declared
  OK/BAD text         confine agrees or disagrees with the kernel
"""
import os
import re
import subprocess
import sys

HEADER = "/usr/include/linux/capability.h"

CAPSETS = [
    ("CapInh", "cap_inherit"),
    ("CapPrm", "cap_permitted"),
    ("CapEff", "cap_effective"),
    ("CapBnd", "cap_bounding"),
    ("CapAmb", "cap_ambient"),
]


def header_bits():
    """CAP_FOO 12 -> {"foo": 12}. The shape mkcaps.sh accepts and for the
    same reason: CAP_LAST_CAP is an alias and CAP_TO_INDEX is a macro, so
    a bare decimal is required."""
    bits = {}
    with open(HEADER) as f:
        for line in f:
            m = re.match(r"#define\s+CAP_([A-Z0-9_]+)\s+(\d+)\s*$", line)
            if m:
                bits[m.group(1).lower()] = int(m.group(2))
    return bits


def ns_inode(pid, kind):
    try:
        link = os.readlink("/proc/%s/ns/%s" % (pid, kind))
    except OSError:
        return None
    m = re.match(r"^\w+:\[(\d+)\]$", link)
    return m.group(1) if m else None


def main():
    pid, binary, intents = sys.argv[1], sys.argv[2], sys.argv[3:]
    out = []

    def check(label, want, got, detail=""):
        if want == got:
            out.append("OK %s is %s" % (label, want))
            return True
        out.append("BAD %s: want [%s] got [%s]%s" % (label, want, got, detail))
        return False

    try:
        with open("/proc/%s/status" % pid) as f:
            status = dict(
                (k, v.strip())
                for k, _, v in (line.partition(":") for line in f)
            )
    except OSError as e:
        print("REFUSED /proc/%s/status: %s" % (pid, e.strerror))
        return 0

    # Did the rig build what it said? Tested against /proc, never against
    # confine, so a silent failure to unshare fails here rather than
    # passing vacuously below.
    for intent in intents:
        key, _, want = intent.partition("=")
        if key.startswith("ns:"):
            kind = key[3:]
            theirs, ours = ns_inode(pid, kind), ns_inode("self", kind)
            if theirs is None:
                got = "absent"
            elif ours is None:
                got = "we have no namespace of that kind to compare"
            else:
                got = "same" if theirs == ours else "moved"
        elif key in status:
            got = status[key]
            if key.startswith("Cap"):
                want, got = "%016x" % int(want, 16), "%016x" % int(got, 16)
        else:
            got = "no such field in /proc/%s/status" % pid
        out.append("INTENT-%s %s is %s%s"
                   % ("OK" if got == want else "BAD", key, want,
                      "" if got == want else ", got " + got))

    proc = subprocess.run([binary, pid], capture_output=True, text=True)
    if proc.returncode != 0:
        print("\n".join(out))
        print("REFUSED %s %s exited %d: %s"
              % (binary, pid, proc.returncode,
                 " ".join(proc.stderr.split())))
        return 0

    # Continuation lines of the namespace note carry no "observed", so
    # the anchor drops them. First occurrence wins; a field printed twice
    # is caught by the bit counts, not by being overwritten here.
    fields = {}
    for line in proc.stdout.splitlines():
        m = re.match(r"^observed  (\S+) +(.*?)\s*$", line)
        if m and m.group(1) not in fields:
            fields[m.group(1)] = m.group(2)

    check("name", status.get("Name", "<no Name field>"),
          fields.get("name", "<not printed>"))
    check("uid", " ".join(status.get("Uid", "").split()),
          " ".join(fields.get("uid", "<not printed>").split()))

    bits = header_bits()
    for key, label in CAPSETS:
        kernel = int(status[key], 16)
        printed = fields.get(label)
        if printed is None:
            out.append("BAD %s: not printed, kernel says %s" % (label, status[key]))
            continue
        # An empty set has to be spelled, not left blank. Printing
        # nothing at all gives mask 0 and word count 0, which agrees
        # with an empty set numerically while telling the reader
        # nothing, so the words check alone passes it.
        if kernel == 0 and printed != "(none)":
            out.append("BAD %s: an empty set must read (none), got [%s]"
                       % (label, printed))
        words = [] if printed == "(none)" else printed.split()
        mask, unknown = 0, []
        for w in words:
            m = re.match(r"^cap_(\d+)$", w)
            if m:
                mask |= 1 << int(m.group(1))
            elif w in bits:
                mask |= 1 << bits[w]
            else:
                unknown.append(w)
        if unknown:
            out.append("BAD %s: not a name in %s: %s"
                       % (label, HEADER, " ".join(unknown)))
        popcount = bin(kernel).count("1")
        check("%s (%d bit(s), named and decoded back)" % (label, popcount),
              "%016x in %d word(s)" % (kernel, popcount),
              "%016x in %d word(s)" % (mask, len(words)),
              detail=" printed [%s]" % printed)

    # The kernel's own list of which namespaces exist, rather than one of
    # our own: confine omitting a kind the kernel has is then a failure
    # instead of something nobody asked about.
    try:
        kinds = sorted(os.listdir("/proc/%s/ns" % pid))
    except OSError as e:
        out.append("REFUSED /proc/%s/ns: %s" % (pid, e.strerror))
        kinds = []
    bad = [k for k in kinds
           if (ns_inode(pid, k) or "<unreadable link>")
           != fields.get("ns_" + k, "<not printed>").split(" ")[0]]
    for k in bad:
        out.append("BAD ns_%s: want [%s] got [%s]"
                   % (k, ns_inode(pid, k) or "<unreadable link>",
                      fields.get("ns_" + k, "<not printed>")))
    if not bad:
        out.append("OK all %d namespace inode(s) the kernel lists agree: %s"
                   % (len(kinds), " ".join(kinds)))

    check("no_new_privs", status.get("NoNewPrivs", "<no field>"),
          fields.get("no_new_privs", "<not printed>"))
    mode = {"0": "disabled", "1": "strict", "2": "filter"}.get(
        status.get("Seccomp"), "unknown")
    check("seccomp", "%s (%s), %s filter(s) installed"
          % (status.get("Seccomp"), mode, status.get("Seccomp_filters")),
          fields.get("seccomp", "<not printed>"))

    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
