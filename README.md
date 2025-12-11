# confine

Reports what a running process can actually do: its capability sets, its
namespaces, whether `no_new_privs` is set, whether a seccomp filter is
installed.

```
$ ./confine
observed  name           confine
observed  uid            1000	1000	1000	1000
observed  cap_inherit    (none)
observed  cap_permitted  (none)
observed  cap_effective  (none)
observed  cap_bounding   chown dac_override dac_read_search fowner ...
observed  cap_ambient    (none)
observed  no_new_privs   0
observed  seccomp        0 (disabled), 0 filter(s) installed
```

`make test`: **297 passed, 0 failed.** Everything in `t/` runs from that
one command: `t/run.sh` is the suite, and it compiles `t/seccompd.c` and
calls `t/cmp.py` itself. Nothing there is meant to be run separately.

## seccomp: a filter count is not a policy

`confine` reports the seccomp mode and how many filters a process has
installed. Both come from `/proc/PID/status`, and both are facts.

Neither tells you what the filters permit, and nothing outside the
process can. `PTRACE_SECCOMP_GET_FILTER` retrieves the installed
program, and it requires `CAP_SYS_ADMIN`; to an ordinary reader a
filtered process is opaque. So a line saying `2 (filter), 2 filter(s)
installed` means a filter exists and is being enforced. It does not
mean the process is confined in any particular way, and a process can
install a filter that permits every syscall there is.

The suite checks that claim by making exactly such a process.
`t/seccompd.c` installs permissive filters and waits, and the test
requires `confine`'s output to contain no word implying it knows what
any filter permits.

It exists for a second reason. Until it did, every check of the
seccomp line ran against a process with no filter: mode 0, count 0. A
reader that printed `disabled, 0 filter(s)` unconditionally passed all
of them. It installs two filters rather than one, because a reader
that treats the presence of filtering as `1` is right for the common
case and wrong here.

## Why the first word of every line

There are three kinds of fact about a sandbox and they get confused
constantly:

    observed   read from a named file under /proc/PID
    declared   taken from whatever launched it, a flatpak manifest or a
               systemd unit
    measured   an operation was attempted and this is what the kernel did

`--filesystem=home` in a flatpak manifest is a declaration. Whether that
application can read `~/.ssh/id_ed25519` is a measurement. Existing tools
report the first and stop, and the gap between the two is where people
get surprised. Labelling every line with its own provenance is cheap and
makes the gap impossible to miss.

Only `observed` exists today. `measured` arrives with item 06, and
nothing will print that word until an operation is actually attempted.

## The oracle

A process whose confinement was constructed on purpose. `unshare` and
`setpriv` build a target with exactly known capability sets and
namespaces, and `confine` has to report exactly that. The ground truth is
not an opinion, which is what makes it the strongest check here.

Inspecting whatever process happens to be there tests much less than it
looks. Whatever `/proc` said is the answer and there is nothing to
disagree with. So the suite builds fifteen processes in states it chose:
no namespace of its own, a user namespace, a user namespace mapped to
root, each of the other seven kinds on its own, all eight at once, a
bounding set with `chown` taken out of it, a single inheritable and
ambient bit, one and two seccomp filters, and one process combining
namespaces, capabilities and filters together. `t/cmp.py` then compares
per field: every capability set, the name, the uid line, `no_new_privs`,
the seccomp mode and count, and every namespace link the kernel lists
under `/proc/PID/ns`, which is the kernel's own answer to which
namespaces exist rather than a list of ours.

The capability names are turned back into a bitmask using
`/usr/include/linux/capability.h` and not `caps.h`, so `confine`'s table
is not its own oracle: a name decoded one bit out turns back into the
wrong bit and the mask stops matching. The mask and the number of words
are both required, since a bit named twice gives the right mask with the
wrong count.

Underneath that: `setpriv --dump` for the capability sets of the current
process, `lsns` for namespace inodes, and
`/usr/include/linux/capability.h` for the names. `getpcaps` and `capsh`
would be the one oracle that can speak about a process other than the
current one; neither is installed here and the suite prints a SKIP saying
so.

The name table is generated from that header by `mkcaps.sh` at build
time, never typed in. A kernel that adds `CAP_ANYTHING` is picked up by
rebuilding, and the suite asserts twice over that the count in the header
and the count in the table agree, and that the highest capability the
header defines is printed by name rather than as `cap_41`.

## Three parties, and the pairs come apart

The rig *declares* a state. The kernel *reports* what it built. `confine`
*reads* it. Those are two separate comparisons and most of the value is
in keeping them separate.

Rig and kernel agreeing while `confine` disagrees is a `confine` bug. Rig
and kernel disagreeing means the rig did not build what it declared, and
a suite that only compares `confine` against `/proc` passes in that case
having established nothing: both sides are reading the same file about
the same process, and they agree about the namespace the rig failed to
leave. So each rig states its intent as a list of `/proc` fields and
`t/cmp.py` tests those with `confine` not involved, printing those lines
as `declared`.

That half earns itself. Delete one `unshare` flag and seven assertions
fail, all of them reading `declared ns:uts is moved, got same`, and every
field comparison still passes.

It also caught a `setpriv` surprise. `setpriv --ambient-caps +chown`
exits 0 unprivileged and raises nothing: `CapAmb` stays
`0000000000000000`. A rig built on that would have declared a capability
set it did not have.

And the count. Fifteen states are required to have built one process
each, because a namespace comparison over a rig that silently failed to
unshare passes vacuously, and the privileges these states need make that
the likely failure here rather than a theoretical one. With the target
unable to reach its ready line, the suite reports 25 passed and 18
failed instead of a green run over nothing.

Two things about reaching the target that cost time. The pid a process
prints for itself is its pid *inside its own pid namespace*, which is 1
under `unshare --pid`, so reading `/proc/1` inspects this container's
init. The rig resolves the outer pid from the launcher's children, and
every rig asserts `Name=seccompd` so that a resolution landing on the
wrong process fails loudly: break the children read and 66 assertions
fail, the first being `declared Name is seccompd, got unshare`. And
`unshare --fork` blocks SIGINT and SIGTERM while it waits for its child
(`SigBlk 0000000000004002`), while the child, being pid 1 of its own pid
namespace, discards any signal from an ancestor namespace it has no
handler for. The obvious `kill` left both alive and the suite sat in
`wait` producing no output at all.

## What the sanitizer does and does not see, measured

A buffer larger than its data turns the sanitizer off, and `confine`
parses `/proc`, where the `Name` field is written by the process being
inspected. Four reads are planted one past the end of something and each
one is run under `-fsanitize=address,undefined`, because reasoning about
which of them the sanitizer sees gives the wrong answer:

    past a small stack array           caught, stack-buffer-overflow
    past the static CAP_NAME table     caught, global-buffer-overflow
    past an exact copy of a /proc line caught, heap-buffer-overflow
    past the DATA, inside the 4096-byte
      buffer still holding it          nothing at all, exit 0

The first three also trip `-fsanitize=undefined`'s array-bounds check
where the array has a declared bound. The fourth is the shape that
matters and nothing sees it, because the index is legitimately inside
`char line[4096]` and crosses no redzone.

So `status_field` copies the matched line into an allocation of its own
length and parses that. No live over-read was found; this is what makes
one visible if it is ever introduced. The planted read is handed the same
pointer the parse uses, so putting the parse back on the stack buffer
takes the plant with it: that mutation leaves the suite reporting 296
passed beside one FAIL, and nothing else in the harness can tell the
difference.

Worth recording against this collection's own notes, which say static
storage is where ASan goes blind: it is not blind here. A standalone
global array gets a redzone of its own. What was blind in `httpd` was a
fixed array *inside* a static object, where the read crosses no object
boundary.


## One assertion that was wrong before it was right

The constructed-process check first asserted that a process inside
`unshare --user` holds a full capability set. It does not. Capabilities
are recomputed on `execve`, so by the time any program runs in there the
effective set is empty and the kernel says so:
`CapEff: 0000000000000000`. It is `--map-root-user` that makes the
process root in the new namespace and gives it the full set.

Asserting the first version would have been asserting a bug that is not
there. The suite now checks both: plain `--user` must report `(none)`,
and `--map-root-user` must report every bit, counted against the hex the
kernel put in `/proc/self/status`.

## Eleven mutations, ten killed

Each one was applied to the tree and the whole suite run against it, from
a green baseline of 297.

    name decoded one bit out, CAP_NAME[(i+1) % CAP_COUNT]   11 failed
    the (none) case for an empty set removed                50 failed
    the namespace inode read with its bracket left on      153 failed
    the last NS_KIND entry dropped                          15 failed
    seccomp mode 2 named strict                             17 failed
    the parse put back on the 4096-byte stack buffer          1 failed
    the status value truncated at the first tab              15 failed
    one unshare flag deleted from the per-kind rig            7 failed
    the outer-pid resolution broken                         66 failed
    the target made unable to reach its ready line           18 failed

The survivor: widening `i < CAP_COUNT` to `i < 64` in `print_caps`
changes nothing, because the highest capability this kernel defines is 40
and no bit above it is ever set in any set `/proc` reports. It is
equivalent on this machine and reachable only with a crafted status file,
which is item 11.

Two of those numbers are worth more than the others. The one-failure
mutation is the sanitizer plant: 296 assertions still pass beside it, and
nothing else in the harness can see the difference. The seven-failure one
is the deleted `unshare` flag, where every field comparison passes and
only the `declared` lines fail.

## What does not work

- Everything from item 06 onwards in `PLAN.md`. Filesystem reach, mount
  namespaces, flatpak and systemd cross-checks are all unwritten, and
  nothing is `measured` yet.
- The rig cannot vary the uid. `setpriv --reuid 0` is refused
  unprivileged ("setpriv: setresuid failed: Operation not permitted"),
  and inside `unshare --user --map-root-user` only uid 0 is mapped, so
  `--reuid 1000` gives "setpriv: setresuid failed: Invalid argument".
  Every rig runs as uid 1000.
- Seven of the eight namespace kinds cannot be unshared on their own
  here. `unshare --net` and its siblings give "unshare: unshare failed:
  Operation not permitted". All of them work in combination with
  `--user`, which is what the rig does, so no kind is out of reach; but a
  machine where unprivileged user namespaces are off would lose thirteen
  of the fifteen states and the suite would say so rather than quietly
  check less.
- Dropping a bounding capability needs `CAP_SETPCAP`, which this session
  has only inside a user namespace mapped to root. `setpriv
  --bounding-set -chown` on its own gives "setpriv: apply bounding set:
  Operation not permitted". So the chosen capability sets are all built
  inside a user namespace, and a confinement built by a real privileged
  launcher is not what is being read.
- A capability bit above 40 is never set on this kernel, so the branch
  that prints an unnamed bit as `cap_41` cannot be reached from `/proc`.
  Widening its bound to 64 is a mutant nothing kills, and that stays true
  until item 11 can feed a crafted status file in.
- Whether a namespace is shared with PID 1 is the fact a reader wants,
  and `/proc/1/ns` is not readable unprivileged, so it cannot be had.
  Namespaces are compared against this process instead and the output
  says which comparison it made. Inspecting this process, there is
  nothing to compare against and no comparison is printed.
- A seccomp filter count tells you a filter exists. It tells you nothing
  about which syscalls it permits, and there is no way to ask the kernel
  that from outside the process. The output says so on the line itself,
  because the number looks more informative than it is.
- `uid` is printed as the kernel writes it, four tab-separated values for
  real, effective, saved and filesystem uid. Splitting them is item 02's
  leftover.
- Nothing enters another process's namespaces. That needs
  `CAP_SYS_ADMIN`, and a tool that asks for privilege in order to report
  on privilege is the wrong shape. Measurement will happen in a child
  this program launched, never by joining one it did not.
- Linux only, and only with `/proc` mounted.

GPL-3.0-or-later.
