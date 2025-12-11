# confine: plan

## Contract

`confine PID` reports what a running process can actually do: its
namespaces, its capability sets, whether `no_new_privs` is set, whether a
seccomp filter is installed and how many, and which of a set of sensitive
paths it can reach.

Every line it prints is labelled with where the fact came from. There are
three kinds and they are never mixed:

    observed   read from a named file under /proc/PID
    declared   taken from whatever launched it, such as a flatpak
               manifest or a systemd unit
    measured   an operation was attempted and this is what the kernel did

The distinction is the whole point. Existing tools report the declaration
and stop. `--filesystem=home` in a flatpak manifest is a declaration;
whether that app can read `~/.ssh/id_ed25519` is a measurement, and the
two are not the same question.

## Hard invariant

Nothing labelled `measured` may be printed unless the operation was
attempted during this run, and nothing labelled `observed` may be printed
unless it was read from a file that exists. A tool that guesses and
labels the guess as a measurement is worse than no tool, because it is
the reassurance that stops someone checking.

Second: no input may make confine crash, hang or read out of bounds.
Every input here is a file under /proc written by the kernel, except the
ones written by a process that chose its own `/proc/PID/cmdline`, and
those are attacker-controlled.

## Oracle, ranked by how little we control it

1. A process whose confinement we constructed. `unshare` and
   `setpriv` build a process with exactly known namespaces, capability
   sets and `no_new_privs`, and confine must report exactly that and
   nothing else. This is the strongest oracle available because the
   ground truth is not an opinion.
2. The kernel's answer to an attempted operation. For the `measured`
   lines there is no second opinion to want: either the open succeeded or
   it returned EACCES.
3. `lsns` from util-linux, for namespace identity. Its inode numbers
   must match ours for every namespace of every process it lists.
4. `setpriv --dump`, for the capability sets of the current process.
5. `/usr/include/linux/capability.h`, for the capability name table.
   The table is generated from the header at build time, never typed in,
   so a kernel that adds CAP_ANYTHING does not silently become "cap 41".
6. `systemd-analyze security`, for units. Ranked last because it
   scores rather than reports, and its scoring is an opinion.

## Non-goals

- Changing anything. confine reports. `jail` and `seccompc` in this
  collection apply confinement; mixing the two in one tool makes a
  reporting bug into a security bug.
- Entering another process's namespaces. That needs CAP_SYS_ADMIN, and a
  tool that asks for privilege to tell you about privilege is the wrong
  shape. Measurement happens in a child we launched, never by joining
  something we did not.
- A sandbox escape detector. It reports reach; deciding whether a given
  reach is acceptable is the operator's.
- Windows, macOS, or any kernel without /proc.
- A GUI. Flatseal already edits flatpak permissions.

## Commit sequence

- [x] 01 the capability name table, generated from the kernel header
      why: everything else prints names, and a table typed by hand is a
           table that rots. Generating it first means the rot cannot
           start.
- [x] 02 `confine PID`: capability sets and no_new_privs, observed
      why: the smallest complete fact, four bitmasks and a flag, with
           setpriv --dump as an oracle for the current process.
- [x] 03 namespaces: which of the eight, and whether each is shared with
      PID 1
      why: lsns gives inode numbers to compare against, and "shared with
           init" is the fact a reader actually wants.
      files: confine.c t/run.sh
      proves: all eight kinds plus the two _for_children links, with every
              inode checked against lsns. unshare --user --uts moves
              exactly one namespace and confine reports that one as moved
              and the rest as unchanged.
      found: "shared with init" is the fact a reader wants and it cannot
             be had here: /proc/1/ns is not readable unprivileged, so the
             comparison is against this process and the output says which
             comparison it made. Claiming the first while measuring the
             second would be the exact failure this project is shaped
             against.
             And comparing the target against ourselves is a tautology
             when the target IS ourselves. The first version printed
             "same as this process" for every namespace including one
             unshare had just created, which reads like a fact. Self
             inspection prints no comparison at all now.
      note: the test for this first found its target with pgrep, which
            picked up a stale sleep from an unrelated job and reported
            the wrong namespace as proof that it worked. The target
            writes its own pid to a file.
- [x] 04 seccomp mode and filter count, and what that does NOT tell you
      why: /proc says a filter exists and says nothing about what it
           permits, and the README has to say so before anyone trusts the
           line.
      done: the reading was already there; what was missing was anything
           to read. Every check of the seccomp line ran against a process
           with no filter at all, mode 0 and count 0, so a reader that
           printed "disabled, 0 filter(s)" unconditionally passed all of
           them.
           t/seccompd.c installs a known number of permissive filters and
           waits. Two filters and not one, because a reader that treats
           the presence of filtering as 1 is right for the common case
           and wrong here, and the kernel counts them separately for that
           reason. It needs no privileges: PR_SET_NO_NEW_PRIVS makes an
           unprivileged seccomp(2) legal, and no_new_privs being set is
           asserted too, since the filter could not exist without it.
           Three mutations, all caught, none of which the old check could
           see: the count hardcoded to 1, mode 2 named strict, and the
           mode always read as 0.
           And the point of the item is its own case: the filters
           installed permit everything, and confine's output is required
           to contain no word suggesting it knows what any filter
           permits.
- [x] 05 a constructed-process test rig: unshare and setpriv build a
      target with known confinement, confine reports it, the suite
      compares
      why: oracle 1, and the one that makes every later item cheap to
           check.
      files: t/cmp.py t/run.sh confine.c
      proves: fifteen constructed states, each built once and counted,
              each read field by field. Every capability set, the uid
              line, the name, no_new_privs, the seccomp mode and filter
              count, and every namespace link the kernel lists under
              /proc/PID/ns rather than a list of our own. 297 assertions.
              Capability names are turned back into a bitmask using
              /usr/include/linux/capability.h, so caps.h is not its own
              oracle: a name decoded one bit out stops matching. The
              mask and the number of words are both required, because a
              bit named twice gives the right mask.
      found: the rig has to be checked against the kernel separately
             from confine, and that is most of the value. t/cmp.py
             states each rig's intent as /proc fields and tests those
             with confine not involved. Deleting one unshare flag gives
             seven failures all reading "declared ns:uts is moved, got
             same"; without that half the namespace comparison still
             passes, because confine and /proc agree about the namespace
             the rig failed to leave.
             setpriv --ambient-caps +chown exits 0 unprivileged and
             raises nothing. CapAmb stays 0000000000000000. A rig built
             on it declares a state it does not have, and the intent
             check is the only thing that says so.
             The pid on a target's own ready line is its pid inside its
             own pid namespace, which is 1 under unshare --pid, so
             reading /proc/1 inspects this container's init instead. The
             rig resolves the outer pid from the launcher's children and
             every rig asserts Name=seccompd, which is what catches a
             resolution landing on the wrong process: with the children
             read broken, 66 assertions fail and the first is
             "declared Name is seccompd, got unshare".
             unshare --fork BLOCKS SIGINT and SIGTERM while waiting for
             its child (SigBlk 0000000000004002), and the child is pid 1
             of its own pid namespace, which discards any signal from an
             ancestor namespace it has no handler for. So the obvious
             kill left both processes alive and the suite sat in wait
             with no output for as long as it was given. SIGKILL, target
             first.
             ns_time_for_children was being compared against nothing
             until the kernel's own directory listing became the list:
             dropping the last NS_KIND entry now fails 15 assertions.
      BLOCKED here, measured rather than guessed, uid 1000 in a podman
             container with CapEff 0000000000000000:
             unshare of cgroup, ipc, mnt, net, pid, time or uts on its
             own: "unshare: unshare failed: Operation not permitted".
             All seven succeed in combination with --user, which is
             permitted unprivileged, so the rig builds every kind that
             way and none of them is actually out of reach.
             setpriv --bounding-set -chown: "setpriv: apply bounding
             set: Operation not permitted". Works inside unshare --user
             --map-root-user, which is how the rig drops a bounding bit.
             setpriv --inh-caps +chown: "setpriv: apply capabilities:
             Operation not permitted". Same remedy.
             setpriv --reuid 0: "setpriv: setresuid failed: Operation
             not permitted". Inside --map-root-user, --reuid 1000 gives
             "setpriv: setresuid failed: Invalid argument", because only
             uid 0 is mapped there. No rig varies the uid.
             getpcaps and capsh are not installed, so a constructed
             process's capability sets have no oracle outside /proc and
             the kernel header. The suite prints a SKIP saying so.
             /proc/1/ns stays unreadable, so "shared with init" is still
             unavailable; item 03 already records that.
- [ ] 06 `confine -- CMD`: run a command and measure its reach
      why: the first `measured` output, and the first time the tool says
           something no existing tool says.
- [ ] 07 filesystem reach: a named set of sensitive paths, each probed
      for read and write
      why: the question people actually have, and the reason the
           declared/measured split exists.
- [ ] 08 mount namespace reporting from /proc/PID/mountinfo
      why: reach inside a mount namespace is decided by what is mounted,
           so the reach report is incomplete without it.
- [ ] 09 flatpak cross-check: declared permissions against observed state
      why: this is where declared and observed diverge most often, and
           twelve apps on this machine to test it against.
- [ ] 10 systemd unit cross-check against systemd-analyze security
      why: the last oracle, and the one that needs the others working
           first.
- [ ] 11 a truncation and corruption sweep over every /proc file parsed
      why: /proc/PID/cmdline is written by the process being inspected.
- [ ] 12 README with what does not work, in detail
      why: last, so the numbers in it are the numbers the suite prints.
