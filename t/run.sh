#!/bin/sh
# Oracle: a process whose confinement we constructed, plus util-linux.
#
# The strongest check here is not "does confine agree with setpriv", it is
# "does confine report the confinement we just built". setpriv and unshare
# make a process with known capability sets and known namespaces, and
# confine has to say exactly that.
set -u
cd "$(dirname "$0")/.."

pass=0
fail=0

# A per-run scratch directory. Two concurrent runs of this suite would
# otherwise share whatever fixed path was chosen, and the readiness
# files below are exactly the kind of thing that goes wrong silently
# when they do.
TMP=$(mktemp -d) || exit 2
# The rig parks a process that waits for ever, so an interrupt between
# building one and killing it leaves it running with its scratch
# directory deleted from under it. Thirteen of those were left behind
# once and had to be swept by hand.
rbg=
rtarget=
trap 'kill -9 $rbg $rtarget 2>/dev/null; rm -rf "$TMP"' EXIT INT TERM

ok()   { pass=$((pass + 1)); printf 'ok    %s\n' "$1"; }
nok()  { fail=$((fail + 1)); printf 'FAIL  %s\n' "$1"; [ $# -gt 1 ] && printf '        %s\n' "$2"; }
skip() { printf 'SKIP  %s\n' "$1"; }

eq() { # label want got
	if [ "$2" = "$3" ]; then ok "$1"; else nok "$1" "want [$2] got [$3]"; fi
}

[ -x ./confine ] || make -s confine

# ---------------------------------------------------------------- basics
out=$(./confine 2>&1)
case $out in
*"observed  name"*) ok "reports its own name" ;;
*) nok "reports its own name" "$out" ;;
esac

eq "a non-numeric pid is refused, exit 2" "2" \
   "$(./confine notapid >/dev/null 2>&1; echo $?)"
eq "two arguments are refused, exit 2" "2" \
   "$(./confine 1 2 >/dev/null 2>&1; echo $?)"
eq "a pid that does not exist, exit 1" "1" \
   "$(./confine 999999 >/dev/null 2>&1; echo $?)"

# ----------------------------------------------- the generated name table
# The table must come from the header. If someone replaces it with a typed
# list this catches the drift, because the count is derived twice.
hdr=$(grep -cE '^#define[[:blank:]]+CAP_[A-Z0-9_]+[[:blank:]]+[0-9]+[[:blank:]]*$' \
      /usr/include/linux/capability.h)
gen=$(grep -c '^	\[' caps.h)
eq "every capability in the kernel header is in the table" "$hdr" "$gen"

# The highest bit the header defines must be named, not printed as a
# number. This is the assertion that fails when a new kernel ships.
last=$(grep -E '^#define[[:blank:]]+CAP_[A-Z0-9_]+[[:blank:]]+[0-9]+[[:blank:]]*$' \
       /usr/include/linux/capability.h |
       sed -E 's/.*[[:blank:]]([0-9]+)[[:blank:]]*$/\1/' | sort -n | tail -1)
if grep -q "^	\[$last\] = " caps.h; then
	ok "the highest capability the header defines is named ($last)"
else
	nok "the highest capability the header defines is named ($last)"
fi

# ------------------------------------------------- oracle: setpriv --dump
# setpriv reports the same sets for the current process. Comparing names
# rather than hex is the point: it checks the decoding, not the read.
if command -v setpriv >/dev/null 2>&1; then
	sp=$(setpriv --dump 2>/dev/null |
	     sed -n 's/^Inheritable capabilities: //p' | tr 'A-Z' 'a-z')
	cf=$(./confine | sed -n 's/^observed  cap_inherit  *//p')
	case "$sp" in
	"[none]"|"") sp="(none)" ;;
	esac
	# setpriv separates with ", " and we separate with " ".
	sp=$(printf '%s' "$sp" | tr -d ',')
	eq "inheritable set agrees with setpriv --dump" "$sp" "$cf"
else
	skip "setpriv is not installed, so its half of the capability oracle did not run"
fi

# setpriv --dump reports only the process it runs as, so it cannot be a
# second opinion on a process the rig built. getpcaps and capsh --print
# can, and neither is installed here, so those sets are compared against
# /proc/PID/status and the kernel header and nothing else. Said out loud
# rather than left as an absence nobody notices.
command -v getpcaps >/dev/null 2>&1 || command -v capsh >/dev/null 2>&1 ||
	skip "neither getpcaps nor capsh is installed, so a constructed process's capability sets have no oracle outside /proc and the kernel header"

# ------------------------------------- oracle: a process we constructed
# Two namespaces, built to differ in exactly one way, and confine has to
# tell them apart.
#
# "unshare --user" alone is the wrong expectation and was the first thing
# written here: capabilities are recomputed on execve, so by the time any
# program runs inside it the effective set is empty, and the kernel
# agrees (CapEff 0000000000000000). It is --map-root-user that makes the
# process root in the new namespace and gives it the full set. Asserting
# the first would have been asserting a bug that is not there.
if unshare --user true 2>/dev/null; then
	plain=$(unshare --user ./confine | sed -n 's/^observed  cap_effective  *//p')
	eq "plain --user: caps are dropped on exec, and confine says so" \
	   "(none)" "$plain"

	rooted=$(unshare --user --map-root-user ./confine |
	         sed -n 's/^observed  cap_effective  *//p')
	case $rooted in
	*chown*sys_admin*checkpoint_restore*)
		ok "--map-root-user: the full set, named from first bit to last" ;;
	*)
		nok "--map-root-user: the full set, named from first bit to last" \
		    "got [$rooted]" ;;
	esac

	# The bits the kernel set, counted, against the names we printed.
	hex=$(unshare --user --map-root-user grep ^CapEff /proc/self/status |
	      sed 's/.*\t//')
	want=$(python3 -c "print(bin(int('$hex',16)).count('1'))")
	got=$(printf '%s' "$rooted" | wc -w)
	eq "every bit the kernel set is named exactly once" "$want" "$got"
else
	skip "unshare --user is not permitted here, so the constructed-process oracle did not run"
fi

# no_new_privs is a bit we can set from outside the program under test,
# which makes it the cheapest end-to-end check there is.
if command -v setpriv >/dev/null 2>&1; then
	got=$(setpriv --no-new-privs ./confine | sed -n 's/^observed  no_new_privs  *//p')
	eq "setpriv --no-new-privs is observed as 1" "1" "$got"
	got=$(./confine | sed -n 's/^observed  no_new_privs  *//p')
	eq "and without it, as 0" "0" "$got"
fi

# ----------------------------------------------- oracle: lsns, namespaces
# lsns prints the inode of each namespace a pid is in. Every number
# confine reports for itself must be one lsns agrees with.
if command -v lsns >/dev/null 2>&1; then
	bad=0
	checked=0
	for kind in cgroup ipc mnt net pid time user uts; do
		mine=$(./confine | sed -n "s/^observed  ns_$kind  *\([0-9][0-9]*\).*/\1/p")
		[ -n "$mine" ] || continue
		theirs=$(lsns -n -o NS -t "$kind" -p $$ 2>/dev/null | tr -d ' ')
		[ -n "$theirs" ] || continue
		checked=$((checked + 1))
		[ "$mine" = "$theirs" ] || { bad=$((bad + 1)); printf '        %s: confine %s, lsns %s\n' "$kind" "$mine" "$theirs"; }
	done
	if [ "$checked" -eq 0 ]; then
		skip "lsns reported no namespaces for this shell"
	elif [ "$bad" -eq 0 ]; then
		ok "every namespace inode agrees with lsns ($checked kinds)"
	else
		nok "every namespace inode agrees with lsns" "$bad of $checked disagree"
	fi
else
	skip "lsns is not installed, so the namespace oracle did not run"
fi

# --------------------------------- oracle: a namespace we made on purpose
# unshare --uts changes exactly one namespace. confine has to report that
# one as different and the rest as the same, which is a stronger claim
# than "reports some numbers".
if unshare --user --uts true 2>/dev/null; then
	before=$(./confine | sed -n 's/^observed  ns_uts  *\([0-9][0-9]*\).*/\1/p')
	after=$(unshare --user --uts ./confine |
	        sed -n 's/^observed  ns_uts  *\([0-9][0-9]*\).*/\1/p')
	if [ -n "$after" ] && [ "$before" != "$after" ]; then
		ok "unshare --uts moves exactly the uts namespace, and confine sees it"
	else
		nok "unshare --uts moves exactly the uts namespace, and confine sees it" \
		    "before [$before] after [$after]"
	fi

	same=$(unshare --user --uts ./confine |
	       sed -n 's/^observed  ns_net  *\([0-9][0-9]*\).*/\1/p')
	net=$(./confine | sed -n 's/^observed  ns_net  *\([0-9][0-9]*\).*/\1/p')
	eq "and leaves the net namespace alone" "$net" "$same"

	# Inspecting another process is the only case where the comparison
	# means anything, so the target writes its own pid down. Finding it
	# with pgrep picked up a stale sleep from an unrelated job and
	# reported the wrong namespace as proof that this worked.
	# Inside $TMP rather than from a bare mktemp: the trap sweeps $TMP,
	# and a bare mktemp leaves the file behind on any path that does not
	# reach the rm below, which an interrupt is.
	pf="$TMP/target.pid"
	unshare --user --uts sh -c "echo \$\$ > $pf; sleep 5" &
	bg=$!
	i=0
	while [ ! -s "$pf" ] && [ $i -lt 50 ]; do i=$((i + 1)); sleep 0.1; done
	target=$(cat "$pf" 2>/dev/null)
	if [ -n "$target" ] && [ -d "/proc/$target" ]; then
		got=$(./confine "$target" |
		      sed -n 's/^observed  ns_uts  *[0-9][0-9]*  *//p')
		eq "another process in its own uts namespace reads as differing" \
		   "differs from this process" "$got"
		got=$(./confine "$target" |
		      sed -n 's/^observed  ns_net  *[0-9][0-9]*  *//p')
		eq "and its net namespace, untouched, reads as the same" \
		   "same as this process" "$got"
	else
		skip "could not start a target in its own namespace"
	fi
	kill $bg 2>/dev/null
	wait $bg 2>/dev/null
	rm -f "$pf"

	# Self-inspection has nothing to compare against, and saying "same
	# as this process" there is a tautology dressed as a fact.
	got=$(./confine | sed -n 's/^observed  ns_uts  *[0-9][0-9]*  *//p')
	eq "inspecting itself, confine offers no comparison" "" "$got"
else
	skip "unshare --user --uts is not permitted here"
fi

# The comparison it could not make has to be stated, not quietly skipped.
if [ ! -r /proc/1/ns/mnt ]; then
	case $(./confine) in
	*"/proc/1/ns is not readable"*)
		ok "says which comparison it made when init is unreadable" ;;
	*)
		nok "says which comparison it made when init is unreadable" ;;
	esac
fi

# ------------------------------------------------------- seccomp reading
# The mode names have to be right, and the line has to say what it does
# NOT tell you. A filter count is not a policy.
case $(./confine | sed -n 's/^observed  seccomp  *//p') in
*"filter(s) installed"*) ok "the seccomp line names the mode and the filter count" ;;
*) nok "the seccomp line names the mode and the filter count" ;;
esac

# --------------------------- oracle: a process whose filters we installed
# Everything above about the seccomp line was checked against a process
# with no filter: mode 0, count 0. A reader that printed "disabled, 0"
# unconditionally passed every one of them. t/seccompd.c installs a
# known number of permissive filters and waits, so the other case
# exists.
#
# Two filters, not one. A reader that treats the presence of filtering
# as "1" is right for the common case and wrong here, and the kernel
# counts them separately for exactly that reason.
if gcc -std=c11 -O1 -w -o "$TMP/seccompd" t/seccompd.c 2>/dev/null; then
	for want in 1 2; do
		"$TMP/seccompd" "$want" > "$TMP/ready.$want" 2>"$TMP/sderr.$want" &
		sdpid=$!
		i=0
		while [ $i -lt 50 ]; do
			grep -q '^ready ' "$TMP/ready.$want" 2>/dev/null && break
			i=$((i + 1)); sleep 0.1
		done
		if ! grep -q '^ready ' "$TMP/ready.$want" 2>/dev/null; then
			nok "the seccomp target started with $want filter(s)" \
			    "$(head -1 "$TMP/sderr.$want" 2>/dev/null)"
			kill "$sdpid" 2>/dev/null
			continue
		fi
		line=$(./confine "$sdpid" | sed -n 's/^observed  seccomp  *//p')
		nnp=$(./confine "$sdpid" | sed -n 's/^observed  no_new_privs  *//p')
		# Killed by PID. `pkill -f seccompd` would match this script's
		# own command line as well, which is how that reflex takes the
		# suite down with the target.
		kill "$sdpid" 2>/dev/null
		wait "$sdpid" 2>/dev/null

		eq "a process with $want filter(s) reports mode filter" \
		   "2 (filter), $want filter(s) installed" "$line"
		eq "and no_new_privs, which seccomp required to be set" "1" "$nnp"
	done

	# The whole point of the item: the count is not a policy. The
	# filters installed above permit everything, and confine must not
	# imply otherwise anywhere in its output.
	"$TMP/seccompd" 1 > "$TMP/ready.p" 2>/dev/null &
	sdpid=$!
	i=0
	while [ $i -lt 50 ]; do
		grep -q '^ready ' "$TMP/ready.p" 2>/dev/null && break
		i=$((i + 1)); sleep 0.1
	done
	out=$(./confine "$sdpid" 2>/dev/null)
	kill "$sdpid" 2>/dev/null; wait "$sdpid" 2>/dev/null
	if printf '%s' "$out" | grep -qiE 'syscall|permits|allows|denies|blocked'; then
		nok "the seccomp line claims nothing about what the filter permits" \
		    "$(printf '%s' "$out" | grep -iE 'syscall|permits|allows|denies|blocked' | head -2)"
	else
		ok "the seccomp line claims nothing about what the filter permits"
	fi
else
	skip "could not build t/seccompd.c, so a filtered process was not read"
fi

# ------------------------------------ the sanitizer's blind spot, measured
# A buffer larger than its data turns the sanitizer off. The variant that
# applies here is a read past the DATA which is still inside the BUFFER:
# it crosses no redzone, so there is nothing to report. confine parses
# /proc, and the Name field is written by the process being inspected, so
# the question is not academic.
#
# Four reads are planted one past the end of something and each one is
# run, because reasoning about which the sanitizer sees gives the wrong
# answer. Exit 86 is ASan's, set here because confine exits only 0, 1 or
# 2 by itself, so the code cannot be mistaken for a refusal or a crash.
if gcc -std=c11 -g -O1 -w -DCONFINE_OVERREAD \
       -fsanitize=address,undefined -o "$TMP/confine-or" confine.c 2>/dev/null &&
   ASAN_OPTIONS=exitcode=86 "$TMP/confine-or" >/dev/null 2>&1; then
	# The control. If this is silent the sanitizer is not working and
	# nothing below it means anything.
	ASAN_OPTIONS=exitcode=86 CONFINE_OVERREAD=stack "$TMP/confine-or" \
		>/dev/null 2>"$TMP/or.stack"; rc=$?
	if [ "$rc" = 86 ] && grep -q 'stack-buffer-overflow' "$TMP/or.stack"; then
		ok "a read past a stack array is caught, as stack-buffer-overflow"
	else
		nok "a read past a stack array is caught" \
		    "exit $rc, so the sanitizer is not instrumenting and the rest of this block proves nothing"
	fi

	# CAP_NAME has static storage. METHOD records a case where that
	# class was blind, and it is not blind here: a standalone global
	# array gets a redzone of its own. What was blind in httpd was a
	# fixed array INSIDE a static object, where the read crosses no
	# object boundary. Worth having measured rather than assumed.
	ASAN_OPTIONS=exitcode=86 CONFINE_OVERREAD=table "$TMP/confine-or" \
		>/dev/null 2>"$TMP/or.table"; rc=$?
	if [ "$rc" = 86 ] && grep -q 'global-buffer-overflow' "$TMP/or.table"; then
		ok "a read past the static capability name table is caught, as global-buffer-overflow"
	else
		nok "a read past the static capability name table is caught" "exit $rc"
	fi

	# The fix. status_field parses an allocation the size of the line,
	# so a read one past it has a redzone to hit. Remove the strdup and
	# this plant has nothing to point at and stops compiling.
	ASAN_OPTIONS=exitcode=86 CONFINE_OVERREAD=exact "$TMP/confine-or" \
		>/dev/null 2>"$TMP/or.exact"; rc=$?
	if [ "$rc" = 86 ] && grep -q 'heap-buffer-overflow' "$TMP/or.exact"; then
		ok "a read past the exact copy of a /proc line is caught, as heap-buffer-overflow"
	else
		nok "a read past the exact copy of a /proc line is caught" "exit $rc"
	fi

	# The blind spot itself, which is the reason the copy exists.
	ASAN_OPTIONS=exitcode=86 CONFINE_OVERREAD=big "$TMP/confine-or" \
		>/dev/null 2>"$TMP/or.big"; rc=$?
	if [ "$rc" = 0 ] && [ ! -s "$TMP/or.big" ]; then
		ok "and a read past the data inside a 4096-byte buffer holding it is NOT caught"
	else
		nok "a read past the data inside a 4096-byte buffer holding it is still not caught" \
		    "exit $rc, which is good news rather than bad: the sanitizer has improved and this check can go"
	fi
else
	skip "no sanitizer build, so the planted one-past-the-end reads did not run"
fi

# --------------------------------- oracle 1: a process we built on purpose
# Item 05. confine inspects a process's confinement, and inspecting
# whatever process happens to be there tests very little: whatever /proc
# said is the answer, and there is nothing to disagree with. A rig that
# chooses the namespace set, the capability sets and the number of
# seccomp filters produces an answer that was known before confine ran.
#
# Three parties, and the pairs come apart. The rig DECLARES a state; the
# kernel REPORTS what it built; confine READS it. Rig and kernel agreeing
# while confine disagrees is a confine bug. Rig and kernel disagreeing
# means the rig did not build what it declared, which is the likely
# failure here, because most of these states need privileges an ordinary
# session does not have. t/cmp.py tests those two pairs separately and
# labels its lines INTENT- or not.
#
# What is reachable here was probed rather than assumed: a user namespace
# unprivileged, every other kind only in combination with one, and
# setpriv able to drop a bounding bit only once mapped to root inside
# one. The README records the measurements and PLAN.md what is blocked.
rigs_built=0
rigs_refused=0

# rig LABEL FILTERS INTENT LAUNCHER...
#
# Runs t/seccompd under LAUNCHER. It installs FILTERS permissive seccomp
# filters, prints a ready line and waits, so the state is complete before
# anything reads /proc. INTENT goes to t/cmp.py on top of the four fields
# every rig fixes.
rig() {
	rlabel=$1
	rfilters=$2
	rintent="Name=seccompd Seccomp=2 Seccomp_filters=$2 NoNewPrivs=1 $3"
	shift 3

	: > "$TMP/rig.ready"
	: > "$TMP/rig.err"
	"$@" "$TMP/seccompd" "$rfilters" >"$TMP/rig.ready" 2>"$TMP/rig.err" &
	rbg=$!
	i=0
	while [ $i -lt 100 ]; do
		grep -q '^ready ' "$TMP/rig.ready" 2>/dev/null && break
		i=$((i + 1)); sleep 0.05
	done

	# The pid on the ready line is the target's pid in its OWN pid
	# namespace, which is 1 under unshare --pid, and reading /proc/1
	# would inspect this container's init instead. unshare --fork leaves
	# the target as the only child of the backgrounded process; with no
	# --fork the backgrounded process execs the target itself and has no
	# children. Name=seccompd in every rig's intent is what catches a
	# resolution that lands on the wrong process either way.
	rtarget=$(tr ' ' '\n' < "/proc/$rbg/task/$rbg/children" 2>/dev/null |
	          sed -n '1p')
	[ -n "$rtarget" ] || rtarget=$rbg

	if ! grep -q '^ready ' "$TMP/rig.ready" 2>/dev/null; then
		# Not a wrong answer. The rig never got a process into the
		# state, so confine was never asked anything.
		rigs_refused=$((rigs_refused + 1))
		nok "$rlabel: the rig built a process" \
		    "$(head -1 "$TMP/rig.err")"
	else
		rigs_built=$((rigs_built + 1))
		printf '%s\n' "$rlabel" >> "$TMP/rig.built"
		python3 t/cmp.py "$rtarget" ./confine $rintent \
		        > "$TMP/rig.cmp" 2>&1
		while read -r verdict rest; do
			case $verdict in
			# "declared" marks the rig-against-kernel pair. Without
			# it a line saying the state is right and a line saying
			# confine read it right look the same in the log, and
			# they are the two halves this section exists to keep
			# apart.
			INTENT-OK)      ok "$rlabel: declared, and built, $rest" ;;
			INTENT-BAD)     nok "$rlabel: declared $rest" ;;
			OK)             ok "$rlabel: $rest" ;;
			BAD)            nok "$rlabel: $rest" ;;
			REFUSED)
				rigs_refused=$((rigs_refused + 1))
				skip "$rlabel: refused, $rest" ;;
			*) nok "$rlabel: t/cmp.py printed something unexpected" \
			       "$verdict $rest" ;;
			esac
		done < "$TMP/rig.cmp"
	fi

	# SIGKILL, and the target before the launcher. Both halves were
	# found by this hanging for ever on the --pid rig. unshare --fork
	# BLOCKS SIGINT and SIGTERM while it waits for its child
	# (SigBlk 0000000000004002), so killing the launcher does nothing;
	# and the child is pid 1 of its own pid namespace, which discards
	# every signal from an ancestor namespace that it has no handler
	# for, SIGKILL and SIGSTOP excepted. So the obvious kill left both
	# alive and the suite sat in wait with no output.
	kill -9 "$rtarget" 2>/dev/null
	kill -9 "$rbg" 2>/dev/null
	wait "$rbg" 2>/dev/null
}

if [ -x "$TMP/seccompd" ]; then
	: > "$TMP/rig.built"
	# The full bounding set is the kernel's number, not a literal: it is
	# decided by CAP_LAST_CAP and a literal here would be a claim about
	# one kernel version.
	bnd=$(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status)
	nochown=$(printf '%x' $(( 0x$bnd & ~(1 << 0) )))
	nochown_nosysadmin=$(printf '%x' $(( 0x$bnd & ~((1 << 0) | (1 << 21)) )))
	kill_bit=$(printf '%x' $(( 1 << 5 )))

	# No namespace of its own and no capabilities. This is the state
	# every check above ran against, so it is here to be compared with
	# the others rather than for its own sake.
	rig "plain" 1 "CapEff=0 CapPrm=0 CapBnd=$bnd ns:user=same ns:uts=same" env
	rig "plain, two filters" 2 "ns:user=same" env

	if unshare --user true 2>/dev/null; then
		# Capabilities are recomputed on execve, so a program running
		# inside a plain --user holds nothing. --map-root-user is what
		# makes it root in the new namespace.
		rig "user namespace" 1 \
		    "CapEff=0 CapPrm=0 CapInh=0 CapAmb=0 ns:user=moved ns:uts=same" \
		    unshare --user --fork
		rig "user namespace, mapped to root" 1 \
		    "CapEff=$bnd CapPrm=$bnd CapBnd=$bnd ns:user=moved" \
		    unshare --user --map-root-user --fork

		# A chosen capability set, which is the point: neither all nor
		# none. Dropping a bounding bit needs CAP_SETPCAP, which this
		# session has only inside a user namespace mapped to root.
		rig "bounding set less chown" 1 \
		    "CapBnd=$nochown CapEff=$nochown CapPrm=$nochown" \
		    unshare --user --map-root-user --fork \
		    setpriv --bounding-set -chown
		rig "one inheritable and ambient bit" 1 \
		    "CapInh=1 CapAmb=1 CapBnd=$bnd" \
		    unshare --user --map-root-user --fork \
		    setpriv --inh-caps +chown --ambient-caps +chown

		# Each of the other seven kinds on its own. One moved and one untouched in every
		# rig, because "reports some numbers" is not the claim: it has
		# to report the one that moved as moved.
		for pair in uts:uts ipc:ipc net:net pid:pid mount:mnt \
		            cgroup:cgroup time:time; do
			flag=${pair%:*}
			kind=${pair#*:}
			other=ipc
			[ "$kind" = ipc ] && other=uts
			rig "unshare --$flag alone" 1 \
			    "ns:$kind=moved ns:$other=same ns:user=moved" \
			    unshare --user "--$flag" --fork
		done

		rig "all eight kinds at once" 1 \
		    "ns:user=moved ns:uts=moved ns:ipc=moved ns:net=moved ns:pid=moved ns:mnt=moved ns:cgroup=moved ns:time=moved" \
		    unshare --user --uts --ipc --net --pid --mount --cgroup --time --fork

		# Namespaces, capabilities and seccomp filters chosen together,
		# which is what the item asked for. Nothing above combines all
		# three, and a reader can be right about each one separately
		# and wrong about the file it reads them from.
		rig "namespaces, capabilities and filters together" 2 \
		    "ns:uts=moved ns:net=moved ns:ipc=same CapBnd=$nochown_nosysadmin CapInh=$kill_bit CapAmb=$kill_bit" \
		    unshare --user --map-root-user --uts --net --fork \
		    setpriv --bounding-set -chown,-sys_admin \
		            --inh-caps +kill --ambient-caps +kill
	else
		skip "unshare --user is not permitted here, so only the plain rigs ran"
	fi

	# Assert the new path ran. A namespace comparison over a rig that
	# silently failed to unshare passes vacuously, and the privileges
	# these states need make that the likely failure rather than a
	# theoretical one. Per state, because one state built fifteen times
	# and fourteen refused would total fifteen and look fine.
	states=0
	empty=0
	while read -r label; do
		states=$((states + 1))
		[ -n "$label" ] || empty=$((empty + 1))
	done < "$TMP/rig.built"
	if [ "$states" -gt 0 ] && [ "$empty" -eq 0 ] &&
	   [ "$states" = "$(sort -u "$TMP/rig.built" | wc -l)" ]; then
		ok "every constructed state built exactly one process ($states states, $rigs_built built, $rigs_refused refused)"
	else
		nok "every constructed state built exactly one process" \
		    "$states lines, $(sort -u "$TMP/rig.built" | wc -l) distinct, $rigs_refused refused"
	fi
else
	skip "t/seccompd was not built, so the constructed-process rig did not run"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
