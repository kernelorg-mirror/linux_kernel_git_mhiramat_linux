.. SPDX-License-Identifier: GPL-2.0

=======================================
Watchpoint probe (wprobe) Event Tracing
=======================================

.. Author: Masami Hiramatsu <mhiramat@kernel.org>

Overview
--------

Wprobe event is a dynamic event based on the hardware breakpoint, which is
similar to other probe events, but it is for watching data access. It allows
you to trace which code accesses a specified data.

As same as other dynamic events, wprobe events are defined via
`dynamic_events` interface file on tracefs.

Synopsis of wprobe-events
-------------------------
::

  w[:[GRP/][EVENT]] SPEC [FETCHARGS]                     : Probe on data access

 GRP            : Group name for wprobe. If omitted, use "wprobes" for it.
 EVENT          : Event name for wprobe. If omitted, an event name is
                  generated based on the address or symbol.
 SPEC           : Breakpoint specification.
                  [r|w|rw]@<ADDRESS|SYMBOL[+|-OFFS]>[:LENGTH]

   r|w|rw       : Access type, r for read, w for write, and rw for both.
                  Default is rw if omitted.
   ADDRESS      : Address to watch (hexadecimal). MUST be in kernel space.
   SYMBOL[+|-OFFS] : Symbol name to watch. (Optional positive/negative offset)
   LENGTH       : Length of the data to watch in bytes. (1, 2, 4, or 8)
                  Default is 4.

  FETCHARGS      : Arguments. Each probe can have up to 128 args.
   $addr         : Fetch the accessing address.
   $value        : Fetch the memory value at the accessing address (same as +0($addr)).
   @ADDR         : Fetch memory at ADDR (ADDR should be in kernel)
   @SYM[+|-offs] : Fetch memory at SYM +|- offs (SYM should be a data symbol)
   +|-[u]OFFS(FETCHARG) : Fetch memory at FETCHARG +|- OFFS address.(\*1)(\*2)
   \IMM          : Store an immediate value to the argument.
   NAME=FETCHARG : Set NAME as the argument name of FETCHARG.
   FETCHARG:TYPE : Set TYPE as the type of FETCHARG. Currently, basic types
                  (u8/u16/u32/u64/s8/s16/s32/s64), hexadecimal types
                  (x8/x16/x32/x64), "char", "string", "ustring", "symbol", "symstr"
                  and bitfield are supported.
   (STRUCT[,ASGN])FETCHARG->MEMBER[->MEMBER] : If BTF is supported, typecast
                  FETCHARG to a pointer to STRUCT and then dereference the
                  pointer defined by ->MEMBER. ASGN can be specified optionally.
                  If ASGN is specified, FETCHARG will be cast to the same offset
                  position as the ASGN member, rather than to the beginning of
                  the STRUCT.
   (STRUCT[,ASGN])(FETCHARG)->MEMBER[->MEMBER] : typecast can nest, so the above
                  can also be used with another FETCHARG.

   (\*1) This is useful for fetching a field of data structures.
   (\*2) "u" means user-space dereference.

For the details of TYPE, see :ref:`kprobetrace documentation <kprobetrace_types>`.

Usage examples
--------------
Here is an example to add a wprobe event on a variable `jiffies`.
::

  # echo 'w:my_jiffies w@jiffies' >> dynamic_events
  # cat dynamic_events
  w:wprobes/my_jiffies w@jiffies:4
  # echo 1 > events/wprobes/enable
  # cat trace | head
  #           TASK-PID     CPU#  |||||  TIMESTAMP  FUNCTION
  #              | |         |   |||||     |         |
           <idle>-0       [000] d.Z1.  717.026259: my_jiffies: (tick_do_update_jiffies64+0xbe/0x130)
           <idle>-0       [000] d.Z1.  717.026373: my_jiffies: (tick_do_update_jiffies64+0xbe/0x130)

You can see the code which writes to `jiffies` is `tick_do_update_jiffies64()`.

Notes
-----
Wprobe event does not disable itself even if the module is unloaded.
For example, if you add a wprobe event on a module variable, and then
unload the module, the wprobe event will still be enabled. This is for
watching the address is used unexpectedly after the module is unloaded.

Combination with trigger action
-------------------------------
The event trigger action can extend the utilization of this wprobe.

- set_wprobe:WPEVENT:FIELD[+|-ADJUST][:COUNT]
- set_wprobe:WPEVENT:(STRUCT[,ASGN])EVENT_FIELD->MEMBER[+|-ADJUST][:COUNT]
- clear_wprobe:WPEVENT[:FIELD[+|-ADJUST][:COUNT]]
- clear_wprobe:WPEVENT[:(STRUCT[,ASGN])EVENT_FIELD->MEMBER[+|-ADJUST][:COUNT]]

Set these triggers to the target event, then the WPROBE event will be
setup to trace the memory access at FIELD[+|-ADJUST] address.
If BTF is supported, the target address can also be resolved using BTF
struct offset resolution: `(STRUCT[,ASGN])EVENT_FIELD->MEMBER[+|-ADJUST]`.
Here, EVENT_FIELD is an event field containing a pointer to STRUCT (or to
the ASGN member if ASGN is specified), and MEMBER is the struct member whose
offset is resolved automatically via BTF.
When clear_wprobe is hit, if FIELD is NOT specified, the WPEVENT is
forcibly cleared. If FIELD[+|-ADJUST] is set, it clears WPEVENT only
if its watching address is the same as the FIELD[+|-ADJUST] value.
If COUNT is specified, it will set/clear WPEVENT only if it hits COUNT
times.

Notes:
- set_wprobe only works on the wprobe which is NOT set a valid address yet,
  and it must be enabled after the trigger is set.
- clear_wprobe only works on the wprobe which is set a valid address, and it
  will be soft-disabled after the trigger is cleared.
- Therefore, if a trigger sets/clears a wprobe, other/same trigger events
  will not work (on the same event) while the wprobe is set.

The set_wprobe trigger does not change the type and length, these
must be set when creating a new wprobe.

The WPROBE event must be disabled when setting the first trigger
(either set_wprobe or clear_wprobe) and it will be busy afterwards.
Once managed by triggers, additional set_wprobe and clear_wprobe
triggers targeting the same WPROBE event can be attached to other
events in the same trace instance in any order. Attaching a trigger
to a manually enabled WPROBE event, enabling a trigger-managed WPROBE
event from another trace instance, or sharing one WPROBE event across
different trace instances is rejected with -EBUSY. Unlike enable_event
triggers, removing the last wprobe trigger force-disables the WPROBE
event (even if set_wprobe had activated it) and restores its configured
address so hardware debug registers are released and the watchpoint
does not stay armed on a stale dynamic address.
Recommended usage is to add a new wprobe at invalid dummy address (-1)
and keep it disabled.

Wprobe triggers only support target addresses in kernel memory. If a
set_wprobe trigger evaluates to a user-space memory address or NULL
pointer, the trigger action ignores the update and skips setting the
watchpoint.

Wprobe triggers are not supported on kprobe_events, because kprobes
themselves can use software breakpoints which conflicts with wprobe
operation.


For example, trace the first 8 bytes of the dentry data structure passed
to do_truncate() until it is deleted by dentry_kill().
(Note: all tracefs setup uses '>>' so that it does not kick do_truncate())
::

  # echo 'w:watch rw@-1:8 address=$addr value=+0($addr)' >> dynamic_events
  # echo 'f:truncate do_truncate dentry=$arg2' >> dynamic_events
  # echo 'set_wprobe:watch:dentry' >> events/fprobes/truncate/trigger
  # echo 'f:dentry_kill dentry_kill dentry=$arg1' >> dynamic_events
  # echo 'clear_wprobe:watch:dentry' >> events/fprobes/dentry_kill/trigger
  # echo 1 >> events/fprobes/truncate/enable
  # echo 1 >> events/fprobes/dentry_kill/enable

  # echo aaa > /tmp/hoge
  # echo bbb > /tmp/hoge
  # echo ccc > /tmp/hoge
  # rm /tmp/hoge

Then, the trace data will show::

 # tracer: nop
 #
 # entries-in-buffer/entries-written: 20/20   #P:4
 #
 #                                _-----=> irqs-off/BH-disabled
 #                               / _----=> need-resched
 #                              | / _---=> hardirq/softirq
 #                              || / _--=> preempt-depth
 #                              ||| / _-=> migrate-disable
 #                              |||| /     delay
 #           TASK-PID     CPU#  |||||  TIMESTAMP  FUNCTION
 #              | |         |   |||||     |         |
    run_target.sh-90      [002] ...1.    47.475343: truncate: (do_truncate+0x4/0xf0) dentry=0xffff88800500ef20
    run_target.sh-90      [002] d.Z..    47.475539: watch: (lookup_fast+0x48/0x110) address=0xffff88800500ef20 value=0x8200080
    run_target.sh-90      [002] d.Z..    47.475545: watch: (path_openat+0x118/0xaa0) address=0xffff88800500ef20 value=0x8200080
    run_target.sh-90      [002] d.Z..    47.475549: watch: (path_openat+0x137/0xaa0) address=0xffff88800500ef20 value=0x8200080
    run_target.sh-90      [002] d.Z..    47.475554: watch: (path_openat+0x1ce/0xaa0) address=0xffff88800500ef20 value=0x8200080
    run_target.sh-90      [002] d.Z..    47.475558: watch: (path_openat+0x94c/0xaa0) address=0xffff88800500ef20 value=0x8200080
    run_target.sh-90      [002] ...1.    47.475562: truncate: (do_truncate+0x4/0xf0) dentry=0xffff88800500ef20
               rm-869     [003] d.Z..    47.475962: watch: (lookup_fast+0x48/0x110) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z..    47.475966: watch: (path_lookupat+0x11d/0x2a0) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z..    47.475975: watch: (lookup_fast+0x48/0x110) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z..    47.475979: watch: (path_lookupat+0x11d/0x2a0) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z..    47.475989: watch: (lookup_dcache+0x2f/0x80) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z..    47.475992: watch: (lookup_one_qstr_excl+0x3b/0xf0) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z..    47.475996: watch: (may_delete_dentry+0x27/0x1e0) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z..    47.476000: watch: (may_delete_dentry+0x124/0x1e0) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z..    47.476012: watch: (vfs_unlink+0x81/0x3b0) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z1.    47.476050: watch: (d_make_discardable+0x21/0xc0) address=0xffff88800500ef20 value=0x8200080
               rm-869     [003] d.Z1.    47.476054: watch: (d_make_discardable+0x3a/0xc0) address=0xffff88800500ef20 value=0x200080
               rm-869     [003] ...2.    47.476056: dentry_kill: (dentry_kill+0x0/0x410) dentry=0xffff88800500ef20
               rm-869     [003] .l.2.    47.476102: dentry_kill: (dentry_kill+0x0/0x410) dentry=0xffff88800500ef20

You can see the watch event is correctly configured on the dentry.
