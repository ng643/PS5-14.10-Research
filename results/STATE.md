# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: 192.168.50.10:9026
- kernel_base: 0xFFFFFFFFD0400000
- kernel_base_measured: 2026-11-11 22:14 UTC after relaunch, image 0xFFFFFFFFD0400000-0xFFFFFFFFD6400000 (100MB, 4MB grid: 25 present slots), one isolated present sample at 0xFFFFFFFFC0000000, probe 1331a capture results/1331a_20261111_224332.txt; decode is tag-aligned (tools/decode_fault_scan.py fixed 2026-11-11, the earlier reading was one 4MB sample high)
- last_probe: p817b
- active_question: WebKit chain: the fatal dereference is not the post-flush read (one-shot, p819), not the armed pre-flush buffers (p820b: vtable value is not what it reads), not saved by cycle-1's full ritual (p821); p824 queued via direct.json tests whether the SETTER is the trigger
- next_action: p817c gap-hop descent live on the guide lane: anchor=min vtable slot page, skip one megabyte per lethal gap (one death each, ~3 expected to the module bottom); stage-2 fine via manual cursor {died:false,phase:F,n:M,m:-1}; then magic check at the lowest readable page
- open_risks: CONSOLE-FATAL: /dev/dce ioctl 0x80208217 (group 0x82, function 0x17) blocks the calling thread forever and wedges the whole console -- needs a reboot, not a loader relaunch (1566a, 2026-11-10). Same class: /dev/gc 0xC0048125. Any unknown driver ioctl command word must be treated as console-fatal until measured otherwise: never send one from the loader thread, and never send one at all without the operator's explicit go-ahead.
- notes: licence-reval window likely CLOSED as of 2026-11-19 (GTA-6 launch day): GTA 6 officially requires fw 14.23 (Sony X post Nov 17, no grace); dataminer Lance McDonald + outlets report older fw now loses PSN access for ownership verification (Sony UNCONFIRMED this part); October floor was 14.10 - if floor moved to 14.23, 14.10 sign-in is dead and Hamidashi demo entitlement is unrecoverable without updating (which ends the 14.10 bench). Restore Licences requires PSN sign-in (server-side entitlement refresh, no offline path). WebKit User's Guide lane unaffected (licence-free).
- upstream_note: origin/master carries its own STATE block for a different bench (console 10.0.0.96:9026, kernel_text 0xFFFFFFFFD5000000, allproc 0xFFFFFFFFD85B9EA0, rootvnode 0xFFFFFFFFD8E3B510); kept in git history, not merged into this block (689f2fff)
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
