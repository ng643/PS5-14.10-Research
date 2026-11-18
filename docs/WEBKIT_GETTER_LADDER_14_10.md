# p818 getter ladder — where the WebProcess actually dies

Measured 2026-11-12, console 192.168.1.121, harness `tools/webkit_server.py` (TLS 443, DNS 53),
corpus route `https://192.168.1.185/corpus/p818s<N>.html`. Grade M for every row that reached the
harness; captures under `results/phase13_webkit/p818s*_20261112_*.txt`.

## The instrument

`probes/phase13_webkit/p818-getter-ladder.html` is p672's `.then` getter cut at a chosen point, with
**one** synchronous beacon at the getter exit and nothing in the body that touches the DOM
(`bs()` writes no node). p672 (`p672-iterateclients-callback-dispatch.html:66-76`) runs
`fs.remove()` → `document.fonts.delete(this)` → `document.body.offsetHeight` → `K × ArrayBuffer(192)`
and then returns into `FontFaceSet::load()`. Each rung runs the same prefix and stops.

| rung | body | loads | survived | first beacon missing |
|---|---|---|---|---|
| s1 | `fs.remove()` | 5 | 5 | — |
| s2 | + `delete(this)` | 5 | 5 | — |
| s3 | + `offsetHeight` | 2 | 1 | `RESOLVED` (after `EXIT-stop3,nsp0`) |
| s5 | spray, **then** `offsetHeight` | pending | | |

`?ctl=1` skips only the free and the delete, matching p672's `if(!CTL)` scope (`p672:69`, closing
before the flush at `:70`).

## What the ladder settles

1. **`fs.remove()` is harmless.** Five loads, every one reached `RESOLVED-n3` and `ALIVE-3000`
   (`results/phase13_webkit/p818s1_getter_free_20261112_104952.txt`).
2. **`document.fonts.delete(this)` is harmless.** Five loads, same sequence
   (`..._p818s2_getter_delete_20261112_105103.txt`).
3. **The layout flush is the death.** `YLGFLF` sent `P818-EXIT-stop3,nsp0` and then nothing — no
   `RESOLVED`, no `T1000` — and the console raised *"There is not enough free system memory"*. That
   string is the WebProcess death message, not an allocation failure (`docs/WEBKIT_FINDINGS.md:563`);
   the page allocates 10 KiB at most and the rung allocates **nothing** after the free.
4. It is **probabilistic**, not deterministic: `TQYNUG` (same rung, same bytes) ran to `ALIVE-3000`.
   One alive and one dead matches the 4/5 death rate recorded for p672 (`docs/ALL_PROBES.md:149852`).

## Why p672 dies 4 times in 5

p672's order is free → delete → **flush** → spray. The spray exists to reclaim the freed 192 B
`CSSFontFace` (`docs/WEBKIT_FINDINGS.md:585-596`: allocations inside that window flip survival), but
it is issued *after* the flush that dereferences the freed object. When the freed block is still in
the size-class free list the flush reads engine-authored bytes and survives; when something else in
the recalc took the block first, the flush reads a stranger and the process dies.

The untested rung is therefore s5: **spray between `delete()` and the flush**. If the reclaim is what
saves the surviving 1 in 5, s5 should survive at a much higher rate and report `LEAK-n > 0` — a
buffer whose `+0x58` holds a heap pointer because the engine wrote it while walking the object.

## The 2x2 that finished on the console (2026-11-12, same boot)

Each cell is one probe file; a page that survives self-repeats up to five times, a death ends the run
and costs one manual reload.

| body before the flush | no flush | flush |
|---|---|---|
| `fs.remove()` | s1 alive 5/5 | **`p818e` died** (`BZPUED`: `EXIT-stop3,nsp0`, no `RESOLVED`) |
| `fs.remove()` + `delete(this)` | s2 alive 5/5 | s3 died 1/2, s5 died 1/2 |
| `delete(this)` | — | `p818f` alive 3/3 |
| `fs.remove()` + 4096x80 B spray | — | **`p818g` died** (`SHGFTZ`: `EXIT-stop3`, no `RESOLVED`) |

Read off the table: `document.fonts.delete(this)` is irrelevant to the crash, `fs.remove()` alone is
harmless, and the pair that kills is **style-element removal plus a layout recalc**. A 4096 x 80-byte
spray between them does not prevent it.

Spray position does not matter either: s5 sprayed 32 x 192 B *before* the flush (the reversal of
p672's order) and died at the same rate as s3, and the read-back reported `LEAK-n=0,nz=0` — no
buffer carried an engine-written `+0x58`. That number alone is not proof the spray missed (a buffer
that takes the free and is never written stays zero), so the ledger row says exactly that.

## Why the walking shape survives

`probes/phase13_webkit/p808-80b-table-reclaim.html` runs free -> **4096 x 80 B spray** -> `delete` ->
flush -> **32 x 192 B spray**, and every run of it today (p812, p813, p814, p815, p808 itself) reached
the end of the walk. Removing either the 80-byte spray (`p818e`, `p818g`) or the delete (`p818g`)
makes the same free+flush die. The surviving shape therefore depends on both, which is a heap-ritual
result, not a mechanism: the 80-byte allocations change what the recalc allocates over the freed
block, and the delete changes when the set drops its reference.

Consequence for the chain: the 192-byte reclaim happens **after** the flush that would have used the
object, so the object we own is only touched by whatever the engine does next. `p819` measures
exactly that — arm `+0x00` of every reclaimed buffer with the real `VP` and force one more recalc.

## p819: the reclaim is inert

`results/phase13_webkit/p819_armed_flush_20261112_110605.txt` (39 beacons, ledger M).
`probes/phase13_webkit/p819-armed-flush.html` = p808 unchanged, then `+0x00 = VP` on all 32 reclaimed
buffers, then one more `document.body.offsetHeight`.

```
C2-ARMED-n=32,a0=0x0x821209b28
C2-WILL-FLUSH
C2-AFTER-FLUSH
C2-BUF0-w0=0x821209b28,w58=0x0,w68=0x0
C2-BUF1-w0=0x821209b28,w58=0x1000aad0f0,w68=0x1000ae28b0     (T, W)
C2-DONE-changed=0
```

The second recalc survives and writes nothing: every buffer still holds the `VP` we put there, and the
three buffers that carry `T`/`W` from the walk keep them byte for byte. Buffer 0 is a plain spray
buffer with no engine data (`w58=w68=0`), which is why the walk's `bufl2=1` and this dump disagree on
how many buffers the engine touched — the walk stops at the first hit, this dump prints the first four.

So the free+flush UAF is **one-shot**: the recalc that kills does not run twice, and after the 192-byte
reclaim nothing dereferences the object again. The reclaim gives a read of a dead object, not a live
control point.

The reading is deliberately narrow: `changed=0` proves the engine did not write these buffers during
that recalc. It does not prove the engine skipped the object — a read-only walk through a correct
vtable would also leave them untouched. The field is not observable from JS either way, which is why
the next probe moves the payload to the pre-flush side, where s5 already showed a death is possible.
