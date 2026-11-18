# The Sony WebKit build configuration, read from source (14.00 drop)

> **Evidence grade [S]**: read directly out of Sony's own WebKit source tree.
> **Date:** 2026-11-11. **Scope warning:** this is the 14.00 source drop, the console is
> 14.10. These are port-level *defaults*; a build can override a default, so every
> consequence below is a hypothesis until a probe measures it. What the source does
> settle is the direction of each default and the exact code that reads it.

## Source

`local/wk1400/WebKit_1400.zip` — 1,637,794,253 B, 414,182 entries, Sony's PS5 WebKit
source drop, root `WebKit-1400/WebKit-1400/`. Extracted partially at
`local/wk1400/x/WebKit-1400/WebKit-1400/` (only `Configurations/` and `JSTests/`); the
`Source/` tree is read directly out of the zip, so nothing else needs extracting.
`local/wk1400/index.pkl` (52 MB) and `src_manifest.pkl` index the same archive.

## The flags, verbatim

`Source/cmake/OptionsPlayStation.cmake`:

```cmake
# Turn off JIT
WEBKIT_OPTION_DEFAULT_PORT_VALUE(ENABLE_JIT PRIVATE OFF)
WEBKIT_OPTION_DEFAULT_PORT_VALUE(ENABLE_FTL_JIT PRIVATE OFF)
WEBKIT_OPTION_DEFAULT_PORT_VALUE(ENABLE_DFG_JIT PRIVATE OFF)

# Don't use IsoMalloc
WEBKIT_OPTION_DEFAULT_PORT_VALUE(USE_ISO_MALLOC PRIVATE OFF)
```

Complete set of the 35 port values in that file:

| OFF | ON |
|---|---|
| `ENABLE_JIT`, `ENABLE_FTL_JIT`, `ENABLE_DFG_JIT` | `ENABLE_API_TESTS` |
| **`USE_ISO_MALLOC`** | `ENABLE_FULLSCREEN_API` |
| `ENABLE_ACCESSIBILITY` (overridden later in the same file) | `ENABLE_TRACKING_PREVENTION` |
| `USE_AVIF`, `USE_JPEGXL` | `ENABLE_NETWORK_CACHE_SPECULATIVE_REVALIDATION` |
| `ENABLE_ASYNC_SCROLLING`, `ENABLE_GPU_PROCESS` | `ENABLE_NETWORK_CACHE_STALE_WHILE_REVALIDATE` |
| `ENABLE_WEB_AUDIO`, `ENABLE_VARIATION_FONTS` | `ENABLE_PERIODIC_MEMORY_MONITOR` |
| `ENABLE_CONTEXT_MENUS`, `ENABLE_FTPDIR`, `ENABLE_GEOLOCATION` | **`ENABLE_REMOTE_INSPECTOR`** |
| `ENABLE_IMAGE_DIFF`, `ENABLE_MATHML` | `ENABLE_RESOURCE_USAGE`, `ENABLE_SMOOTH_SCROLLING` |
| `ENABLE_NETSCAPE_PLUGIN_API`, `ENABLE_NOTIFICATIONS` | `ENABLE_WEB_CRYPTO` |
| `ENABLE_USER_MESSAGE_HANDLERS`, **`ENABLE_WEBGL`** | **`ENABLE_WEBDRIVER`** |
| `ENABLE_XSLT`, `ENABLE_CSS_COMPOSITING` | `ENABLE_ACCESSIBILITY`, `ENABLE_VIDEO` |

## Consequence 1 — there is no JIT, so there is no DFG and no FTL

`ENABLE_JIT OFF` implies `ENABLE_DFG_JIT`/`ENABLE_FTL_JIT` are 0 (they are also set OFF
explicitly) and `ENABLE_YARR_JIT` is 0, because `Source/WTF/wtf/PlatformEnable.h` gates
each of them on `ENABLE(JIT)`:

```c
#if !defined(ENABLE_DFG_JIT) && ENABLE(JIT)
#define ENABLE_DFG_JIT 1
...
#if !defined(ENABLE_YARR_JIT) && ENABLE(JIT)
#define ENABLE_YARR_JIT 1
```

Every DFG/FTL-based technique in this repository is therefore untestable **by
construction**, and its negative results are void rather than informative. The affected
rows are the ones whose probe had to reach tiered compilation to mean anything:

- p602 "5M integer loop in 49 ms → DFG confirmed" — the timing claim is what it is, but
  the tier attribution cannot be right if `ENABLE_JIT` is 0. The loop is LLInt, and a
  49 ms reading over 5M iterations needs re-measuring with a ratio discriminator before
  it is quoted again.
- p606/p607 (CVE-2024-23222 constant-property folding), p621 (CVE-2024-44308), p622
  (CVE-2023-41993), p643 (CVE-2018-4233 CreateThis), p644 (CVE-2021-1789), p645
  (CVE-2020-9802), p646 (CVE-2019-8623), p659/p662 (YARR JIT) — all DFG/JIT-dependent.
  A "PATCHED" verdict from any of them is not evidence that Sony patched anything; the
  code path never compiled.

The prior note in `docs/WEBKIT_CVE_POSTCHERRY_INFOLEAKS_2026-11-10.md` — "PS5 WebKit is
LLInt-only (no DFG/FTL/JIT)" — is **correct**, and it was right for the reason it gave
(`ENABLE(JIT)` off). The same document's claim that this makes p659 "config-silent" also
holds.

## Consequence 2 — IsoMalloc is off, so size-class isolation between JS and WebCore does not exist

`# Don't use IsoMalloc` is Sony's own comment. `USE_ISO_MALLOC` is what switches
bmalloc's per-type heaps (`IsoHeap`, `bmalloc::isoAllocate`) on; with it OFF, a
`WTF::HashTable` allocation and an `ArrayBuffer`'s data allocation of the same size come
out of the **same** bmalloc heap and the **same** size class.

That is consistent with the one reclaim this project has measured directly: a 192-byte
`ArrayBuffer` takes the chunk of a freed 192-byte `CSSFontFace`
(`docs/FONTFACE_RECLAIM_LEAK_14_10.md`, p563 `P563-HIT-b19-s192-o0-n9`; control
`P563-ALL-CLEAN-104`). A JS-allocated buffer reclaiming WebCore C++ storage is exactly
what iso-malloc-off predicts.

It contradicts, as a *build property*, the blocker recorded in `CLAUDE.md`:

> "bmalloc iso-heap: ArrayBuffer(80) cannot reclaim WTF::HashTable — p613 confirmed 4096
> ArrayBuffer(80) spray modified 0/4096 signature bytes in the 80B table block. HashTable
> and ArrayBuffer live in DIFFERENT bmalloc iso-heaps. The 80B reclaim-for-forge strategy
> is structurally impossible."

p613 (`probes/phase13_webkit/p613-80b-reclaim-test.html`) does **not** establish that.
Its phase 2 frees the table by running 50 rounds of allocate-and-drop
(`for(var g=0;g<50;g++){var garbage=[]; for(var k=0;k<500;k++) garbage.push(new ArrayBuffer(256)); garbage=null;}`)
and then sprays — but nothing in the probe verifies that the collection actually happened,
or that the wrapper it needed collected was collected. A live table has no hole to fill,
the spray lands elsewhere, phase 3 writes into the *original* table, and the signature
scan reports `0/4096`. The negative is therefore ambiguous between "different heaps" and
"nothing was freed", and the source says the first explanation is not available.

The same repository already documents the second explanation and the fix, in
`docs/ATTACK_PRIORITY_REFERENCE.md`: p653 v1-v5 found that the free is **blocked by
design** in the p613 shape, because `document.fonts.load()` builds an internal `Promise.all`
over the faces' loaded promises, the UAF'd face's promise never settles, and the
`LoadRequest` keeps its refs alive — so the GC that would free the wrapper and its table
never runs. The documented unpin route is `font-display: fallback` (~3.1 s) or `optional`
(~0.1 s), which reaches `faceFinished()` and drops both the GC pin and the C++ strong ref
(cobrajet302gt, issue #178, recorded as the ordering constraint in
`docs/EXPLOITATION_STATUS.md`: `unpin → forge +0x58 → GC trigger → ~FontFace() → vtable
dispatch`). **A reclaim test that sprays without unpinning first is testing a live object.**

## Consequence 3 — there is no Gigacage

`Source/bmalloc/bmalloc/Gigacage.h`:

```c
#if ((BOS(DARWIN) || BOS(LINUX)) && \
    (BCPU(X86_64) || (BCPU(ARM64) && !defined(__ILP32__) && (!BPLATFORM(IOS_FAMILY) || BPLATFORM(IOS)))))
#define GIGACAGE_ENABLED 1
#else
#define GIGACAGE_ENABLED 0
#endif
```

`BOS_LINUX` and `BOS_DARWIN` are set from `__linux__`/`__APPLE__`; the PlayStation port is
`__SCE__` (`Source/bmalloc/bmalloc/BPlatform.h`: `#if defined(__SCE__) #define
BPLATFORM_PLAYSTATION 1`). FreeBSD is not in the list at all, so even a toolchain that
also defines `__FreeBSD__` lands on `GIGACAGE_ENABLED 0`. **There is no butterfly cage and
no JSValue cage**, so `JSArray` butterflies are ordinary bmalloc allocations.

`CLAUDE.md`'s "Gigacage active (JSArray butterfly isolation) — p600 … type confusion via
butterfly reclaim is structurally impossible" is contradicted by the source in the same
way: p600's 0/24576 is a probe result, not a build property.

## What this reopens

The two blockers that made the FontFace chain a dead end were both build properties that
the source says do not hold. What is left is a *practical* question, not a structural one:

1. **The 80-byte table block.** If the wrapper is genuinely collected, the table is
   freed, and an `ArrayBuffer(80)` spray of the same class should be able to take it. The
   oracle is already in hand: `forgeRead` (p691/p807) reads an arbitrary kernel-free
   address into a CSS style string, and the block's metadata sits at `T−0x10`
   (`deletedCount@−0x10`, `keyCount@−0xC`, `tableSizeMask@−0x08`, `tableSize@−0x04`).
   Writing a unique 8-byte signature into each sprayed buffer and reading `T−0x10+0x48`
   back answers "did my bytes land in the table block" with one read and no inference.
2. **A controlled `m_clients` table with no text base needed.** `iterateClients` walks the
   buckets and calls a virtual method on each client. If the table is ours, the client
   pointer is ours, and the vtable pointer we point at can be a **real** vtable — `VP` is
   leaked per boot (p691, 16/16 boots p804). A fake object whose vtable is `VP` gets a
   controlled `this` into a real virtual function. That needs no text base, because no
   address we supply is invented: every pointer comes from the leak.
3. **`ENABLE_WEBDRIVER ON` and `ENABLE_REMOTE_INSPECTOR ON`.** Both are enabled for this
   port. WebDriver is an automation endpoint that speaks WebDriver over HTTP; Remote
   Inspector is the WebSocket protocol behind Safari's Develop menu. If either is
   reachable from the console's network stack, the browser can be driven without the
   User's Guide DNS redirect — and the Inspector protocol evaluates JS in the page realm.
   Neither has been probed. See `docs/BROWSER_ENTRY_INFRA_2026-10-19.md` for the entry
   work already done.

## What the source does *not* settle

- Whether the 14.10 build uses these defaults. Only a device measurement can say.
- Anything about the binary layout: the archive is source, not the shipped
  `libSceWebKit2`, so it cannot supply the vtable RVA (`EXPLOITATION_STATUS.md`
  blocker 2) and it cannot supply gadget offsets.
- Whether `ENABLE_ACCESSIBILITY` ends up on or off: the file sets it OFF and then ON,
  and the later value wins, but a `WEBKIT_OPTION` pass could still change it.

## Verification

- `python tools/verify_offline.py` — unaffected by this document; run after any probe is
  added.
- The two claims that would falsify Consequence 2 quickly: an 80-byte `ArrayBuffer` spray
  that lands in the table block (proves sharing), or a 192-byte `ArrayBuffer` that ever
  fails to reclaim a freed `CSSFontFace` on a clean boot (would suggest a class gate).

## Next experiment — p808 (design, not yet written)

Question: **can a sprayed `ArrayBuffer(80)` occupy the freed 80-byte `m_clients` block, and
can the engine tell us so?** One read answers it; no inference about heaps is needed.

1. Trigger the UAF once with the p691/p807 shape (`document.fonts.load('1em vf, v1','AB')`,
   `then` getter frees, 192-byte spray with `w[0x82]=3`, `w[3]=0x80`, `mj=0x1000+k`).
2. Find the hit buffer and read `L1 = T` from `+0x58`, `L2 = W` from `+0x68` (p563 hit
   signature: rc writes and a non-zero table pointer).
3. **Unpin before doing anything else.** Add `font-display: optional` to the `@font-face`
   and wait for `faceFinished()` (~0.1 s), *then* drop the JS refs. Without this step the
   `LoadRequest` holds the face's refs and no GC can free the wrapper — that is the state
   p613 tested, and it is why its table was never freed.
4. Null `+0x58` in the hit buffer first, so the eventual destructor's `removeClient` reads a
   null table and skips instead of walking a stale one (p599 v4a: null survives).
5. Spray `N` `ArrayBuffer(80)`s, each carrying a unique 8-byte signature at **block offset
   `0x48`** (block base is `T−0x10`, so the signature lands at `T+0x38`), plus forged
   metadata `deletedCount@0x00=0, keyCount@0x04=0, tableSizeMask@0x08=7, tableSize@0x0C=8`.
   Vary the signature per buffer so a hit names its own index.
6. Read `T−0x10` for 0x50 bytes through `forgeRead` and look for any sprayed signature, and
   read the four metadata dwords.
7. Outcomes:
   - signature present → the 80-byte table block is reclaimable with JS-owned bytes; the
     `m_clients` forge is live and the p613 blocker is a probe artifact.
   - metadata unchanged and no signature → either the free did not happen (check step 3
     ran) or the table is still referenced elsewhere; report which, do not conclude
     isolation.
   - process dies on the read → `T−0x10` is not readable in this state; fall back to
     reading `T+0x38` alone.

The read in step 6 needs a live oracle face whose `style` getter rebuilds from a forged
descriptor, so the oracle face must be a *different* face from the victim. p807 already
carries both faces in one `load()`; p808 should keep the oracle face in `document.fonts`
and unpin only the victim.

What this does not need: a text base. Every pointer involved (`T`, `W`, `VP`) comes from
the leak, so a successful reclaim turns into a forged `m_clients` whose client vtable can
be the **real** `VP` — a controlled `this` into a real virtual function.

## Measured against the running browser (2026-11-12, 14.10, same console)

Two of the source-level readings were confirmed and one open lane closed, all on page loads that
cannot reach the kernel:

| probe | capture | result |
|---|---|---|
| `p822-wasm-capability.html` | `results/phase13_webkit/p822_wasm_capability_20261112_120820.txt` | `typeof WebAssembly` is **undefined**; the page stops at `NOWASM` |
| `p823-offscreencanvas-fresh.html` | `results/phase13_webkit/p823_offscreencanvas_20261112_121007.txt` | `typeof OffscreenCanvas` is **undefined**; all three shapes `ReferenceError`; `createImageBitmap` **is** a function |

So `ENABLE_WEBASSEMBLY` resolved through `${ENABLE_JIT_DEFAULT}` to OFF rather than through the
`USE_64KB_PAGE_BLOCK` branch, and `ENABLE_OFFSCREEN_CANVAS` is off as well. `createImageBitmap`
surviving without `OffscreenCanvas` is worth remembering: the two are gated separately, so presence of
one says nothing about the other.

Together with `Source/cmake/OptionsPlayStation.cmake` these are the browser surfaces that are *not*
present on this console: JIT, DFG, FTL, YARR JIT, WebAssembly, WebGL, WebAudio, MathML, XSLT,
OffscreenCanvas, IsoMalloc, Gigacage, async scrolling, GPU process, variation fonts, image diff,
notifications, user message handlers, FTP directory listing, geolocation, context menus, Netscape
plugin API, CSS compositing. What remains is LLInt JavaScript, the DOM/CSS pipeline, the font stack,
image decoders, and the network stack.
