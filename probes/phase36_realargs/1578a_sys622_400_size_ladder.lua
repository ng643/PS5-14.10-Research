-- CRASH_CLASS: HIGH
-- PROBE 1578a: sys 622 cmd 0x400 -- does the death depend on the copy SIZE or on arg3?
--
-- prior art:
--   docs/DEAD_ENDS.md 622 entry (the kill happens whenever the copyin succeeds)
--   results/phase17_new_vectors/245a_sys622_400_size1_20261021_212411.txt
--       [A] arg3 NULL, sizes 0x40/1/0x18 -> -1, alive
--       [B] arg3 = page start, size 1     -> process died (no post-call line)
--   results/phase17_new_vectors/247a_sys622_copy_size_20261021_212549.txt
--       arg3 = page_end - room, size = room, rooms 0x18/0x19/0x20/0x28/0x30 -> -1, alive
--   results/phase17_new_vectors/244a_sys622_400_size_20261021_212220.txt
--       arg3 NULL, size 0 -> died
--   results/kernel_handlers/asm/sys_548.asm PART B style of contract reading is
--       in docs/SYSCALL_CONTRACTS_13_60.md; the 13.60 622 body is 0xffffffff8b19cd40 and
--       the 0x400 case is 0x8b19ce9b: copyin(kdst=[rbp-0x70], usrc=arg3, len=arg4) then
--       call 0x8ad55240(proc, arg1, &buf, &status).
--
-- The two captures disagree and nothing explains it: 245a died with a mapped arg3 at
-- size 1, 247a survived with a mapped arg3 at size 0x18 placed at the END of the page.
-- The variables that differ are the size and the arg3 offset inside the page, so this
-- probe measures both with the smallest call set, least-lethal first. Every call is
-- preceded by its own print, so the phase that dies is identifiable from the capture.
--
-- Order and why (least lethal first, and the known-surviving control first of all):
--   [B] arg3 = page_end-0x18, 0x18    -- reproduction of 247a's surviving shape. It must run
--                                        first: it is the only mapped-arg3 shape ever recorded
--                                        alive, so it is the control that proves the process and
--                                        the mapping were healthy before anything suspect runs.
--   [A] arg3 = page start, size 0x18  -- 247a's size at 245a's offset. Alive => the size matters,
--                                        dead => the page-start offset is what matters.
--   [C] arg3 = page start, size 0x40  -- the EINVAL-door shape at full size (244a's size with a
--                                        valid source instead of NULL).
--   [D] arg3 = page start, size 1     -- reproduction of 245a's death, last.

print("=== PROBE 1578a: sys 622 CMD 0x400, SIZE LADDER ===")
print("")

local function to_num(v)
    if type(v) == "table" and v.tonumber then return v:tonumber() end
    return tonumber(v) or 0
end
local function make_syscall(num)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    t.syscall_no = num
    setmetatable(t, getmetatable(syscall.pipe))
    return t
end
local function safe_rd(addr)
    local ok, val = pcall(function() return memory.read_dword(addr) end)
    if ok then return to_num(val) end
    return nil
end
local function safe_wd(addr, val)
    return pcall(function() memory.write_dword(addr, val) end)
end
local function get_hi_lo(val)
    if type(val) == "table" and val.h then return val.h, val.l end
    return 0, to_num(val)
end
local function hexs(v)
    if type(v) == "table" and v.tonumber then v = v:tonumber() end
    if type(v) ~= "number" then return tostring(v) end
    if v < 0 then return tostring(v) end
    return string.format("0x%X", v)
end
local function q(x)
    return uint64(string.format("0x%X", x))
end

local sc622 = make_syscall(622)
local sc477 = make_syscall(477)
local sc547 = make_syscall(547)

local pid = to_num(make_syscall(20)(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
print(string.format("pid=%d", pid))

-- One page for the source, a second for arg2 so the two slots can never be confused.
local page = sc477(uint64(0), uint64(0x4000), uint64(0x33), uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local ph, pl = get_hi_lo(page)
local page_ok = not (ph == 0xFFFFFFFF and pl == 0xFFFFFFFF) and pl >= 0x1000 and ph < 0x1000
if not page_ok then
    print(string.format("[!] mmap1 failed: %s (hi=0x%X lo=0x%X) -- abort", hexs(page), ph, pl))
    print("=== PROBE 1578a ABORT ===")
    return
end
-- The mapping lives above 32 bits (0x3_xxxxxxxx), so the address must be rebuilt from BOTH
-- halves. 246a died because it kept only the low half and passed an unmapped address.
local base = ph * 4294967296 + pl
if base ~= base or base < 0x1000 then
    print(string.format("[!] base rebuild failed: 0x%X -- abort", base))
    print("=== PROBE 1578a ABORT ===")
    return
end
print(string.format("page=%s hi=0x%X lo=0x%X base=0x%X", hexs(page), ph, pl, base))

-- Fill the source page with a recognisable byte and confirm it is writable.
for i = 0, 0x3FFC, 4 do safe_wd(base + i, 0x41414141) end
print(string.format("src[0]=%s src[last]=%s", hexs(safe_rd(base)), hexs(safe_rd(base + 0x3FFC))))

-- arg2 buffer: separate allocation, sentinel-filled so a kernel write is visible.
local arg2 = memory.alloc(0x200)
for i = 0, 0x1FC, 4 do safe_wd(arg2 + i, 0xDEADBEEF) end

-- 547 on the source page, so the capture proves the mapping before any 622 call.
local rec = memory.alloc(0x20)
for i = 0, 0x1C, 4 do safe_wd(rec + i, 0) end
-- 1479b:95-99 is the working shape: the record is seeded at +0 with 0x20 and the call takes
-- zeroes past the two pointers.
safe_wd(rec, 0x20)
print(string.format("[0] 547 on 0x%X", base))
local ok547, r547 = pcall(function()
    return sc547(uint64(base), uint64(rec), uint64(0), uint64(0), uint64(0), uint64(0))
end)
print(string.format("    547 rv=%s", ok547 and hexs(r547) or "PCALL"))
local r0, r4, r8, rc, rp = safe_rd(rec) or 0, safe_rd(rec + 4) or 0, safe_rd(rec + 8) or 0,
    safe_rd(rec + 0xC) or 0, safe_rd(rec + 0x10) or 0
print(string.format("    +00=%08X +04=%08X +08=%08X +0C=%08X prot=%08X flags=%08X",
    r0, r4, r8, rc, rp, safe_rd(rec + 0x14) or 0))
-- A 547 that does not describe this mapping means every arg3 below is unmapped and would read
-- as a clean set of -1s, which is exactly the 246a trap. Abort instead.
local rv547 = 0
if ok547 then
    local t = r547
    if type(t) == "table" and t.tonumber then t = t:tonumber() end
    rv547 = tonumber(t) or 0
end
if rv547 ~= 0 or rp == 0 then
    print(string.format("[!] 547 does not confirm the mapping (rv=%s prot=0x%X) -- abort",
        hexs(rv547), rp))
    print("=== PROBE 1578a ABORT ===")
    return
end
print("[0] mapping confirmed")

local function call622(label, src, size)
    for i = 0, 0x1FC, 4 do safe_wd(arg2 + i, 0xDEADBEEF) end
    print(string.format("  -> %-30s arg3=%s size=0x%X", label, hexs(src), size))
    local ok, ret = pcall(function()
        return sc622(uint64(0x400), uint64(0), uint64(arg2), q(src), uint64(size), uint64(0))
    end)
    print(string.format("  <- %-30s ret=%-20s arg2[0]=%s arg2[4]=%s",
        label, ok and hexs(ret) or "PCALL-FAIL", hexs(safe_rd(arg2)), hexs(safe_rd(arg2 + 4))))
end

print("")
print("[B] page end - 0x18, size 0x18 (247a's surviving shape, control)")
call622("page end 0x18", base + 0x4000 - 0x18, 0x18)

print("")
print("[A] page start, size 0x18")
call622("page start 0x18", base, 0x18)

print("")
print("[C] page start, size 0x40")
call622("page start 0x40", base, 0x40)

print("")
print("[D] page start, size 1 (245a's killing shape, last)")
call622("page start 1", base, 1)

print("")
print("=== PROBE 1578a COMPLETE ===")
