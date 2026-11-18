-- CRASH_CLASS: HIGH
-- PROBE 1578b: sys 622 cmd 0x400 -- the armed lookup door (D3), reached for the first time
--
-- prior art:
--   docs/HANDLER_SHAPE_HUNT_14_10.md "Update 2026-11-11 (2)/(3)" -- the four doors of the
--   worker 0xffffffff8ad55240, read instruction by instruction from .local/ktext_ins.pkl:
--     D1  0x8ad55318 cmp qword [r15+0x10],0 / je 0x8ad55364   (+0x10 == 0)
--     D2  0x8ad5531f cmp qword [r15],0     / je 0x8ad5537f   (+0x00 == 0)
--     D3  0x8ad55334 lea rax,[r14-0x2001] / cmp rax,-0x2001 / ja 0x8ad553a2
--          ja is taken iff 1 <= [r15+8] <= 0x2000              (the lookup door)
--     D4  0x8ad55343 mov eax,0x16 ... jmp 0x8ad55415          (EINVAL tail, out of range)
--   results/phase17_new_vectors/247a_sys622_copy_size_20261021_212549.txt
--       0x18-0x30 at the page END, zero-filled page, all ret=-1, alive -> D1 every time
--   results/phase36_realargs/1578a_sys622_400_size_ladder_20261111_222844.txt
--       the same 0x18 shape at the page end but with a 0x41414141 page -> DIED on the first
--       call, i.e. [r15+8] = 0x4141414141414141 is out of range and took D4. So D4 is lethal
--       and no armed shape has ever been run.
--   results/phase17_new_vectors/245a_sys622_400_size1_20261021_212411.txt  (size 1, page
--       start, zero page -> died)  and 244a (size 0, NULL arg3 -> died)
--   review agent://Review1577a2: the lookup id is arg1 (sub), not arg4; both lookup tails
--       call the ring writer (tag 0x2704 success at 0x8ad556d1, 0x2705 failure at 0x8ad55469);
--       0x8ac191d0 is copyout, so [buf+0x10] and [buf+0x18] are 4-byte copyout destinations,
--       which is why every armed shape needs them mapped to be observable.
--   622 contract: 622(cmd, sub, arg2 = status out, arg3 = user buffer, arg4 = size <= 0x40).
--
-- D1 is the only shape ever recorded alive, and it always returns -1 without touching the
-- buffer, so every armed shape below is new ground. Order, least lethal first, each call
-- preceded by its own print so a death names itself:
--   [0] 247a verbatim: arg3 = page end - 0x18, zeros, size 0x18 -> D1. First, because it is
--       the only shape with a surviving capture; a death here means the lane is flaky and no
--       later phase can be attributed to its door
--   [A] +0x10 = page+0x2000, +0x18 = 0   -> rcx == 0 -> 0x8ad555aa -> lookup, timeout 0
--   [B] +0x10 = page+0x2000, +0x18 = page+0x3000 -> the dword at +0x3000 is copied IN, then
--       the same lookup; on lookup success a 4-byte copyout lands back at +0x3000, so [B]
--       carries the only direct observation of the +0x18 slot's meaning
--   [C] [B]'s shape with sub = a real namedobj handle (557) -- if the id space is the shared
--       handle table, this is the one call that can reach the success continuation
--   [D] +0x08 = 0x3000 (out of range but small) -> D4; last because it should die, and with
--       +0x08 = 0x3000 instead of 0x4141... it also tells whether the D4 death depends on the
--       magnitude of the value (a pointer deref) or on the door alone
--
-- Return-code oracle (agent://Review1577a2, checked against the 622 return path at 0x8b19db42):
--   2      the lookup ran and found no object (the worker's ENOENT; this is the EXPECTED
--          result for D3 with sub=0, and it is not a failure of the probe)
--   0x16   EINVAL, i.e. one of D1/D2/D4 ran (22 decimal)
--   4      lookup success: the worker returned 0 and the status dword was copied to arg2,
--          so STATUS changes from its 0xDEADBEEF seed
--   other negative  the 622 body's own early reject (copyin from arg3, or the size gate)
--   rv = 0 is NOT reachable through this worker, so a 0 is an anomaly worth recording.
-- [C] arms a bogus base on purpose: the lookup-SUCCESS continuation computes
-- `[buf+0x08] + 0x154` (0x8ad5595f) and passes it to 0x8ad564d0, so a death in [C] is
-- ambiguous between "the id space is not shared" and "the success path died on our
-- 0x1154" - that is why [C] runs after [B] and before the expected-fatal [D].
--
-- What a COMPLETE run proves: D3 survives for these shapes on this boot, whether [buf+0x18]
-- is really a user pointer, whether sub reaches the object table. It does NOT prove the
-- success continuation is safe, and it cannot read the object pointer the lookup stores in a
-- kernel stack slot.

print("=== PROBE 1578b: sys 622 CMD 0x400, ARMED LOOKUP DOOR ===")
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
local function U(x) return uint64(string.format("0x%X", x)) end
local function safe_rd(addr)
    local ok, val = pcall(function() return memory.read_dword(addr) end)
    if ok then return to_num(val) end
    return nil
end
local function safe_rq(addr)
    local ok, val = pcall(function() return memory.read_qword(addr) end)
    if ok then return val end
    return nil
end
local function safe_wd(addr, val)
    local ok = pcall(function() memory.write_dword(addr, val) end)
    return ok
end
local function safe_wq(addr, val)
    local ok = pcall(function() memory.write_qword(addr, val) end)
    return ok
end
local function N(v)
    if type(v) == "table" then
        if v.tonumber then return v:tonumber() end
        if v.l then return tonumber(v.l) or 0 end
    end
    return tonumber(v) or 0
end
local function hexs(v)
    local n = N(v)
    if n < 0 then return string.format("-0x%X", -n) end
    return string.format("0x%X", n)
end

local function get_hi_lo(val)
    if type(val) == "table" and val.h then return to_num(val.h), to_num(val.l) end
    local n = N(val)
    return math.floor(n / 4294967296), n % 4294967296
end

local function count_changed(addr, n, want)
    local c = 0
    for i = 0, n - 1 do
        local v = safe_rd(addr + i * 4)
        if v == nil or v ~= want then c = c + 1 end
    end
    return c
end

local pid = to_num(getpid and getpid() or 0)
print(string.format("pid=%d", pid))

-- [0] one page for the buffer, one for arg2, one scratch, one copyin source
local sc477 = make_syscall(477)
local page = 0
local okm, pm = pcall(function()
    return sc477(uint64(0), uint64(0x4000), uint64(3), uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
end)
if not okm then
    print(string.format("[0] mmap raised (%s) -- abort", hexs(pm)))
    print("=== PROBE 1578b ABORT ===")
    return
end
-- MAP_FAILED reaches Lua as full-width -1. A plain number -1 splits into
-- floor(-1/2^32) = -1 (not 0xFFFFFFFF) and -1 % 2^32 = 0xFFFFFFFF, so the pair test
-- below would pass and every later address would be nonsense. Reject the sign first.
local oknum = true
do
    local probe_v = pm
    if type(probe_v) == "table" and probe_v.tonumber then probe_v = probe_v:tonumber() end
    if type(probe_v) == "number" and probe_v < 0 then oknum = false end
end
local ph, pl = get_hi_lo(pm)
-- the mapping lives above 32 bits (0x3_xxxxxxxx), so it must be rebuilt from BOTH halves;
-- MAP_FAILED is full-width -1, and a page-aligned address has a low half >= 0x1000.
local page_ok = oknum and not (ph == 0xFFFFFFFF and pl == 0xFFFFFFFF) and ph < 0x1000 and pl >= 0x1000
if page_ok then page = ph * 4294967296 + pl end
if not page_ok or page == 0 then
    print(string.format("[0] mmap failed: %s (hi=0x%X lo=0x%X) -- abort", hexs(pm), ph, pl))
    print("=== PROBE 1578b ABORT ===")
    return
end
print(string.format("page=0x%X hi=0x%X lo=0x%X", page, math.floor(page / 4294967296), page % 4294967296))

local BUF    = page
local STATUS = page + 0x1000
local SCR    = page + 0x2000
local SRC    = page + 0x3000

pcall(function()
    for i = 0, 0x3FFC, 4 do
        memory.write_dword(page + i, uint64(0))
    end
end)
-- arg2 gets a sentinel so a status copyout is visible
pcall(function() for i = 0, 0x3C, 4 do memory.write_dword(STATUS + i, uint64(0xDEADBEEF)) end end)
-- the +0x10 copyout destination
pcall(function() for i = 0, 0x3C, 4 do memory.write_dword(SCR + i, uint64(0xCCCCCCCC)) end end)
-- the +0x18 copyin source / copyout destination
pcall(function() for i = 0, 0x3C, 4 do memory.write_dword(SRC + i, uint64(0xEEEEEEEE)) end end)
print(string.format("BUF=0x%X STATUS=0x%X SCR=0x%X SRC=0x%X", BUF, STATUS, SCR, SRC))
print(string.format("sentinel STATUS[0]=0x%X SCR[0]=0x%X SRC[0]=0x%X", N(safe_rd(STATUS)), N(safe_rd(SCR)), N(safe_rd(SRC))))

local sc622 = make_syscall(622)
local last_rv = 0

local function arm(plus8, plus18)
    pcall(function() for i = 0, 0x3FC, 4 do memory.write_dword(BUF + i, uint64(0)) end end)
    safe_wq(BUF + 0x00, uint64(1))
    safe_wq(BUF + 0x08, U(plus8))
    safe_wq(BUF + 0x10, U(SCR))
    safe_wq(BUF + 0x18, U(plus18))
end

local function show(tag)
    print(string.format("  <- %-22s rv=%s status=0x%X SCR=0x%X SRC=0x%X",
        tag, hexs(last_rv), N(safe_rd(STATUS)), N(safe_rd(SCR)), N(safe_rd(SRC))))
    local c = count_changed(SCR, 0x10, 0xCCCCCCCC)
    local d = count_changed(SRC, 0x10, 0xEEEEEEEE)
    print(string.format("     SCR changed=%d/16  SRC changed=%d/16  SRC[0]=0x%X", c, d, N(safe_rd(SRC))))
end

local function go(tag, sub, plus8, plus18)
    arm(plus8, plus18)
    print(string.format("  -> %-22s sub=%s +08=%s +10=SCR +18=%s size=0x20",
        tag, hexs(sub), hexs(plus8), hexs(plus18)))
    print(string.format("     buf +00=%s +08=%s +10=%s +18=%s",
        hexs(safe_rq(BUF + 0x00)), hexs(safe_rq(BUF + 0x08)),
        hexs(safe_rq(BUF + 0x10)), hexs(safe_rq(BUF + 0x18))))
    local ok, rv = pcall(function()
        -- 0x20, not 0x18: an 0x18-byte copy stops at +0x17, so [buf+0x18] stays zero and
        -- the shape would be byte-identical to [A] at the kernel boundary
        return sc622(uint64(0x400), U(sub), U(STATUS), U(BUF), uint64(0x20), uint64(0))
    end)
    last_rv = ok and rv or -999
    if not ok then print("  !! pcall failed") end
    show(tag)
end

-- [0] D1 control, verbatim 247a: arg3 = page end - 0x18, zeros there, size 0x18.
-- 247a survived five sizes of this shape, so a death here on this boot means the lane is
-- flaky rather than door-dependent, and every later attribution is void. First, for that reason.
do
    print(string.format("  -> %-22s arg3=0x%X size=0x18 (247a verbatim, zeros)",
        "[0] D1 control", page + 0x4000 - 0x18))
    local ok0, rv0 = pcall(function()
        return sc622(uint64(0x400), uint64(0), U(STATUS), U(page + 0x4000 - 0x18), uint64(0x18), uint64(0))
    end)
    print(string.format("  <- %-22s rv=%s status=0x%X", "[0] D1 control",
        ok0 and hexs(rv0) or "PCALL-FAIL", N(safe_rd(STATUS))))
end

-- [A] D3 with a zero +0x18: rcx == 0 -> 0x8ad555aa, lookup with timeout 0
go("[A] D3 timeout 0", 0, 0x1000, 0)

-- [B] D3 with +0x18 = SRC: the dword at SRC is copied in, then the same lookup
go("[B] D3 +0x18=SRC", 0, 0x1000, SRC)

-- [C] the same with a real object handle in sub
local h = 0
do
    local sc557 = make_syscall(557)
    local name = memory.alloc(0x20)
    pcall(function()
        for i = 0, 0x1C, 4 do memory.write_dword(name + i, uint64(0)) end
        memory.write_byte(name, 0x41)
        memory.write_byte(name + 1, 0x42)
        memory.write_byte(name + 2, 0x43)
        memory.write_byte(name + 3, 0)
    end)
    local okh, hh = pcall(function() return sc557(uint64(name)) end)
    if okh then h = N(hh) end
    print(string.format("[C] 557 namedobj_create -> %s", hexs(hh)))
end
if h > 0 then
    go("[C] D3 sub=handle", h, 0x1000, SRC)
else
    print("[C] 557 failed (a negative return is not a handle) -- skipped")
end

-- [D] D4 with +0x08 = SCR, a mapped, writable user page whose first dwords hold a sentinel.
-- This is the most valuable shape in the file: 1578a proved that a wild +0x08 (0x4141...) is
-- lethal on this door, so the kernel touches the value. If it touches it with copyout-style
-- access (stac), the write lands in SCR and count_changed reports it -- a kernel write to a
-- caller-chosen address, which is the primitive this whole lane is for. If it touches it with
-- a plain store, SMAP faults and the process dies, which still says the value is dereferenced.
-- Last, because it is the one expected to die.
pcall(function() for i = 0, 0x3C, 4 do memory.write_dword(SCR + i, uint64(0xCCCCCCCC)) end end)
print(string.format("[D] SCR reset to 0x%X before the D4 call", N(safe_rd(SCR))))
go("[D] D4 +08=SCR", 0, SCR, 0)

print("")
print("=== PROBE 1578b COMPLETE ===")
