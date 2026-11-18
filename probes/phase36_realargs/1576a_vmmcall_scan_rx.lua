-- CRASH_CLASS: MODERATE
--   Reads ~6 MB of user pages whose readability is asserted only by the 674 map, with a
--   prot filter as the sole guard: a bogus record or a truncated address would kill the
--   process past pcall (377a/376a/380a). Nothing is executed and no new syscall is used.
-- PROBE 1576a: scan every readable+executable user page for the VMMCALL opcode.
--
-- Context: on AMD SVM, VMMCALL (0F 01 D9) is not a ring-3 privilege violation - the
-- hypervisor decides. The 13.60 kernel text holds 33 vmmcall trampolines of the shape
-- `mov eax,<id>; vmmcall; ret` (0xffffffff8b5d6a19..0xffffffff8b5d720d), one per
-- hypervisor call id (4,5,6,7,8,9,0xa,0xb,0xc,0xd,0xf,0x10,0x13,0x14,0x15,0x1b,0x1c,
-- 0x1d,0x1e,0x1f,0x20,0x27,0x28 plus the 0xd sub-calls). If the same three bytes exist
-- anywhere inside a page this process may FETCH from, then a CPL3 jump to that address
-- issues a hypercall with our own registers - a primitive below the kernel, not in it.
--
-- -- prior art:
--   probes/phase17_new_vectors/798a_vmmcall_bytes.lua - the same hunt, never finished.
--     Run 1 failed to load (syntax: "function arguments expected near 'and'", line 52).
--     Run 2 loaded and died on its own format bug ("bad argument #2 to 'format'" at line
--     87) after printing [A] regions=321.  Run 3 printed [A] regions=321,
--     [B] scanning libc.prx hits=0, [C] alive - it never reached eboot.
--     results/phase17_new_vectors/798a_vmmcall_bytes_20261026_1107*.txt
--   probes/phase17_new_vectors/56s* - full 4.6 MB eboot .text scan, but only for 0F 05
--     (syscall); 18 hits, all immediates, no `syscall; ret`.  No vmmcall search.
--   results/phase17_new_vectors/1186a_eboot_dump_1mb_20261104_165602.txt - eboot
--     [0x000000,0x100000) read in 0x1000 chunks, [Z] alive, zero [!] lines.
--   results/phase17_new_vectors/1214a/1214b/1214c_eboot_dump_* - [0x100000,0x200000),
--     [0x200000,0x300000) and [0x300000,0x494000); together with 1186a the union is the
--     whole 0x494000, read in 0x1000 chunks with zero failures.  Offline re-scan of those
--     dumps on 2026-11-11 finds zero 0F 01 D9 / D8 / DA / DB / DC / DD.
--   results/phase17_new_vectors/1215a_libc_dump_* - libc text 0x72000 bytes dumped;
--     offline re-scan finds the same zero.
--   docs/EXEC_ONLY_LIBKERNEL_14_10.md and docs/DEAD_ENDS.md line 9 - p=0x4 module text is
--     execute-only, a read there kills past pcall, so only prot&5==5 regions are scannable.
--
-- This probe reads and prints only. It executes nothing, and the only syscall it makes is
-- 674, which 798a already ran on this firmware.
--
-- WHAT A CLEAN RUN DOES AND DOES NOT CLOSE (read this before citing the result):
--   * A byte match is a CANDIDATE, not a decoded instruction: 0F 01 D9 inside an immediate
--     or a displacement is not a hypercall. The 12 bytes of context every hit prints are
--     what separates the two.
--   * The scan covers prot&5==5 only. Most module text on 14.10 is prot 4 (execute-only)
--     and CANNOT be scanned - those pages are valid jump targets the probe is blind to.
--     A clean run therefore closes the readable+executable subset of the lane, not the lane.
--   * Every region skipped or short-read is printed, so the capture accounts for itself.
--   * On a live 14.10 map the scannable set is roughly 6.05 MB: eboot 0x494000,
--     libSceFios2.prx 0x60000, libc.prx 0x114000, SceSysCore.elf 0x4000
--     (1481f_full_map_dump_20260909_201845.txt / 1565a).

print("=== PROBE 1576a: VMMCALL BYTES IN READABLE+EXECUTABLE USER PAGES ===")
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
local function U(x) return uint64(string.format("0x%X", x)) end

-- 674: +0x00 start, +0x08 end, +0x18 prot, +0x20 name (first byte is non-printable, the
-- string starts at +0x21 - 1481a:124 and 1481f:63 both read from there); stride 0x48.
local function regions()
    local sc = make_syscall(674)
    local buf = memory.alloc(512 * 0x48)
    -- The kernel may not zero the slots it did not write (1563a's tail test is VOID), so
    -- zero the whole buffer first, as probes/phase36_realargs/1481f_full_map_dump.lua:33 does.
    for i = 0, 512 * 0x48 - 1, 4 do memory.write_dword(buf + i, 0) end
    local cnt = memory.alloc(8)
    for i = 0, 1 do memory.write_dword(cnt + i * 4, 0) end
    local ok, rv = pcall(function()
        -- 5 arguments, exactly as 1481f:36 and 55f:71. memory.alloc returns a value that
        -- string.format refuses, so the two heap pointers go through uint64 directly.
        return sc(uint64(buf), uint64(0x48), uint64(512), uint64(cnt), uint64(0x40000000))
    end)
    if not ok then return {}, 0, "pcall" end
    rv = to_num(rv)
    local n = safe_rd(cnt) or 0
    if n > 512 then n = 512 end
    local out = {}
    for i = 0, n - 1 do
        local r = buf + i * 0x48
        local sl = safe_rd(r) or 0
        local sh = safe_rd(r + 4) or 0
        local el = safe_rd(r + 8) or 0
        local eh = safe_rd(r + 0xC) or 0
        local prot = safe_rd(r + 0x18) or 0
        local nm = ""
        local okn, s = pcall(function() return memory.read_buffer(r + 0x21, 31) end)
        if okn and type(s) == "string" then
            nm = s:gsub("%z.*$", ""):gsub("[^%w%._%-%/%[%]%(%)@:]", ".")
        end
        local s0 = sh * 4294967296 + sl
        local e0 = eh * 4294967296 + el
        -- A garbage record must never reach scan(): bound the address window, require e>s
        -- and refuse anything that is not a whole number of bytes in the user range.
        if s0 >= 0x1000 and e0 > s0 and e0 <= 0x800000000000 then
            out[#out + 1] = { s = s0, e = e0, prot = prot, name = nm }
        elseif sl ~= 0 or sh ~= 0 or el ~= 0 or eh ~= 0 then
            print(string.format("[!] record %d rejected: 0x%X-0x%X prot=0x%X",
                i, s0, e0, prot))
        end
    end
    return out, n, rv
end

-- The six opcodes that share the 0F 01 D? space. Only D9 (vmmcall) is wanted; the rest are
-- reported so a follow-up does not have to re-scan to learn they are absent.
local PATTERNS = {
    { hex = "0F01D9", name = "vmmcall" },
    { hex = "0F01D8", name = "vmrun"   },
    { hex = "0F01DA", name = "vmload"  },
    { hex = "0F01DB", name = "vmsave"  },
    { hex = "0F01DC", name = "stgi"    },
    { hex = "0F01DD", name = "clgi"    },
}
for _, p in ipairs(PATTERNS) do
    p.bytes = string.char(tonumber(p.hex:sub(1,2),16), tonumber(p.hex:sub(3,4),16), tonumber(p.hex:sub(5,6),16))
end

local hits_vmmcall = 0
local hits_other = 0
local scanned_total = 0

local function scan(tag, base, size)
    local CH = 0x1000
    local done = 0
    local got = 0
    local carry = ""
    if size <= 0 then return 0 end
    print(string.format("[B] %s 0x%X size=0x%X", tag, base, size))
    while done < size do
        local want = math.min(CH, size - done)
        local ok, buf = pcall(function() return memory.read_buffer(U(base + done), U(want)) end)
        -- NB: a fault on an unmapped or execute-only page is fatal past pcall (377a/376a/380a),
        -- so this branch only ever covers a short read, never a bad page. The prot filter in
        -- [C] is the only guard against a fault; there is no recovery here.
        if not ok or type(buf) ~= "string" or #buf == 0 then
            print(string.format("[!] %s no bytes at 0x%X", tag, base + done))
            break
        end
        if #buf < want then
            print(string.format("[!] %s short read at 0x%X got=0x%X want=0x%X",
                tag, base + done, #buf, want))
        end
        local hay = carry .. buf
        -- hay starts #carry bytes before the current chunk, so a match at position a in hay
        -- begins at (done - #carry) + (a - 1) from the region base. Carrying the last two
        -- bytes is what lets a 3-byte opcode straddling a chunk boundary be seen at all.
        local mstart = done - #carry
        for _, p in ipairs(PATTERNS) do
            local i = 1
            while true do
                local a = string.find(hay, p.bytes, i, true)
                if not a then break end
                local va = base + mstart + (a - 1)
                local lo = math.max(1, a - 12)
                local hi = math.min(#hay, a + 2 + 12)
                local ctx = hay:sub(lo, hi):gsub(".", function(c) return string.format("%02X", string.byte(c)) end)
                print(string.format("[HIT] %s va=0x%X off=0x%X ctx=%s", p.name, va, va - base, ctx))
                if p.name == "vmmcall" then hits_vmmcall = hits_vmmcall + 1 else hits_other = hits_other + 1 end
                i = a + 1
            end
        end
        carry = hay:sub(-2)
        got = got + #buf
        done = done + #buf
    end
    scanned_total = scanned_total + got
    print(string.format("[R] %s scanned=0x%X read=0x%X of 0x%X", tag, done, got, size))
    return got
end

print("[A] enumerating 674 regions")
local regs, n, rv = regions()
print(string.format("[A] 674 rv=%s regions=%d reported=%d", tostring(rv), #regs, n))
for _, r in ipairs(regs) do
    local p = r.prot
    local readable = (p % 2) == 1
    local execable = math.floor(p / 4) % 2 == 1
    print(string.format("  %-30s prot=0x%X 0x%X-0x%X %s%s",
        r.name ~= "" and r.name or "(anon)", p, r.s, r.e,
        readable and "R" or "-", execable and "X" or "-"))
end
print("")

-- [B] eboot. eboot_base is the start of the prot 0x5 `executable` record (1186a's first 16
-- bytes at that base are /libexec/ld-elf.so.1, byte-identical to record 0 of 1481f), and
-- 0x494000 is that record's size in two independent sessions. When the record is present
-- the range is taken from it; the literal is only a fallback.
local eb = to_num(eboot_base)
print(string.format("[A] eboot_base=0x%X", eb))
local eb_size = 0x494000
local eb_span = nil
local eb_start = nil
for _, r in ipairs(regs) do
    if (r.prot % 2) == 1 and math.floor(r.prot / 4) % 2 == 1 and eb >= r.s and eb < r.e then
        local sz = r.e - r.s
        -- a record whose start is exactly eboot_base is the module image itself; it outranks
        -- every enclosing window. Otherwise the smallest containing record is the specific one.
        if r.s == eb then
            if eb_start == nil or sz > eb_start then eb_start = sz end
        elseif eb_span == nil or sz < eb_span then
            eb_span = sz
        end
    end
end
local eb_full = eb_start or eb_span
if eb_full ~= nil then
    eb_size = math.min(eb_full, 0x494000)
    if eb_full > 0x494000 then
        print(string.format("[A] eboot record 0x%X capped to 0x494000", eb_full))
    end
end
if eb > 0x1000 then
    scan("eboot", eb, eb_size)
else
    print("[A] eboot_base unset, eboot not scanned")
end

-- [C] every other region 674 marks READ+EXEC, bounded so a bogus record cannot run away.
local seen = {}
for _, r in ipairs(regs) do
    local p = r.prot
    local readable = (p % 2) == 1
    local execable = math.floor(p / 4) % 2 == 1
    if readable and execable and r.e > r.s then
        local key = string.format("%s@0x%X", r.name ~= "" and r.name or "anon", r.s)
        local size = r.e - r.s
        if r.s == eb and size <= eb_size then
            -- fully covered by [B], nothing to report
        elseif eb >= r.s and eb < r.e then
            print(string.format("[SKIP] %s 0x%X-0x%X contains eboot_base", key, r.s, r.e))
        elseif size > 0x8000000 then
            print(string.format("[SKIP] %s 0x%X-0x%X size=0x%X (too large)", key, r.s, r.e, size))
        elseif seen[key] then
            print(string.format("[SKIP] %s duplicate name", key))
        else
            seen[key] = true
            scan(key, r.s, size)
        end
    end
end

print("")
print(string.format("[Z] vmmcall_hits=%d other_vm_hits=%d scanned=0x%X", hits_vmmcall, hits_other, scanned_total))
print("=== DONE ===")
