-- CRASH_CLASS: MODERATE -- every 622 call in this probe has already killed a process in an earlier
-- run except the ones that reach the device-lookup branch, which has never been executed on any
-- firmware. A kill costs one relaunch; the last printed line names the shape that killed.
--
-- PROBE 1577a: sys 622 cmd 0x400, the device-lookup branch.
--
-- Context. 622's 13.60 body (0xffffffff8b19cd40) bzeroes a 0x40-byte stack buffer and copies **arg3**
-- into it (r13 = [rsi+0x18]; gate size = arg4 = [rsi+0x20] <= 0x40, else 0x800E0001), through the
-- debug-log + copyin wrapper 0xffffffff8b19dbb0. It then calls
--   0xffffffff8ad55240(proc, arg1, &buf, &status)
-- which reads qwords out of that buffer and never reloads r15:
--
--   0x8ad55318  cmp qword [r15+0x10],0
--   0x8ad5531d  je  0x8ad55364            +0x10 == 0 -> EINVAL 0x16 -> tail 0x8ad55415
--   0x8ad5531f  cmp qword [r15],0
--   0x8ad5532a  mov rcx,[r15+0x18]
--   0x8ad5532e  mov r14,[r15+8]
--   0x8ad55332  je  0x8ad5537f            +0x00 == 0 -> skip the range test
--   0x8ad55334  lea rax,[r14-0x2001] ; cmp rax,-0x2001 ; ja 0x8ad553a2
--                                         ja taken iff 1 <= [buf+8] <= 0x2000, else EINVAL
--   0x8ad553a2  r14 = rcx = [r15+0x18] ; test rcx,rcx ; je 0x8ad555aa
--   0x8ad553e1  call copyin(&[rbp-0xE8], [buf+0x18], 4)      the dword becomes a timeout in ticks
--   0x8ad553e6  test eax,eax ; je 0x8ad555ba                 copyin OK -> 0x8ad555ba
--
-- Two exits, and they are NOT the same tail:
--
--   * EINVAL (0x8ad55343) falls into 0x8ad55415, which converts the code with
--     lea ebx,[rax-0x7FFE0000] (0x16 -> 0x80020016) and then calls the kernel event-ring writer
--     0xffffffff8b5bf970 -> 0xffffffff8b5bf9d0 with tag 0x2705. Every death measured so far is on
--     this path: 244a (size 0, null arg3 -- a zero-byte copyin succeeds and leaves the buffer zeroed),
--     245a [B] (1 byte from a 0x41 page, so only +0x00 is set) and, by construction, any buffer whose
--     +0x10 is zero.
--   * [buf+0x18] == 0 goes to 0x8ad555aa (timeout 0) and jumps to 0x8ad55638, and a successful 4-byte
--     copyin goes to 0x8ad555ba and also reaches 0x8ad55638. That block calls
--     0xffffffff8afcec10(&out, 0x8004, 0x3FFFFFF, edi = arg4) -- the refcounted object-table lookup
--     (table at [rip+0x1F2EE45], cmp [rax+4]==1, pid vs [rax+0x10], inc [rax]) -- and writes its result
--     to [rbp-0xDC]. **No ring write on this path.**
--
-- So the branch that has never run is the one where the copyin succeeds and the buffer is not
-- all-zero. It needs +0x10 != 0 (bzeroed runs fail here), +0x00 != 0, 1 <= +0x08 <= 0x2000, and
-- +0x18 either zero (skips the second copyin) or a readable user pointer.
--
-- The armed image is placed at **arg3** and duplicated at arg2 so a slot confusion cannot void the
-- run; the out/scratch page is 0x1000 above them and is filled with 0xA5A5A5A5 so a copyout to
-- +0x10 is visible.
--
-- Shapes, in the order they run:
--   [A] arg3 = NULL, size 0x40                     control: copyin fails before the worker, expect -1
--   [B] armed, +0x18 = 0                           -> 0x8ad555aa -> the lookup, no second copyin
--   [C] the same image on cmd 0x401                does the 0x400-0x493 band share this body
--   [D] armed, +0x18 = &mapped dword               the second copyin succeeds -> 0x8ad555ba
--   [E] armed, +0x10 = 0                           the known-lethal EINVAL arm, last as a control
--
-- The lookup id is `edi = r12d = arg4` at 0x8ad5563f, and arg4 is also the copy size, so the only
-- id that can reach the lookup is 0x40: any smaller size leaves the bzeroed buffer's +0x10 at zero
-- and takes the lethal EINVAL arm instead. That closes the id space to one value and is why this
-- probe does not sweep ids.
--
-- -- prior art:
--   results/phase17_new_vectors/244a_sys622_400_size_20261021_212220.txt  (size 0, null arg3 -> died)
--   results/phase17_new_vectors/245a_sys622_400_size1_20261021_212411.txt (null -> -1; 1 byte -> died)
--   results/phase17_new_vectors/247a_sys622_copy_size_20261021_212549.txt (valid arg3, short room -> -1)
--   results/phase17_new_vectors/246a_sys622_copy_size_20261021_212514.txt (VOID: dropped the 0x3 high half)
--   results/phase17_new_vectors/242a_sys622_commands_20261021_211852.txt  (VOID: died in its own fill loop,
--                                                                        never made a 622 call)
--   docs/DEAD_ENDS.md line 83 (622 entry: the six-slot layout and the arg3 copyin)
--   docs/SYSCALL_CONTRACTS_13_60.md (622 contract)

print("=== PROBE 1577a: SYS 622 CMD 0x400, DEVICE-LOOKUP BRANCH ===")

local function N(v)
    if type(v) == "table" then
        if v.tonumber then return v:tonumber() end
        if v.h ~= nil and v.l ~= nil then return tonumber(v.l) end
    end
    return tonumber(v) or 0
end
local function U(x) return uint64(string.format("0x%X", x)) end
local function mk(n)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    t.syscall_no = n
    setmetatable(t, getmetatable(syscall.pipe))
    return t
end
local function es()
    local ok, s = pcall(function() return get_error_string() end)
    if ok and type(s) == "string" then return s end
    return "errno?"
end

local sc622 = mk(622)
local sc477 = mk(477)
local sc416 = mk(416)

local PID = N(mk(20)(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
print(string.format("[0] pid=%d", PID))

-- an absent slot raises SIGSYS and its default action ends the process; ignore it so a later death
-- can only come from a real handler fault
local nign = 0
local sa = memory.alloc(0x80)
if sa and sa ~= 0 then
    for i = 0, 0x60, 8 do pcall(function() memory.write_qword(sa + i, uint64(0)) end) end
    pcall(function() memory.write_qword(sa, uint64(1)) end)
    for _, s in ipairs({5, 6, 7, 8, 12, 24, 25, 26, 30, 31}) do
        local ok, rv = pcall(function() return sc416(uint64(s), uint64(sa), uint64(0)) end)
        if ok then nign = nign + 1 end
    end
    print(string.format("[0] sigaction(SIG_IGN) accepted on %d signals (last rv=%s)", nign, tostring(nign > 0)))
else
    print("[0] WARN: alloc for sigaction failed, SIGSYS left at default")
end

-- one 0x4000 page: armed image at +0x000 (arg3), a duplicate at +0x1000 (arg2), the second
-- copyin source at +0x2000, an untouched sentinel scratch at +0x3000 for a possible copyout
local page = N(sc477(uint64(0), uint64(0x4000), uint64(0x33), uint64(0x1002), uint64(0xFFFFFFFF), uint64(0)))
print(string.format("[0] mmap -> 0x%X", page))
if page < 0x1000 or page > 0x00007FFFFFFFFFFF then
    print("[0] ABORT: mmap failed, nothing sent")
    return
end
for i = 0, 0x4000 - 8, 8 do pcall(function() memory.write_qword(page + i, U(0xA5A5A5A5A5A5A5A5)) end) end
pcall(function() memory.write_dword(page + 0x2000, uint64(1000)) end)
local probe_d = 0
pcall(function() probe_d = N(memory.read_dword(page + 0x2000)) end)
print(string.format("[0] page=0x%X second-copyin dword at +0x2000 = %d", page, probe_d))

-- the armed 0x40-byte image: +0x10 must be non-zero, +0x00 non-zero, 1 <= +0x08 <= 0x2000
local OUT = page + 0x3000
local function U18() return page + 0x2000 end
local function arm(base, v0, v8, v10, v18)
    pcall(function() memory.write_qword(base + 0x00, U(v0)) end)
    pcall(function() memory.write_qword(base + 0x08, U(v8)) end)
    pcall(function() memory.write_qword(base + 0x10, U(v10)) end)
    pcall(function() memory.write_qword(base + 0x18, U(v18)) end)
end
local function dump(tag)
    local a0, a8, a10, a18 = 0, 0, 0, 0
    local s0, s10 = 0, 0
    pcall(function() a0 = N(memory.read_dword(page + 0x00)) end)
    pcall(function() a8 = N(memory.read_dword(page + 0x08)) end)
    pcall(function() a10 = N(memory.read_dword(page + 0x10)) end)
    pcall(function() a18 = N(memory.read_dword(page + 0x18)) end)
    pcall(function() s0 = N(memory.read_dword(page + 0x3000)) end)
    pcall(function() s10 = N(memory.read_dword(page + 0x3010)) end)
    print(string.format("     %-12s arg3[+00]=0x%X [+08]=0x%X [+10]=0x%X [+18]=0x%X  scratch3000=0x%X 3010=0x%X",
        tag, a0, a8, a10, a18, s0, s10))
end

-- both slots carry the same image; arg3 is the copyin source the 13.60 body reads
local function call622(label, id, image)
    print(string.format("  -> %-30s cmd=0x400 sub=0 arg2=0x%X arg3=0x%X size=0x40", label, image + 0x1000, image))
    local ok, rv = pcall(function()
        return sc622(U(0x400), U(0), U(image + 0x1000), U(image), U(0x40), U(0))
    end)
    if ok then
        local v = N(rv)
        print(string.format("     <- rv=%d (0x%X) %s", v, v, (v == -1) and es() or ""))
        return v
    end
    print("     <- pcall raised (exception, process alive)")
    return nil
end

print("")
print("[A] control: arg3 = NULL, size 0x40 (copyin fails before the worker; expect -1)")
arm(page, 0, 0, 0, 0)
dump("A")
print("  -> control cmd=0x400 sub=0 arg2=0 arg3=0 size=0x40")
do
    local ok, rv = pcall(function() return sc622(U(0x400), U(0), U(0), U(0), U(0x40), U(0)) end)
    if ok then
        local v = N(rv)
        print(string.format("     <- rv=%d (0x%X) %s", v, v, (v == -1) and es() or ""))
    else
        print("     <- pcall raised")
    end
end

print("")
print("[B] armed, +0x18 = 0 -> 0x8ad555aa -> lookup 0x8afcec10(id = arg4 = 0x40), no second copyin")
arm(page, 1, 0x1000, OUT, 0)
dump("B")
call622("armed, no +18 copyin", 0x40, page)
dump("B after")

print("")
print("[C] the same armed image on cmd 0x401 -- does the 0x400-0x493 band share this body?")
print("    (the lookup id IS arg4, and arg4 is also the copy size, so only size 0x40 can arm the")
print("     buffer at all: a 1..63 byte copy leaves +0x10 zero and takes the lethal EINVAL arm)")
do
    print(string.format("  -> %-30s cmd=0x401 sub=0 arg2=0x%X arg3=0x%X size=0x40", "armed neighbour", page + 0x1000, page))
    local ok, rv = pcall(function() return sc622(U(0x401), U(0), U(page + 0x1000), U(page), U(0x40), U(0)) end)
    if ok then
        local v = N(rv)
        print(string.format("     <- rv=%d (0x%X) %s", v, v, (v == -1) and es() or ""))
    else
        print("     <- pcall raised")
    end
end
dump("C after")

print("")
print("[D] armed, +0x18 = &dword(1000) -> the 4-byte copyin succeeds -> 0x8ad555ba")
arm(page, 1, 0x1000, OUT, U18())
dump("D")
call622("armed, with +18 copyin", 0x40, page)
dump("D after")

print("")
print("[E] control: +0x10 = 0 -> the EINVAL arm (0x80020016) -> ring writer, the shape every earlier")
print("    death used. LAST, because it is expected to end the process.")
arm(page, 1, 0x1000, 0, 0)
dump("E")
call622("armed, +10 zeroed", 0x40, page)

print("")
print("=== PROBE 1577a COMPLETE ===")
