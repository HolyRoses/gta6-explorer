"""Bounded Unicorn emulation for the supported BCPack.dll."""

from pathlib import Path
import struct, hashlib
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import (
    UC_X86_REG_RAX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_RSP,
    UC_X86_REG_RIP,
    UC_X86_REG_GS_BASE,
)


class PE:
    def __init__(self, data):
        self.data = data
        assert data[:2] == b"MZ"
        self.pe = self.u32(0x3C)
        assert self.read(self.pe, 4) == b"PE\0\0"
        c = self.pe + 4
        self.machine, self.section_count, self.timestamp = struct.unpack_from(
            "<HHI", data, c
        )
        optsize = self.u16(c + 16)
        o = c + 20
        assert self.u16(o) == 0x20B
        self.image_base = self.u64(o + 24)
        self.dirs = [
            struct.unpack_from("<II", data, o + 112 + 8 * i)
            for i in range(min(self.u32(o + 108), 16))
        ]
        self.sections = []
        for i in range(self.section_count):
            at = o + optsize + 40 * i
            name = self.read(at, 8).rstrip(b"\0").decode("ascii")
            vs, va, rs, rp = struct.unpack_from("<IIII", data, at + 8)
            assert rp + rs <= len(data)
            self.sections.append(
                dict(
                    name=name,
                    rva=va,
                    virtual_size=vs,
                    file_offset=rp,
                    raw_size=rs,
                    characteristics=self.u32(at + 36),
                )
            )

    def read(self, at, n):
        assert 0 <= at <= len(self.data) and 0 <= n <= len(self.data) - at
        return self.data[at : at + n]

    def u16(self, p):
        return struct.unpack("<H", self.read(p, 2))[0]

    def u32(self, p):
        return struct.unpack("<I", self.read(p, 4))[0]

    def u64(self, p):
        return struct.unpack("<Q", self.read(p, 8))[0]

    def off(self, rva):
        for s in self.sections:
            if s["rva"] <= rva < s["rva"] + s["raw_size"]:
                return s["file_offset"] + rva - s["rva"]
        raise ValueError("RVA not backed by raw data")

    def string(self, rva):
        p = self.off(rva)
        end = self.data.find(b"\0", p, min(p + 4096, len(self.data)))
        assert end >= p
        return self.data[p:end].decode("ascii")

    def exports(self):
        va, size = self.dirs[0]
        if not va:
            return []
        at = self.off(va)
        base, nf, nn, fa, na, oa = struct.unpack_from("<IIIIII", self.data, at + 16)
        assert nn <= nf < 65536
        rows = []
        for i in range(nn):
            name = self.string(self.u32(self.off(na) + i * 4))
            ordinal = self.u16(self.off(oa) + i * 2)
            assert ordinal < nf
            rva = self.u32(self.off(fa) + ordinal * 4)
            rows.append(
                dict(
                    name=name,
                    ordinal=base + ordinal,
                    rva=rva,
                    forwarder=self.string(rva) if va <= rva < va + size else None,
                )
            )
        return rows

    def imports(self):
        va, size = self.dirs[1]
        rows = []
        if not va:
            return rows
        start = self.off(va)
        for at in range(start, start + size, 20):
            lookup, _, _, name, iat = struct.unpack_from("<IIIII", self.data, at)
            if not any((lookup, name, iat)):
                break
            symbols = []
            table = self.off(lookup or iat)
            for i in range(65536):
                value = self.u64(table + 8 * i)
                if not value:
                    break
                symbols.append(
                    dict(name=None, ordinal=value & 0xFFFF, iat_rva=iat + 8 * i)
                    if value >> 63
                    else dict(
                        name=self.string(value + 2), ordinal=None, iat_rva=iat + 8 * i
                    )
                )
            else:
                raise ValueError("Unterminated import array")
            rows.append(dict(module=self.string(name), symbols=symbols))
        return rows


DLL_SHA = "82cde7f6b280e48f897b32c752c466f61bd3c048d196075dd666342b4aa36219"


class Machine:
    def __init__(self, path):
        self.raw = Path(path).read_bytes()
        if hashlib.sha256(self.raw).hexdigest() != DLL_SHA:
            raise ValueError("Unsupported BCPack.dll version (checksum mismatch)")
        self.pe = PE(self.raw)
        self.base = self.pe.image_base
        self.uc = uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.size = struct.unpack_from("<I", self.raw, self.pe.pe + 24 + 56)[0]
        self.entry = struct.unpack_from("<I", self.raw, self.pe.pe + 24 + 16)[0]
        uc.mem_map(self.base, self.size)
        for sec in self.pe.sections:
            uc.mem_write(
                self.base + sec["rva"],
                self.raw[sec["file_offset"] : sec["file_offset"] + sec["raw_size"]],
            )
        self.stack = 0x1000000
        uc.mem_map(self.stack, 0x200000)
        self.heap = 0x4000000
        uc.mem_map(self.heap, 0x4000000)
        self.next_alloc = self.heap
        self.allocs = {}
        self.teb = 0x50000000
        uc.mem_map(self.teb, 0x10000)
        self.qwrite(self.teb + 0x30, self.teb)
        self.qwrite(self.teb + 0x58, self.teb + 0x2000)
        self.qwrite(self.teb + 0x2000, self.teb + 0x4000)
        uc.reg_write(UC_X86_REG_GS_BASE, self.teb)
        self.stub = 0x1D000000
        uc.mem_map(self.stub, 0x20000)
        self.stop = self.stub + 0x1F000
        self.cbret = self.stub + 0x1E000
        self.frames = []
        self.stubs = {}
        self.calls = []
        for k, (iat, name) in enumerate(
            (self.base + s["iat_rva"], s["name"])
            for m in self.pe.imports()
            for s in m["symbols"]
        ):
            at = self.stub + 32 * k
            uc.mem_write(at, b"\xc3")
            self.qwrite(iat, at)
            self.stubs[at] = name
        self.exports = {e["name"]: self.base + e["rva"] for e in self.pe.exports()}
        self.error = None
        self.finished = False
        uc.hook_add(UC_HOOK_CODE, self.hook, begin=self.stub, end=self.stub + 0x1FFFF)
        result = self.invoke(self.base + self.entry, (self.base, 1, 0), limit=40000000)
        if result != 1:
            raise ValueError(f"DllMain refused initialization: {result:#x}")
        self.init_calls = tuple(self.calls)
        self.data = bytes(uc.mem_read(self.base + 0x74000, 0x22A20))

    def qwrite(self, a, v):
        self.uc.mem_write(a, struct.pack("<Q", v))

    def qread(self, a):
        return struct.unpack("<Q", self.uc.mem_read(a, 8))[0]

    def alloc(self, n, alignment=16):
        if not 0 <= n <= 0x1000000:
            raise ValueError("allocation budget exceeded")
        a = (self.next_alloc + alignment - 1) & -alignment
        self.next_alloc = a + max(n, 16)
        if self.next_alloc > self.heap + 0x4000000:
            raise ValueError("heap budget exceeded")
        self.allocs[a] = n
        return a

    def ret(self, v=0):
        u = self.uc
        rsp = u.reg_read(UC_X86_REG_RSP)
        u.reg_write(UC_X86_REG_RAX, v & ((1 << 64) - 1))
        u.reg_write(UC_X86_REG_RSP, rsp + 8)
        u.reg_write(UC_X86_REG_RIP, self.qread(rsp))

    def hook(self, u, at, size, user):
        try:
            if at == self.stop:
                self.finished = True
                u.emu_stop()
                return
            if at == self.cbret:
                fr = self.frames[-1]
                if fr["checked"] and u.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF:
                    raise ValueError("C initializer failed")
                if fr["queue"]:
                    rsp = u.reg_read(UC_X86_REG_RSP) - 8
                    self.qwrite(rsp, self.cbret)
                    u.reg_write(UC_X86_REG_RSP, rsp)
                    u.reg_write(UC_X86_REG_RIP, fr["queue"].pop(0))
                else:
                    self.frames.pop()
                    u.reg_write(UC_X86_REG_RAX, 0)
                    u.reg_write(UC_X86_REG_RIP, fr["return"])
                return
            if self.base <= at < self.base + self.size:
                return
            name = self.stubs.get(at)
            if name is None:
                raise ValueError(f"Unexpected external target {at:#x}")
            self.calls.append(name)
            a, b, c, d = [
                u.reg_read(r)
                for r in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
            ]
            if name in ("_initterm", "_initterm_e"):
                if b < a or b - a > 4096 or (b - a) % 8:
                    raise ValueError("invalid initializer list")
                queue = [v for x in range(a, b, 8) if (v := self.qread(x))]
                if any(not self.base <= v < self.base + self.size for v in queue):
                    raise ValueError("invalid initializer target")
                if not queue:
                    self.ret()
                    return
                rsp = u.reg_read(UC_X86_REG_RSP)
                self.frames.append(
                    {
                        "return": self.qread(rsp),
                        "queue": queue[1:],
                        "checked": name == "_initterm_e",
                    }
                )
                self.qwrite(rsp, self.cbret)
                u.reg_write(UC_X86_REG_RIP, queue[0])
                return
            if name in ("memcpy", "memmove"):
                if c > 0x1000000:
                    raise ValueError("copy budget exceeded")
                u.mem_write(a, bytes(u.mem_read(b, c)))
                self.ret(a)
            elif name == "memset":
                if c > 0x1000000:
                    raise ValueError("set budget exceeded")
                u.mem_write(a, bytes([b & 255]) * c)
                self.ret(a)
            elif name in ("malloc", "_aligned_malloc"):
                self.ret(self.alloc(a, b if name == "_aligned_malloc" else 16))
            elif name in (
                "free",
                "_aligned_free",
                "__std_type_info_destroy_list",
                "DisableThreadLibraryCalls",
                "InitializeSListHead",
                "WakeAllConditionVariable",
                "AcquireSRWLockExclusive",
                "ReleaseSRWLockExclusive",
            ):
                self.ret(1)
            elif name in (
                "QueryPerformanceCounter",
                "QueryPerformanceFrequency",
                "GetSystemTimeAsFileTime",
            ):
                u.mem_write(a, struct.pack("<Q", 10000000))
                self.ret(1)
            elif name in ("GetCurrentProcessId", "GetCurrentThreadId"):
                self.ret(1)
            elif name == "GetCurrentProcess":
                self.ret((1 << 64) - 1)
            elif name in (
                "IsProcessorFeaturePresent",
                "IsDebuggerPresent",
                "_initialize_narrow_environment",
                "_configure_narrow_argv",
                "_initialize_onexit_table",
                "_register_onexit_function",
                "_crt_atexit",
                "_cexit",
                "_execute_onexit_table",
            ):
                self.ret(0)
            else:
                raise ValueError("Unimplemented imported function: " + str(name))
        except BaseException as e:
            self.error = e
            u.emu_stop()

    def invoke(self, at, args, limit=20000000):
        u = self.uc
        rsp = self.stack + 0x1EFFF8
        self.qwrite(rsp, self.stop)
        for r, a in zip(
            (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args
        ):
            u.reg_write(r, a)
        for i, a in enumerate(args[4:]):
            self.qwrite(rsp + 0x28 + 8 * i, a)
        self.finished = False
        self.error = None
        u.reg_write(UC_X86_REG_RSP, rsp)
        try:
            u.emu_start(at, 0, count=limit)
        except UcError as exc:
            raise ValueError(f"SDK emulation failed: {exc}") from exc
        if self.error:
            raise self.error
        if not self.finished or self.frames:
            raise ValueError("Emulation did not reach expected return")
        return u.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF

    def decode(self, chunk, codec, out_size):
        source = self.alloc(len(chunk))
        out = self.alloc(out_size)
        self.uc.mem_write(source, chunk)
        self.uc.mem_write(out, b"\xa7" * out_size)
        hr = self.invoke(
            self.exports["BCPackDecompress"],
            (codec, out, out_size, source, len(chunk)),
            limit=max(200000000, out_size * 2048),
        )
        if hr:
            raise ValueError(f"BCPackDecompress failed: {hr:#x}")
        return bytes(self.uc.mem_read(out, out_size))
