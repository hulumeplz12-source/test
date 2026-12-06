/*
    hx_kevent.js — Bridge between sp_hx_krw.js and the raw13 WebKit host.

    sp_hx_krw.js imports hxBridge() and expects an object with:
      P        — gadget offset array (from sp_hx_tables.js)
      ka(rva)  — RVA → kernel virtual address
      scn(name, ...args) — syscall by name
      p.write8/read8/write4/read4/write2/write1 — userland memory R/W
      allocBuf(size) — allocate buffer with .addr (BigInt), .dv, .u8
      zeroBuf(buf)   — zero a buffer
      log(tag, msg)  — logging
      fin(msg)       — fatal error
      h16(val)       — hex format for BigInt
      int64          — the int64 constructor

    The host (jb.js) must call initHxBridge(ctx) before sp_hx_krw is loaded,
    passing the same agCtx that afterglow receives.
*/

import { int64 } from "./int64.js";
import { HX1400_TABLES } from "./sp_hx_tables.js";

let _ctx = null;
let _kbase = null;

/* Called by jb.js before importing sp_hx_krw.js */
export function initHxBridge(ctx, kbase) {
  _ctx = ctx;
  _kbase = kbase;   /* int64 or null — kernel base, can be set later via setHxKbase */
}

/* Set or update kernel base after discovery */
export function setHxKbase(kbase) {
  _kbase = kbase;
}

/* syscall number table — same as afterglow's S */
const S = {
  open: 5, close: 6, ioctl: 54, mprotect: 74, socket: 97, setsockopt: 105,
  getuid: 24, kqueue: 362, kevent: 363, mmap: 477, thr_self: 432,
  getpid: 20, dup: 41, pipe2: 542, sysctl: 202, cpuset_getaffinity: 487,
  cpuset_setaffinity: 488, dynlib_get_list: 592, dynlib_get_info: 593,
};

function sc(num) {
  const args = Array.prototype.slice.call(arguments, 1);
  /* stubAddr is a Map<number, int64> provided by jb.js */
  let stub = _ctx.stubAddr && _ctx.stubAddr.get(num);
  if (!stub) {
    /* fallback: scan libkernel the same way afterglow does */
    const base = _ctx.libkernelBase;
    if (base) {
      const limit = 0x200000;
      for (let o = 0; o < limit; o += 16) {
        const q = _ctx.p.read8(base.add32(o));
        if ((q.low & 0x00ffffff) !== 0xc0c748 || (q.hi >>> 24) !== 0x49) continue;
        const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
        if (n === num) { stub = base.add32(o); break; }
      }
    }
  }
  if (!stub) throw new Error("hx_kevent: no stub for syscall " + num);
  return _ctx.callAddr(stub, args);
}

/* convert int64 ↔ BigInt */
function toBig(i) {
  return (BigInt(i.hi >>> 0) << 32n) | BigInt(i.low >>> 0);
}

function toI64(big) {
  big = BigInt(big);
  return new int64(Number(big & 0xffffffffn) >>> 0, Number((big >> 32n) & 0xffffffffn) >>> 0);
}

export function hxBridge() {
  if (!_ctx) throw new Error("hx_kevent: initHxBridge not called");

  const p = _ctx.p;
  const mark = _ctx.mark;

  return {
    P: HX1400_TABLES.P,

    /* RVA → kernel virtual address as BigInt */
    ka: function (rva) {
      if (!_kbase) throw new Error("hx_kevent: kernel base not set");
      return toBig(_kbase) + BigInt(rva);
    },

    /* syscall by name, returns i32 result */
    scn: function (name) {
      const num = S[name];
      if (num === undefined) throw new Error("hx_kevent: unknown syscall " + name);
      const args = Array.prototype.slice.call(arguments, 1);
      /* convert BigInt args to int64 for the host's callAddr */
      const coerced = args.map(function (a) {
        if (typeof a === "bigint") return toI64(a);
        if (typeof a === "number") return a;
        /* int64 objects pass through */
        if (a && typeof a.low !== "undefined") return a;
        return a;
      });
      const r = sc.apply(null, [num].concat(coerced));
      return r.i32;
    },

    /* userland memory primitives — take int64 addresses */
    p: {
      write8: function (addr, val) { return p.write8(addr, val); },
      read8:  function (addr)      { return p.read8(addr); },
      write4: function (addr, val) { return p.write4(addr, val); },
      read4:  function (addr)      { return p.read4(addr); },
      write2: function (addr, val) { return p.write2(addr, val); },
      write1: function (addr, val) { return p.write1(addr, val); },
    },

    /* allocate a buffer pinned against GC, with BigInt address */
    allocBuf: function (size) {
      const ab = new ArrayBuffer(size);
      const u8 = new Uint8Array(ab);
      const dv = new DataView(ab);
      _ctx.keepAlive.push(ab, u8, dv);
      const addr = toBig(_ctx.bufAddr(ab));
      return { ab: ab, u8: u8, dv: dv, addr: addr };
    },

    zeroBuf: function (buf) {
      buf.u8.fill(0);
    },

    log: function (tag, msg) {
      mark("HX-" + tag, msg);
    },

    fin: function (msg) {
      mark("HX-FATAL", msg);
      throw new Error("hx_kevent: " + msg);
    },

    h16: function (val) {
      return "0x" + BigInt(val).toString(16);
    },

    int64: int64,
  };
}
