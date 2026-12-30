#pragma once

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#include <dobby.h>

namespace vr2jb {

inline int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Returns the runtime base address of vrhmd_main.elf (equivalent to 0x100000 in Ghidra).
inline uint64_t base() {
  static uint64_t cached_base = 0;
  if (!cached_base) {
    dl_iterate_phdr(
        [](struct dl_phdr_info *info, size_t, void *data) {
          if (info->dlpi_name[0] == '\0') {
            *static_cast<uint64_t *>(data) = info->dlpi_addr;
            return 1;
          }
          return 0;
        },
        &cached_base);
  }
  return cached_base;
}

// Logs a line through vrhmd_main's own logger.
inline void log(const char *tag, const char *fmt, ...) {
  uint64_t b = base();
  if (!b)
    return;

  char buf[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);

  using log_fn_t = void (*)(int, int, const char *, int, const char *, ...);
  auto fn = reinterpret_cast<log_fn_t>(b + 0x0c4e8);
  fn(8, 2, tag, 0, "%s\n", buf);
}

// Queries original ELF segment permissions for `addr` via dl_iterate_phdr.
inline int query_page_prot(uint64_t addr) {
  struct Query {
    uint64_t addr;
    int prot;
  } q{addr, PROT_READ | PROT_EXEC};

  dl_iterate_phdr(
      [](struct dl_phdr_info *info, size_t, void *data) {
        auto *q = static_cast<Query *>(data);
        for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
          const auto &ph = info->dlpi_phdr[i];
          if (ph.p_type != PT_LOAD)
            continue;
          uint64_t seg_start = info->dlpi_addr + ph.p_vaddr;
          uint64_t seg_end = seg_start + ph.p_memsz;
          if (q->addr >= seg_start && q->addr < seg_end) {
            int prot = 0;
            if (ph.p_flags & PF_R) prot |= PROT_READ;
            if (ph.p_flags & PF_W) prot |= PROT_WRITE;
            if (ph.p_flags & PF_X) prot |= PROT_EXEC;
            q->prot = prot;
            return 1;
          }
        }
        return 0;
      },
      &q);
  return q.prot;
}

struct SavedPatch {
  uint64_t offset;
  uint16_t len;
  uint8_t orig[128];
};

inline SavedPatch *saved_patches_buf() {
  static SavedPatch patches[64];
  return patches;
}

inline size_t &saved_patches_count() {
  static size_t count = 0;
  return count;
}

inline void **saved_hooks_buf() {
  static void *hooks[64];
  return hooks;
}

inline size_t &saved_hooks_count() {
  static size_t count = 0;
  return count;
}

// Writes raw bytes to vrhmd_main at `offset` (vaddr - 0x100000),
// handling mprotect and AArch64 I-cache flush automatically.
// If `record_undo` is true, saves original bytes for restore_all().
inline bool patch_bytes(uint64_t offset, const void *data, size_t len,
                        bool record_undo = true) {
  uint64_t b = base();
  if (!b || !data || len == 0)
    return false;

  uint64_t target = b + offset;
  long page_size = sysconf(_SC_PAGESIZE);
  uint64_t page_start = target & ~static_cast<uint64_t>(page_size - 1);
  uint64_t page_end = (target + len + page_size - 1) &
                      ~static_cast<uint64_t>(page_size - 1);
  size_t mlen = static_cast<size_t>(page_end - page_start);

  if (record_undo && len <= sizeof(SavedPatch::orig)) {
    size_t &cnt = saved_patches_count();
    if (cnt < 64) {
      SavedPatch &sp = saved_patches_buf()[cnt++];
      sp.offset = offset;
      sp.len = static_cast<uint16_t>(len);
      memcpy(sp.orig, reinterpret_cast<const void *>(target), len);
    }
  }

  int orig_prot = query_page_prot(target);
  if (mprotect(reinterpret_cast<void *>(page_start), mlen,
               orig_prot | PROT_READ | PROT_WRITE) != 0) {
    return false;
  }

  memcpy(reinterpret_cast<void *>(target), data, len);

  if (orig_prot & PROT_EXEC) {
    __builtin___clear_cache(reinterpret_cast<char *>(target),
                            reinterpret_cast<char *>(target + len));
  }

  mprotect(reinterpret_cast<void *>(page_start), mlen, orig_prot);
  return true;
}

// Restores all Dobby hooks and recorded raw patches in reverse order
// (call from __attribute__((destructor))).
inline int restore_all() {
  int restored = 0;

  size_t &hcnt = saved_hooks_count();
  void **hbuf = saved_hooks_buf();
  while (hcnt > 0) {
    void *target = hbuf[--hcnt];
    if (DobbyDestroy(target) == 0) {
      restored++;
    }
  }

  size_t &cnt = saved_patches_count();
  SavedPatch *buf = saved_patches_buf();
  while (cnt > 0) {
    const SavedPatch &sp = buf[--cnt];
    if (patch_bytes(sp.offset, sp.orig, sp.len, false)) {
      restored++;
    }
  }
  return restored;
}

// Installs an AArch64 inline function hook at `offset` (vaddr - 0x100000)
// via Dobby (full AArch64 instruction relocation). Automatically reverted by
// restore_all() using DobbyDestroy().
template <typename Fn>
inline bool hook_function(uint64_t offset, Fn detour, Fn *orig_out = nullptr) {
  uint64_t b = base();
  if (!b || !detour)
    return false;

  void *target = reinterpret_cast<void *>(b + offset);
  void *orig = nullptr;
  if (DobbyHook(target, reinterpret_cast<void *>(detour),
                orig_out ? &orig : nullptr) != 0) {
    return false;
  }

  if (orig_out) {
    *orig_out = reinterpret_cast<Fn>(orig);
  }

  size_t &hcnt = saved_hooks_count();
  if (hcnt < 64) {
    saved_hooks_buf()[hcnt++] = target;
  }
  return true;
}

inline bool patch_u32(uint64_t offset, uint32_t value, bool record_undo = true) {
  return patch_bytes(offset, &value, sizeof(value), record_undo);
}

}
