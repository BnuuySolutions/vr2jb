#include "vr2jb_mod.h"

#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace {

// vrhmd_main offsets (vaddr - 0x100000)
constexpr uint64_t kOffAmdWaRebootBranch   = 0x0ea34;  // getIEEEOUI: cbz w20, +0x30 ("AMD GPU W.A. reboot!")
constexpr uint64_t kOffSetDprxPower        = 0x0f610;
constexpr uint64_t kOffAmdEdid90Branch     = 0x0f6a0;  // setDPRXPower: b.ne +0x94 (AMD 90Hz EDID select)
constexpr uint64_t kOffEdidChangeRebootBr  = 0x0fe1c;  // dprx thread: b.ne -0x494 ("EDID Typechanged reboot")
constexpr uint64_t kOffPanelInitialize     = 0x24da8;
constexpr uint64_t kOffDDDSConfig          = 0x24780;
constexpr uint64_t kOffGetVideoPath        = 0x277dc;
constexpr uint64_t kOffDsiEnableDDDS       = 0x28d2c;
constexpr uint64_t kOffDsiWaitDDDSLock     = 0x28dd8;
constexpr uint64_t kOffPanelFpsGlobal      = 0x1a1f1c;  // DAT_002a1f1c

// Row 0 (vttlIdx=0, vTotal=2200), slot 1 (60Hz) table offsets
constexpr uint64_t kOffDataRateSlot1   = 0xd05fc;
constexpr uint64_t kOffHfpwc12BppSlot1 = 0xd079c;
constexpr uint64_t kOffHfpwc8BppSlot1  = 0xd07e4;
constexpr uint64_t kOffHfpwc15BppSlot1 = 0xd082c;
constexpr uint64_t kOffHfpwc10BppSlot1 = 0xd0874;

// Stock 60Hz slot 1 values (restored right after orig_PanelInitialize returns)
constexpr uint32_t kStock60DataRate = 909216;
constexpr uint32_t kStock60Hfpwc12  = 1532;
constexpr uint32_t kStock60Hfpwc8   = 2032;
constexpr uint32_t kStock60Hfpwc15  = 1156;
constexpr uint32_t kStock60Hfpwc10  = 1780;

// MT3612 DPRX hardware MMIO physical addresses (from mt3612-a0-peri.dtsi)
constexpr off_t      kPhysDprxWrap = 0x11e70000;  // DPRX WRAPCTL (SW HPD)
constexpr off_t      kPhysDprxSram = 0x20800000;  // DPRX EDID SRAM (512 bytes)
constexpr uint32_t   kRegWrapCtl28 = 0x28;
constexpr uint32_t   kMaskSwHpdRdy = 0x2;         // RG_MAC_WRAP_SW_HPD_RDY_FLDMASK
constexpr size_t     kEdidSize     = 384;
constexpr useconds_t kHpdPulseUs   = 150000;      // 150ms HPD low pulse

constexpr const char *kEdidOverridePath = "/tmp/edid.bin";

static const uint8_t kEdidExtraModes[kEdidSize] = {
  /* VESA block */
  0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00,
  0x4D, 0xD9, 0x07, 0xC2, 0x00, 0x00, 0x00, 0x00,
  0x19, 0x20, 0x01, 0x04, 0xB5, 0x4F, 0x00, 0x78,
  0x00, 0x39, 0x31, 0xAD, 0x52, 0x38, 0xBA, 0x23,
  0x0B, 0x50, 0x54, 0x00, 0x00, 0x00, 0x01, 0x01,
  0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
  0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x3A,
  0x80, 0x18, 0x71, 0x38, 0x2D, 0x40, 0x58, 0x2C,
  0x45, 0x00, 0x20, 0xC2, 0x31, 0x00, 0x00, 0x1E,
  0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0xFC, 0x00, 0x50,
  0x53, 0x20, 0x56, 0x52, 0x32, 0x0A, 0x20, 0x20,
  0x20, 0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0xFD,
  0x08, 0x18, 0x78, 0x14, 0x0C, 0x77, 0x00, 0x0A,
  0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x02, 0xD1,

  /* CTA block */
  0x02, 0x03, 0x26, 0x80, 0x44, 0x10, 0x3F, 0x20,
  0x1F, 0x23, 0x09, 0x04, 0x07, 0x75, 0x5C, 0x12,
  0xCA, 0x02, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0xE2, 0x00, 0x2A, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x8A,

  /* Display ID block */
  0x70, 0x12, 0x67, 0x00, 0x00, 0x03, 0x00, 0x64,
  /* 4000x2040 @ 119.88 Hz (preferred) */
  0x98, 0xCF, 0x01, 0x84, 0x9F, 0x0F, 0xF3, 0x01,
  0x57, 0x80, 0x2B, 0x00, 0xF7, 0x07, 0x9F, 0x00,
  0x07, 0x80, 0x09, 0x00,
  /* 4000x2040 @ 107.89 Hz */
  0x3C, 0xA1, 0x01, 0x04, 0x9F, 0x0F, 0xF3, 0x01,
  0x57, 0x80, 0x2B, 0x00, 0xF7, 0x07, 0x9F, 0x00,
  0x07, 0x80, 0x09, 0x00,
  /* 4000x2040 @ 89.91 Hz */
  0xB2, 0x5B, 0x01, 0x04, 0x9F, 0x0F, 0xF3, 0x01,
  0x57, 0x80, 0x2B, 0x00, 0xF7, 0x07, 0x9F, 0x00,
  0x07, 0x80, 0x09, 0x00,
  /* 4000x2040 @ 79.92 Hz */
  0x10, 0x35, 0x01, 0x04, 0x9F, 0x0F, 0xF3, 0x01,
  0x57, 0x80, 0x2B, 0x00, 0xF7, 0x07, 0x9F, 0x00,
  0x07, 0x80, 0x09, 0x00,
  /* 4000x2040 @ 71.93 Hz */
  0x28, 0x16, 0x01, 0x04, 0x9F, 0x0F, 0xF3, 0x01,
  0x57, 0x80, 0x2B, 0x00, 0xF7, 0x07, 0x9F, 0x00,
  0x07, 0x80, 0x09, 0x00,
  /* DisplayID checksum + padding + EDID checksum */
  0x9E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x90,
};

struct PhysPage {
  int fd = -1;
  volatile uint8_t *base = nullptr;

  bool map(off_t phys_addr) {
    fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) return false;
    void *p = mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, phys_addr);
    if (p == MAP_FAILED) {
      close(fd);
      fd = -1;
      return false;
    }
    base = static_cast<volatile uint8_t *>(p);
    return true;
  }

  uint32_t read32(uint32_t off) const {
    return *reinterpret_cast<const volatile uint32_t *>(base + off);
  }

  void write32(uint32_t off, uint32_t val) const {
    *reinterpret_cast<volatile uint32_t *>(base + off) = val;
    __sync_synchronize();
  }

  ~PhysPage() {
    if (base) munmap(const_cast<uint8_t *>(base), 0x1000);
    if (fd >= 0) close(fd);
  }
};

using SetDprxPowerFn = int (*)(int on);
using PanelInitFn    = int (*)(int fps, void *dp_info, void *pps);
using DDDSFn         = int (*)(uint8_t *dp_info);

static SetDprxPowerFn orig_SetDprxPower    = nullptr;
static PanelInitFn    orig_PanelInitialize = nullptr;
static DDDSFn         orig_DDDS            = nullptr;

static uint8_t g_orig_edid[kEdidSize];
static bool    g_has_orig_edid = false;
static uint8_t g_custom_edid[kEdidSize];

static void load_custom_edid() {
  std::memcpy(g_custom_edid, kEdidExtraModes, kEdidSize);
  int fd = open(kEdidOverridePath, O_RDONLY);
  if (fd < 0) return;
  uint8_t buf[kEdidSize];
  ssize_t n = read(fd, buf, kEdidSize);
  close(fd);
  if (n == static_cast<ssize_t>(kEdidSize) &&
      buf[0] == 0x00 && buf[1] == 0xff && buf[6] == 0xff && buf[7] == 0x00) {
    std::memcpy(g_custom_edid, buf, kEdidSize);
    vr2jb::log("refresh_rates.so", "Loaded override EDID from %s", kEdidOverridePath);
  }
}

static bool write_edid_sram(const uint8_t *edid, bool save_orig) {
  PhysPage sram;
  if (!sram.map(kPhysDprxSram)) {
    vr2jb::log("refresh_rates.so", "Failed to map DPRX EDID SRAM (0x20800000)");
    return false;
  }

  if (save_orig && !g_has_orig_edid) {
    for (uint32_t i = 0; i < kEdidSize / 4; i++) {
      uint32_t w = sram.read32(i * 4);
      g_orig_edid[i * 4 + 0] = static_cast<uint8_t>(w & 0xff);
      g_orig_edid[i * 4 + 1] = static_cast<uint8_t>((w >> 8) & 0xff);
      g_orig_edid[i * 4 + 2] = static_cast<uint8_t>((w >> 16) & 0xff);
      g_orig_edid[i * 4 + 3] = static_cast<uint8_t>((w >> 24) & 0xff);
    }
    if (g_orig_edid[0] == 0x00 && g_orig_edid[1] == 0xff &&
        g_orig_edid[6] == 0xff && g_orig_edid[7] == 0x00) {
      g_has_orig_edid = true;
    }
  }

  for (uint32_t i = 0; i < kEdidSize / 4; i++) {
    uint32_t w = static_cast<uint32_t>(edid[i * 4 + 0]) |
                 (static_cast<uint32_t>(edid[i * 4 + 1]) << 8) |
                 (static_cast<uint32_t>(edid[i * 4 + 2]) << 16) |
                 (static_cast<uint32_t>(edid[i * 4 + 3]) << 24);
    sram.write32(i * 4, w);
  }

  for (uint32_t i = 0; i < kEdidSize / 4; i++) {
    uint32_t expected = static_cast<uint32_t>(edid[i * 4 + 0]) |
                        (static_cast<uint32_t>(edid[i * 4 + 1]) << 8) |
                        (static_cast<uint32_t>(edid[i * 4 + 2]) << 16) |
                        (static_cast<uint32_t>(edid[i * 4 + 3]) << 24);
    if (sram.read32(i * 4) != expected) {
      vr2jb::log("refresh_rates.so", "EDID SRAM verify failed at word %u", i);
      return false;
    }
  }
  return true;
}

static bool pulse_sw_hpd() {
  PhysPage wrap;
  if (!wrap.map(kPhysDprxWrap)) {
    vr2jb::log("refresh_rates.so", "Failed to map DPRX WRAPCTL (0x11e70000)");
    return false;
  }
  uint32_t v = wrap.read32(kRegWrapCtl28);
  wrap.write32(kRegWrapCtl28, v & ~kMaskSwHpdRdy);
  usleep(kHpdPulseUs);
  wrap.write32(kRegWrapCtl28, v | kMaskSwHpdRdy);
  return true;
}

static void apply_edid_and_pulse(const uint8_t *edid, bool save_orig, const char *label) {
  if (write_edid_sram(edid, save_orig)) {
    if (pulse_sw_hpd()) {
      vr2jb::log("refresh_rates.so", "Applied %s EDID and pulsed SW HPD", label);
    }
  }
}

static int hook_SetDprxPower(int on) {
  int ret = orig_SetDprxPower(on);
  if (on != 0 && ret == 0) {
    apply_edid_and_pulse(g_custom_edid, false, "custom (post power-on)");
  }
  return ret;
}

static bool is_stock_fps(int fps) {
  return fps <= 0 || fps == 59 || fps == 60 || fps == 89 || fps == 90 ||
         fps == 119 || fps == 120;
}

static int hook_PanelInitialize(int fps, void *dp_info, void *pps) {
  if (is_stock_fps(fps) || fps < 60 || fps > 120) {
    return orig_PanelInitialize(fps, dp_info, pps);
  }

  // Dynamically compute 4-byte-aligned hfpwc and exact 0ppm DSI DataRate for any fps.
  // At 90Hz (vTotal=2200), total line is 2296 bytes (10BPP hfpwc=632, overhead=1664).
  uint32_t bytes_per_line =
      static_cast<uint32_t>((908600000ULL / (2200ULL * 2ULL * static_cast<uint64_t>(fps))) & ~3ULL);
  uint32_t data_rate_khz =
      static_cast<uint32_t>((static_cast<uint64_t>(bytes_per_line) * 2200ULL * 2ULL *
                             static_cast<uint64_t>(fps) + 500ULL) / 1000ULL);
  int32_t delta = static_cast<int32_t>(bytes_per_line) - 2296;

  auto clamp_hfpwc = [](int32_t v) -> uint32_t {
    return v > 4 ? static_cast<uint32_t>(v) : 4u;
  };

  uint32_t hfp10 = clamp_hfpwc(632 + delta);
  uint32_t hfp8  = clamp_hfpwc(884 + delta);
  uint32_t hfp12 = clamp_hfpwc(384 + delta);
  uint32_t hfp15 = clamp_hfpwc(static_cast<int32_t>(kStock60Hfpwc15) +
                               (static_cast<int32_t>(bytes_per_line) - 3444));

  vr2jb::log("refresh_rates.so",
             "Dynamic %dHz: DataRate=%uKHz, hfpwc(10BPP)=%u (line=%uB)",
             fps, data_rate_khz, hfp10, bytes_per_line);

  // Temporarily populate slot 1 (60Hz) and invoke stock PanelInitialize(60, ...)
  vr2jb::patch_u32(kOffDataRateSlot1, data_rate_khz, false);
  vr2jb::patch_u32(kOffHfpwc12BppSlot1, hfp12, false);
  vr2jb::patch_u32(kOffHfpwc8BppSlot1, hfp8, false);
  vr2jb::patch_u32(kOffHfpwc15BppSlot1, hfp15, false);
  vr2jb::patch_u32(kOffHfpwc10BppSlot1, hfp10, false);

  int ret = orig_PanelInitialize(60, dp_info, pps);

  // Restore stock 60Hz table entries
  vr2jb::patch_u32(kOffDataRateSlot1, kStock60DataRate, false);
  vr2jb::patch_u32(kOffHfpwc12BppSlot1, kStock60Hfpwc12, false);
  vr2jb::patch_u32(kOffHfpwc8BppSlot1, kStock60Hfpwc8, false);
  vr2jb::patch_u32(kOffHfpwc15BppSlot1, kStock60Hfpwc15, false);
  vr2jb::patch_u32(kOffHfpwc10BppSlot1, kStock60Hfpwc10, false);

  // Record true panel fps so mmsysCameraSyncFrc computes the right N:M camera sync ratio
  if (ret == 0) {
    *reinterpret_cast<int *>(vr2jb::base() + kOffPanelFpsGlobal) = fps;
  }
  return ret;
}

static int hook_DDDS(uint8_t *dp_info) {
  if (!dp_info) {
    return orig_DDDS(dp_info);
  }

  using GetPathFn = int (*)();
  int path = reinterpret_cast<GetPathFn>(vr2jb::base() + kOffGetVideoPath)();
  if (path != 1 && path != 6) {
    return orig_DDDS(dp_info);
  }

  float fps = *reinterpret_cast<const float *>(dp_info + 0x28);
  int ifps = static_cast<int>(fps);
  if (ifps == 60 || ifps == 90 || ifps == 120) {
    return orig_DDDS(dp_info);
  }

  uint32_t vtotal = *reinterpret_cast<const uint32_t *>(dp_info + 0x08);
  uint32_t ddds_hlen = static_cast<uint32_t>(static_cast<float>(vtotal) * fps);
  uint32_t step1 = static_cast<uint32_t>(static_cast<double>(fps) * 0.2);
  uint32_t step2 = static_cast<uint32_t>(static_cast<double>(fps) * 3.0);

  vr2jb::log("refresh_rates.so",
             "DDDS dynamic: dddsHlen=%u, frameRate=%d, vTotal=%u, step1=%u, step2=%u",
             ddds_hlen, ifps, vtotal, step1, step2);

  using EnableDDDSFn = void (*)(uint32_t, uint32_t, uint32_t);
  using WaitLockFn = int (*)(int, int);
  auto enable_ddds = reinterpret_cast<EnableDDDSFn>(vr2jb::base() + kOffDsiEnableDDDS);
  auto wait_lock = reinterpret_cast<WaitLockFn>(vr2jb::base() + kOffDsiWaitDDDSLock);

  enable_ddds(ddds_hlen, step1, step2);
  for (int retry = 0; retry < 8; retry++) {
    int r = wait_lock(10, 20);
    if (r >= 0) {
      vr2jb::log("refresh_rates.so", "DDDS LOCK [%d ms]", (r + retry * 20) * 10);
      return r;
    }
  }
  vr2jb::log("refresh_rates.so", "DDDS LOCK timeout");
  return -1;
}

}  // namespace

__attribute__((constructor)) static void init_refresh_rates() {
  load_custom_edid();

  int ok = 0;
  ok += vr2jb::hook_function(kOffPanelInitialize, hook_PanelInitialize, &orig_PanelInitialize);
  ok += vr2jb::hook_function(kOffDDDSConfig, hook_DDDS, &orig_DDDS);
  ok += vr2jb::hook_function(kOffSetDprxPower, hook_SetDprxPower, &orig_SetDprxPower);

  // Disable AMD GPU 90Hz EDID-switch & reboot workaround (dprx/dprx.c)
  int amd_ok = 0;
  amd_ok += vr2jb::patch_u32(kOffAmdWaRebootBranch,  0x1400000Cu, true);  // b 0x10ea64 (skip AMD W.A. reboot)
  amd_ok += vr2jb::patch_u32(kOffEdidChangeRebootBr, 0x17FFFEDBu, true);  // b 0x10f988 (skip EDID-change reboot)
  amd_ok += vr2jb::patch_u32(kOffAmdEdid90Branch,    0x14000025u, true);  // b 0x10f734 (always EDID_TYPE 0)

  vr2jb::log("refresh_rates.so",
             "Installed %d/3 dynamic refresh rate hooks, disabled %d/3 AMD 90Hz W.A. branches",
             ok, amd_ok);

  apply_edid_and_pulse(g_custom_edid, true, "custom");
}

__attribute__((destructor)) static void fini_refresh_rates() {
  int n = vr2jb::restore_all();
  if (g_has_orig_edid) {
    apply_edid_and_pulse(g_orig_edid, false, "stock");
  }
  vr2jb::log("refresh_rates.so", "Unloaded and restored %d hooks", n);
}
