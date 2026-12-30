#include "vr2jb_mod.h"

namespace {

constexpr uint64_t kOffRumblePcCheck     = 0x11968;   // USB cmd handler PC check before peripheralSetMotor
constexpr uint64_t kOffGazeSendImageData = 0x1ee30;   // gaze/gaze_usb.c: Gaze Send Image Data
constexpr uint64_t kOffGazeGetFrame      = 0x1fcc8;   // gazeCameraGetFrame
constexpr uint64_t kOffGazeGetTimestamp  = 0x208dc;   // get gaze timestamp
constexpr uint64_t kOffGazeGetCropOffset = 0x20888;   // get gaze crop x/y per eye
constexpr uint64_t kOffUsbStreamReady    = 0xc5b2c;   // is USB image stream active
constexpr uint64_t kOffGetImageMode      = 0xc5b54;   // get current image transfer mode
constexpr uint64_t kOffUsbSendStream     = 0xc5d64;   // send USB image stream packet
constexpr uint64_t kOffUsbStreamMaskGaze = 0x170c98;  // DAT_00270c80[6]: stream 6 (gaze) mode bitmask

struct __attribute__((packed)) GazeUsbMeta {
  float gain_left;
  float gain_right;
  uint32_t exp_left_us;
  uint32_t exp_right_us;
  uint16_t crop_left_x;
  uint16_t crop_left_y;
  uint16_t crop_right_x;
  uint16_t crop_right_y;
};
static_assert(sizeof(GazeUsbMeta) == 0x18, "GazeUsbMeta must be 24 bytes");

static uint8_t g_gaze_pack_buf[200 * 400];

static int hook_gazeSendImageData() {
  uint64_t b = vr2jb::base();

  using ReadyFn = int (*)();
  using ModeFn = uint32_t (*)();
  if (!reinterpret_cast<ReadyFn>(b + kOffUsbStreamReady)()) {
    return 0;
  }

  uint32_t mode = reinterpret_cast<ModeFn>(b + kOffGetImageMode)();
  if (mode != 5 && mode != 16) {
    return 0;
  }

  alignas(8) uint8_t frame[0x60] = {};
  using GetFrameFn = void (*)(void *);
  reinterpret_cast<GetFrameFn>(b + kOffGazeGetFrame)(frame);

  const uint8_t *img = *reinterpret_cast<const uint8_t *const *>(frame + 0x00);
  uint32_t stride = *reinterpret_cast<const uint32_t *>(frame + 0x1c);
  if (!img || stride != 0x200) {
    vr2jb::log("base_patches.so", "Gaze Send Image Data: Cannot get image");
    return -1;
  }

  uint32_t frame_seq = *reinterpret_cast<const uint32_t *>(frame + 0x08);
  uint32_t timestamp = 0;
  uint32_t lx = 0, ly = 0, rx = 0, ry = 0;

  using GetTsFn = void (*)(uint32_t *);
  using GetCropFn = void (*)(int, uint32_t *, uint32_t *);
  reinterpret_cast<GetTsFn>(b + kOffGazeGetTimestamp)(&timestamp);
  reinterpret_cast<GetCropFn>(b + kOffGazeGetCropOffset)(0, &lx, &ly);
  reinterpret_cast<GetCropFn>(b + kOffGazeGetCropOffset)(1, &rx, &ry);

  for (int row = 0; row < 200; row++) {
    const uint8_t *src = img + row * 512;
    uint8_t *dst = g_gaze_pack_buf + row * 400;
    memcpy(dst, src, 200);
    memcpy(dst + 200, src + 256, 200);
  }

  GazeUsbMeta meta{};
  meta.gain_left    = *reinterpret_cast<const float *>(frame + 0x20);
  meta.gain_right   = *reinterpret_cast<const float *>(frame + 0x40);
  meta.exp_left_us  = static_cast<uint32_t>(*reinterpret_cast<const float *>(frame + 0x24) * 1000.0f);
  meta.exp_right_us = static_cast<uint32_t>(*reinterpret_cast<const float *>(frame + 0x44) * 1000.0f);
  meta.crop_left_x  = static_cast<uint16_t>(lx);
  meta.crop_left_y  = static_cast<uint16_t>(ly);
  meta.crop_right_x = static_cast<uint16_t>(rx);
  meta.crop_right_y = static_cast<uint16_t>(ry);

  using SendStreamFn = void (*)(int, uint32_t, uint32_t, const void *,
                                int, int, int, int, int, const void *, uint32_t);
  reinterpret_cast<SendStreamFn>(b + kOffUsbSendStream)(
      6, timestamp, frame_seq, g_gaze_pack_buf,
      200, 200, 200, 2, 1, &meta, sizeof(meta));

  return 0;
}

}  // namespace

__attribute__((constructor)) static void init_base_patches() {
  int ok = 0;

  // Bypass PC-mode check before peripheralSetMotor (enables HMD rumble on PC)
  const uint32_t nops[3] = {0xd503201fu, 0xd503201fu, 0xd503201fu};
  ok += vr2jb::patch_bytes(kOffRumblePcCheck, nops, sizeof(nops));

  // Replace gazeSendImageData (gaze_usb.c) & enable modes 5 & 16 on USB stream 6
  ok += vr2jb::hook_function(kOffGazeSendImageData, hook_gazeSendImageData);
  ok += vr2jb::patch_u32(kOffUsbStreamMaskGaze, (1u << 5) | (1u << 16));

  vr2jb::log("base_patches.so", "Applied %d/3 HMD rumble & gaze hooks", ok);
}

__attribute__((destructor)) static void fini_base_patches() {
  int n = vr2jb::restore_all();
  vr2jb::log("base_patches.so", "Unloaded and restored %d hooks/patches", n);
}
