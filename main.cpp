#include <algorithm>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include "bridge.hpp"
#include "device.hpp"
#include "downgrade.hpp"
#include "logger.hpp"
#include "rw.hpp"
#include "shell.hpp"
#include "utils.hpp"

int main(int argc, char* argv[]) {
    bool interactive = false;
    bool skip_wait = false;
    std::vector<std::string> command_args;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-i") {
            interactive = true;
        } else if (arg == "-v") {
            Logger::set_level(LogLevel::L_DEBUG);
        } else if (arg == "-s") {
            skip_wait = true;
        } else {
            command_args.push_back(arg);
        }
    }

    PSVR2Device usb;

    if (command_args.size() > 0 && command_args[0] == "downgrade") {
        usb.connect(true);
        do_downgrade(usb);
        return 0;
    }

    LOG_INFO << "[1/3] Connecting to PSVR2...\n";
    if (!usb.connect()) {
        if (usb.has_firmware_mismatch()) {
            return 1;
        }
        LOG_ERROR << "[-] Device not found. Check USB.\n";
        return 1;
    }
    LOG_INFO << "[+] Connected.\n";

    KernelRW krw(&usb);

    // Give it 10 tries. It can happen that we don't get the sauth heap.
    for (int i = 0; i < 10; i++) {
        LOG_INFO << "[2/3] Setting up read...\n";
        if (!krw.setup_read()) {
            LOG_ERROR << "[-] Exploit init failed. Rebooting HMD to try again...\n";
            usb.force_reboot();
        } else {
            break;
        }

        bool connected = false;
        for (int i = 0; i < 10; i++) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            connected = usb.connect();

            if (connected) {
                break;
            }
        }

        if (!connected) {
            if (usb.has_firmware_mismatch()) {
                return 1;
            }
            LOG_ERROR << "[-] Unable to reconnect to HMD. Check your USB connections.\n";
        }
    }

    LOG_INFO << "[3/3] Setting up write...\n";

    if (!krw.setup_write()) {
        LOG_WARN << "[!] Write unavailable - rebooting.\n";
        usb.force_reboot();
        return 1;
    }

    krw.setup_jb_env();

    PSVR2Bridge bridge(usb.get_handle());
    bridge.upload(Utils::get_executable_relative_path("busybox"), "/tmp/busybox");
    bridge.shell("/tmp/busybox mkdir /tmp/bin");
    bridge.shell("/tmp/busybox --install /tmp/bin");

    // Start interactive shell
    PSVR2Shell shell(&usb, &krw, &bridge);

    if (interactive) {
        try {
            shell.cmdloop();
        } catch (...) {
            LOG_INFO << "[*] Bye.\n";
        }
    } else {
        if (!command_args.empty()) {
            shell.execute_command(command_args);
        } else {
            LOG_ERROR << "[-] No command specified. Applying jailbreak patches.\n";

            // Patch dprx_get_video_frame_rate_msa() to accept any refresh rate in 24..240 Hz
            // instead of the hardcoded allowlist.
            //   0xffffffc000250110: udiv x0, x0, x22 ; add x0, x0, #50
            //   0xffffffc000250118: mov x1, #100     ; udiv x1, x0, x1
            //   0xffffffc000250120: sub x0, x1, #24  ; cmp x0, #216
            //   0xffffffc000250128: csel w1, w1, w30, ls ; b 0xffffffc0002501dc
            bool dprx_ok =
                krw.write_u64_slow(0xffffffc000250110ULL, 0x9100c8009ad60800ULL) &&
                krw.write_u64_slow(0xffffffc000250118ULL, 0x9ac10801d2800c81ULL) &&
                krw.write_u64_slow(0xffffffc000250120ULL, 0xf103601fd1006020ULL) &&
                krw.write_u64_slow(0xffffffc000250128ULL, 0x1400002c1a9e9021ULL);
            if (dprx_ok) {
                LOG_INFO << "[+] Patched kernel DPRX frame rate detection (24..240 Hz).\n";
            } else {
                LOG_WARN << "[!] Failed to patch kernel DPRX frame rate detection.\n";
            }

            shell.execute_command({"shell", "mkdir", "-p", "/tmp/mods"});

            namespace fs = std::filesystem;
            std::vector<fs::path> mod_files;

            fs::path mods_dir = Utils::get_executable_relative_path("mods");
            if (fs::exists(mods_dir) && fs::is_directory(mods_dir)) {
                std::vector<fs::path> dir_mods;
                for (const auto& entry : fs::directory_iterator(mods_dir)) {
                    if (entry.is_regular_file() && entry.path().extension() == ".so") {
                        dir_mods.push_back(entry.path());
                    }
                }
                std::sort(dir_mods.begin(), dir_mods.end());
                for (const auto& p : dir_mods) {
                    mod_files.push_back(p);
                }
            }

            for (const auto& mod : mod_files) {
                std::string remote_path = "/tmp/mods/" + mod.filename().string();
                shell.execute_command({"upload", mod.string(), remote_path});
            }

            if (!mod_files.empty()) {
                bridge.mod_load("/tmp/mods", "VrhmdMain");
            } else {
                LOG_WARN << "[!] No .so patch modules found (expected mods/*.so).\n";
            }

            shell.execute_command({"shell", "echo", "\"pwmLEDx 2 2 0 3 0 0 0 0 0 0 0 100 1800 0 200 0 0\"", ">", "/sys/devices/platform/soc/10010000.pwrap/10010000.pwrap:mt3615/mtk_pwm_intf/pwm_manus"});

            usb.disconnect();

            LOG_ERROR << "[*] Jailbreak patch commands sent. Make sure the output above was successful.\n";

            if (!skip_wait) {
                std::this_thread::sleep_for(std::chrono::seconds(8));
            }
        }
    }

    return 0;
}