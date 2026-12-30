FROM ubuntu:18.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    build-essential \
    g++-aarch64-linux-gnu \
    git \
    cmake \
    && rm -rf /var/lib/apt/lists/*

# Build Dobby static library
RUN git clone --depth 1 https://github.com/jmpews/Dobby.git /tmp/Dobby \
    && cd /tmp/Dobby \
    && sed -i 's/C_STANDARD 17/C_STANDARD 11/g' CMakeLists.txt \
    && sed -i '1i #ifndef __has_feature\n#define __has_feature(x) 0\n#endif' \
         common/pac_kit.h common/os_arch_features.h \
    && grep -rl 'PUBLIC extern "C"' source/ include/ common/ \
         | xargs -r sed -i 's/PUBLIC extern "C"/extern "C" PUBLIC/g' \
    && sed -i 's/cdecl(common_closure_bridge_handler)@PAGEOFF/:lo12:cdecl(common_closure_bridge_handler)/g; s/@PAGE//g' \
         source/TrampolineBridge/ClosureTrampolineBridge/arm64/closure_bridge_arm64.asm \
    && sed -i 's/a\.start < b\.start/a.start() < b.start()/g; s/\.load_address/.base/g' \
         source/Backend/UserMode/PlatformUtil/Linux/ProcessRuntime.cc \
    && sed -i '/core\/arch\/Cpu\.h/d' \
         source/Backend/UserMode/ExecMemory/code-patch-tool-posix.cc \
    && sed -i '1i #include <sys/time.h>' external/logging/logging.cc \
    && mkdir build && cd build \
    && cmake .. \
         -DCMAKE_SYSTEM_NAME=Linux \
         -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
         -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc \
         -DCMAKE_CXX_COMPILER=aarch64-linux-gnu-g++ \
         -DDOBBY_DEBUG=OFF \
         -DPlugin.SymbolResolver=OFF \
         -DPlugin.ImportTableReplace=OFF \
         -DPlugin.Android.BionicLinkerUtil=OFF \
    && make -j$(nproc) dobby_static \
    && mkdir -p /opt/dobby/include /opt/dobby/lib \
    && cp /tmp/Dobby/include/dobby.h /opt/dobby/include/ \
    && cp /tmp/Dobby/build/libdobby.a /opt/dobby/lib/ \
    && rm -rf /tmp/Dobby

WORKDIR /mods
