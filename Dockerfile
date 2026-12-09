
# ==============================================================
#  ⚠️  USAGE: TRIGGERED BY MAKEFILE
#  This file is executed via the 'linux-docker-release' command.
# ==============================================================

FROM golang:1.27.3-bookworm AS go-sdk

FROM ubuntu:22.04
LABEL org.opencontainers.image.title="Vipro VPN" \
      org.opencontainers.image.source="https://github.com/anneshabiswaas22-collab/vipro-vpn"
COPY --from=go-sdk /usr/local/go /usr/local/go

ENV DEBIAN_FRONTEND=noninteractive

COPY linux_deps.list /opt/vipro-linux_deps.list

RUN apt-get update && \
    DEPS=$(cat /opt/vipro-linux_deps.list | tr -d '\r' | sed 's/#.*//g' | xargs) && \
    \
    apt-get install -y --no-install-recommends $DEPS && \
    \
    rm -rf /var/lib/apt/lists/* && \
    echo "root ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers

# appimagetool for this image's CPU (docker build --platform linux/arm64 builds the arm64 app)
# The AppImage magic (bytes 8-10 of the ELF header) is zeroed: qemu-user binfmt (an arm64 build on
# an x64 host) does not match ELF files with those bytes set and fails with "Exec format error".
# The tool runs the same; AppImages it makes are unaffected.
RUN wget -O /usr/local/bin/appimagetool "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-$(uname -m).AppImage" && \
    printf '\0\0\0' | dd of=/usr/local/bin/appimagetool bs=1 seek=8 count=3 conv=notrunc 2>/dev/null && \
    chmod +x /usr/local/bin/appimagetool

COPY .flutter-version /opt/vipro-flutter-version
RUN git clone --depth 1 --branch "$(cat /opt/vipro-flutter-version)" \
    https://github.com/flutter/flutter.git /root/develop/flutter

ENV PATH="/usr/local/go/bin:/root/go/bin:/root/develop/flutter/bin:/root/.pub-cache/bin:${PATH}"

RUN git config --global --add safe.directory /root/develop/flutter && \
    flutter config --no-analytics && \
    dart pub global activate fastforge

ENV APPIMAGE_EXTRACT_AND_RUN=1
WORKDIR /app
COPY . .
RUN make build-core-local
