# Ghidra, reading one file at a time for Oddjob. Optional: docs/binaries.md.
#
# Its own image, because it is large and because the files it reads are
# hostile: nothing here has a database, a session or a client's data.

FROM eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 AS ghidra
# The release and the SHA-256 published with it. Change both together.
ARG GHIDRA_TAG=Ghidra_12.2_build
ARG GHIDRA_ZIP=ghidra_12.2_PUBLIC_20261016.zip
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
ADD --checksum=sha256:${GHIDRA_SHA256} \
    https://github.com/NationalSecurityAgency/ghidra/releases/download/${GHIDRA_TAG}/${GHIDRA_ZIP} /ghidra.zip
WORKDIR /unpack
# `GPL/` goes for its license: it holds the GNU demangler and a DMG reader,
# neither of which is needed. The rest is what a headless run never loads.
RUN jar xf /ghidra.zip && mv ghidra_* /opt/ghidra
WORKDIR /opt/ghidra
RUN mv Ghidra/Features/Decompiler/src/decompile /decompile \
    && rm -rf GPL Extensions docs docker server Ghidra/Debug Ghidra/Features/BSim \
        Ghidra/Features/BSimFeatureVisualizer Ghidra/Features/VersionTrackingBSim \
        Ghidra/Features/GhidraServer Ghidra/Features/PyGhidra \
        Ghidra/Features/Decompiler/src \
    && find . -name '*-src.zip' -delete \
    && find . -path '*/os/*' -type d \( -name 'mac_*' -o -name 'win_*' \) -prune -exec rm -rf {} + \
    && chmod +x support/analyzeHeadless support/launch.sh \
    && find . -path '*/os/linux_*' -type f -exec chmod +x {} +
COPY Worker.java /src/
RUN javac -d /opt/oddjob/classes /src/Worker.java

# The release has a decompiler for x86-64 only. For arm64 it is built from the
# source in that same release.
FROM gcc:15-bookworm@sha256:9ca91b05c7b07d2979f16413e8b2cd6ec8a7c80ffca4121ccab0aeba33f90460 AS native-arm64
COPY --from=ghidra /decompile /decompile
WORKDIR /decompile/cpp
RUN make -j"$(nproc)" ghidra_opt ARCH_TYPE= LNK="-static -lz" \
    && install -D -s ghidra_opt /native/linux_arm_64/decompile

FROM scratch AS native-amd64
COPY --from=ghidra /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64 /native/linux_x86_64

# hadolint ignore=DL3006
FROM native-${TARGETARCH} AS native

FROM eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1
LABEL org.opencontainers.image.source="https://github.com/xsecurity-ai/oddjob"
COPY --from=ghidra /opt/ghidra /opt/ghidra
COPY --from=native /native /opt/ghidra/Ghidra/Features/Decompiler/os
COPY --from=ghidra /opt/oddjob/classes /opt/oddjob/classes
COPY scripts /opt/oddjob/scripts
USER 10001:10001
WORKDIR /work
# Attaching to this process would be a way for Ghidra to read its memory.
ENTRYPOINT ["java", "-Xmx96m", "-XX:+UseSerialGC", "-XX:+DisableAttachMechanism", "-XX:-UsePerfData", \
    "--enable-native-access=ALL-UNNAMED", "-cp", "/opt/oddjob/classes", "Worker"]
