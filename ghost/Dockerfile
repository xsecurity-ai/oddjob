# Ghost — the enumeration agent, with its tools already in the image.
#
# This container runs somewhere quite unlike the Oddjob one: inside a
# client's network, on a host someone else owns, often behind a proxy
# that logs everything and a firewall that allows very little. Three
# consequences shape the whole file.
#
# The tools are baked in. A Ghost can install its own baseline at startup,
# which is right on a box you control and wrong here: it means the first
# thing a new agent does on a client's network is fetch packages from
# the internet. That is noise in their logs, a dependency on egress that
# may not exist, and a window where the agent is enrolled but cannot
# work. Everything in `Baseline` plus gospider is present before the
# container ever starts.
#
# It runs as root inside the container, with almost no capabilities.
# SYN scanning, OS detection and masscan need CAP_NET_RAW. The first
# version of this file put file capabilities on nmap and masscan and
# ran as an unprivileged user, which reads better and does not work:
# the capability is on the file and in the bounding set, but the
# process comes out of exec with CapEff 0 and nmap refuses. Claiming
# that arrangement while shipping something that silently connect-scans
# would be the exact failure this codebase keeps finding.
#
# So: uid 0 in the container, and the compose file drops every
# capability and adds back the two. Container root holding two
# capabilities is a smaller grant than a normal user account on the
# host, and the container is the boundary that matters here.
#
# Identity and spool live on a volume. The enrollment token is one-time:
# lose the identity and the agent cannot re-enroll, it has to be created
# again in Oddjob. Lose the spool and you lose results for scans that
# already ran against the client's estate. Neither belongs in a
# container layer.

# ---------------------------------------------------------------- go
#
# `--platform=$BUILDPLATFORM` pins this stage to the machine doing the
# building, and GOARCH below says what to emit. Without it, buildx runs
# the entire Go toolchain under QEMU to produce an arm64 image — and
# this stage does not just compile the agent, it compiles nuclei
# and gospider from source. Large Go programs under emulation
# took this image past forty-five minutes while the amd64 leg finished
# in three. (It was four of them until amass, and then httpx, became
# libraries the agent links rather than binaries it shells out to.)
#
# Nothing is lost by cross-compiling. Go's cross-compilation is
# first-class, CGO is off, and the output is decided by GOOS/GOARCH
# rather than by what the compiler happens to be running on.
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src

# Supplied by buildx. NO DEFAULTS — a default here does not mean
# "when buildx does not say", it means "always", and it silently wins
# over the value buildx provides:
#
#   ARG TARGETARCH=amd64   ->  amd64   even on --platform linux/arm64
#   ARG TARGETARCH         ->  arm64
#
# With the defaults this file shipped x86-64 binaries inside the arm64
# image. The Go-built half came out amd64 while nmap, masscan and
# gobuster — installed by apk in the arm64 runtime stage — came out
# aarch64, so the image ran until the moment anybody tasked a scan.
#
# Empty is correct for a plain `docker build` without buildx: Go reads
# an unset GOOS/GOARCH as "this host", which is what that case wants.
ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH

# ---- the third-party tools, BEFORE any of our own source -----------
#
# Ordering, not neatness. These were below `COPY . .`, which put
# them downstream of every file in the repository: changing one line of
# the agent rebuilt nuclei and gospider along with it.
# Measured at 70s for a one-character edit. Up here they depend on this
# Dockerfile and nothing else, so the ordinary case — someone changed
# the agent — reuses them.
#
# Versions are pinned rather than @latest/@master. Three reasons, in
# order of how much they matter: an agent that scans a client's estate
# should be a known build and not whatever upstream published this
# morning; an unpinned ref can change under us between the amd64 and
# arm64 legs and ship a manifest whose two halves hold different
# tools; and a moving ref is a moving cache key.
#
# No GOBIN, deliberately: `go install` refuses outright with "cannot
# install cross-compiled binaries when GOBIN is set". It writes to
# $GOPATH/bin when building for the host and $GOPATH/bin/$GOOS_$GOARCH
# when cross-compiling, so the binaries are collected from wherever
# they landed rather than directed at a fixed path.
ENV GOFLAGS=-buildvcs=false
ARG GOSPIDER_VERSION=v1.1.6
ARG NUCLEI_VERSION=v3.11.1
# The module and build caches survive between builds on the same
# builder, so a version bump to one tool does not recompile the shared
# dependency graph of the other.
#
# `mkdir -p /out` because this is now the first step that writes there.
# It used to be created as a side effect of `go build -o /out/ghost`,
# which has moved below.
RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,target=/root/.cache/go-build,sharing=locked \
    mkdir -p /out \
 && go install "github.com/jaeles-project/gospider@${GOSPIDER_VERSION}" \
 && go install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION}" \
 && find "$(go env GOPATH)/bin" -type f -perm -u+x -exec mv -t /out {} +

# The templates, into a fixed path the runtime stage copies out.
#
# `-ud` chooses where they land; without it nuclei installs to
# $HOME and the runtime image has a different one. Verified by
# counting afterwards rather than trusting the exit code: a
# fetch that half-worked and left a directory with nine files in
# it would otherwise ship, and nuclei would report "0 findings"
# on a live estate exactly as it did before.
RUN set -eux; \
    /out/nuclei -duc=false -ut -ud /nuclei-templates; \
    : "Counted through a FILE, not a pipe. See the NSE count below:"; \
    : "in a pipeline a dead \`find\` still lets \`wc\` succeed, and the"; \
    : "build would ship whatever happened to be there (DL4006)."; \
    find /nuclei-templates -name '*.yaml' > /tmp/tmpl.list; \
    n="$(wc -l < /tmp/tmpl.list)"; rm -f /tmp/tmpl.list; \
    [ "$n" -gt 5000 ] || { echo "only $n templates — the fetch failed"; exit 1; }; \
    echo "nuclei templates: $n"

# ---- then the agent itself ------------------------------------------
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked \
    go mod download

COPY . .

# The version this agent reports on register, and prints from
# `ghost version`.
#
# A build argument here and a plain file read in the Oddjob image,
# which is an asymmetry worth explaining rather than tidying away.
# The version is decided in exactly one place — `VERSION` at the
# repository root — and the Oddjob image's build context *is* that
# root, so it reads the file. This image's context is `ghost/`: the
# file is not in it and cannot be, short of duplicating it or
# symlinking it, both of which create the second answer the single
# file exists to prevent.
#
# So the caller passes it, and every caller derives it from the same
# file: .github/workflows/images.yml and ci.yml both run
# `scripts/version.sh --release`. The `cat VERSION` fallback is kept
# for the case where somebody does drop a VERSION into this directory,
# and `unstamped` rather than the old `docker` for the case where
# nobody did — "unstamped" says what happened, where "docker" reads
# like a version somebody chose.
#
# Not defaulted to a number. A default would be a second place the
# version is written down, and it would win silently whenever the
# argument was forgotten — which is exactly the shape of the bug that
# `ARG TARGETARCH=amd64` caused further up this file.
ARG GHOST_VERSION=
RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,target=/root/.cache/go-build,sharing=locked \
    ver="${GHOST_VERSION:-$(cat VERSION 2>/dev/null || echo unstamped)}"; \
    echo "stamping ghost as $ver"; \
    go build -trimpath \
      -ldflags "-s -w -X github.com/xsecurity-ai/oddjob/ghost/internal/config.Version=$ver" \
      -o /out/ghost ./cmd/ghost

# Asserted, not assumed. The failure mode otherwise is an image that
# builds, pushes and ships with no nuclei in it, discovered the first
# time somebody tasks a scan against a client's estate.
RUN set -eu; \
    for b in ghost gospider nuclei; do \
      [ -x "/out/$b" ] || { echo "missing /out/$b"; ls -lR /out "$(go env GOPATH)/bin"; exit 1; }; \
    done; \
    ls -l /out


# -------------------------------------------------------- masscan
# From source because Wolfi has no masscan package — nmap, gobuster
# and bind-tools are all there, masscan is not. Built in the same
# distribution it will run in, so it links against that libpcap and
# not Debian's.
#
# Pinned to a tag, like the Go tools above: this binary sends packets
# at a client's estate at 11,600 pps, and "whatever main was that
# morning" is not an acceptable answer to which version did that.
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:05d24163df148be377275af8374c16523a1dc7e19bf4f1c689784791553c5e45 AS masscan
ARG MASSCAN_VERSION=1.3.2
RUN apk add --no-cache build-base git libpcap-dev linux-headers \
 && git clone --depth 1 --branch "${MASSCAN_VERSION}" \
      https://github.com/robertdavidgraham/masscan /src \
 && make -C /src -j"$(nproc)" \
 && test -x /src/bin/masscan \
 && (/src/bin/masscan --version || true)
# `|| true` on the version print: masscan exits non-zero from
# --version. The build is proved by `test -x`; the print is for the
# log, so somebody reading a build can see which version went in.


# ----------------------------------------------------------- runtime
# Wolfi rather than Debian. Not distroless — this image cannot be:
# it is a box of scanners that shells out to nmap and masscan, and it
# needs root plus CAP_NET_RAW to do its job. What it does get is a
# 24 MB base that is rebuilt and patched continuously, against a
# bookworm-slim whose CVE list only grows between stable releases.
#
# Pinned by digest for the reason given in the oddjob image: the free
# tier publishes only mutable `latest`, and this repository's rule is
# that a mutable reference gets pinned.
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:05d24163df148be377275af8374c16523a1dc7e19bf4f1c689784791553c5e45 AS runtime

# nmap pulls its NSE library with it, which is the only way scripts get
# here — a Ghost cannot fetch individual scripts.
#
# `bind-tools` is Wolfi's name for what Debian calls `dnsutils`: dig,
# host, nslookup. There is no separate nmap-scripts package — Wolfi's
# nmap carries all 605 .nse files and script.db in the one package,
# which is checked below rather than hoped for.
#
# The symlink is for masscan, which does not LINK libpcap but
# dlopen()s it at runtime. The four names it tries are `libpcap.so`,
# `libpcap.so.0.8` and two macOS spellings; Wolfi's runtime `libpcap`
# package ships `libpcap.so.1` and `libpcap.so.1.11.0`, and the
# unversioned symlink comes with `libpcap-dev`, which has no business
# in a runtime image.
#
# So every name masscan looks for was absent and it failed at the
# first packet with "failed to load libpcap shared library". `ldd`
# shows nothing, because there is no link-time dependency to show:
# the only way to find this is to run the thing.
#
# `chromium` is the screenshot task, and it is the most expensive line
# in this file by a wide margin. Measured, by building this image with
# and without it on the same machine:
#
#	without  191 MB
#	with     587 MB      (+396 MB, a little over three times)
#
# apk reports 376 MiB as the package itself; the rest is nss, the
# fonts and what else a browser drags behind it. That is not a
# rounding error, so it is worth being explicit about why it is paid
# rather than letting it arrive quietly:
#
#   - A screenshot is the one artefact that answers "what IS this"
#     across tens of thousands of URLs, and it is the evidence a
#     report shows rather than describes. See
#     internal/tasks/screenshot.go.
#   - It has to be baked in, like everything else here. An agent that
#     fetched several hundred megabytes of browser from inside a
#     client's network the first time somebody asked for a picture is
#     exactly what the note at the top of this file rules out.
#   - There is no smaller package to take instead. Wolfi has no
#     headless-shell build -- `apk search chromium` offers chromium,
#     its language packs, and two selenium compat shims -- so the
#     choice is this or no screenshots.
#
# The agent does NOT install it on demand and it is deliberately not
# in `tools.Known`: putting a browser on a host inside a client's
# estate is a decision for whoever built that host, not for a task.
# A ghost without one reports the kind as unaffordable and is never
# offered the work.
# python3 (with requests) and bash: interpreters for proofs of concept,
# which are all scripts (`poc` tasks). A script runs as a throwaway uid
# with resource limits and, when nobody has read it, behind an iptables
# cage (hence iptables and NET_ADMIN) -- see internal/tasks/
# pocsandbox_unix.go and app/pocscript.py.
RUN apk add --no-cache nmap gobuster bind-tools ca-certificates libpcap \
      chromium python-3.13 py3.13-requests bash curl iptables \
 && ln -sf libpcap.so.1 /usr/lib/libpcap.so \
 && python3 -c "import requests" && bash -c true && curl --version \
 && iptables --version && ip6tables --version

COPY --from=masscan /src/bin/masscan /usr/local/bin/masscan

# Make it SCAN, do not just ask its version.
#
# The ELF guard below proves the binary is the right architecture; it
# cannot prove the binary can reach its libraries, and this one could
# not. The obvious check does not work either: `masscan --version`
# prints happily on an image where libpcap is missing, because the
# dlopen happens when a scan starts and not before. A guard written
# against `--version` passes on exactly the broken image it exists to
# catch -- which is how the first version of this line was written.
#
# So it scans. 198.51.100.0/24 is TEST-NET-2, reserved for
# documentation and routed nowhere, and `--wait 0` means it does not
# linger. The build container has no NET_RAW, so this will fail; that
# is fine and expected. Only ONE failure is fatal here, and it is the
# one that says the library never loaded.
RUN masscan -p80 198.51.100.1 --rate 10 --wait 0 > /tmp/mv 2>&1 || true; \
    if grep -qi "failed to load libpcap" /tmp/mv; then \
      echo "masscan cannot load libpcap — it dlopens one of"; \
      echo "  libpcap.so / libpcap.so.0.8, and the runtime package"; \
      echo "  ships only libpcap.so.1. See the symlink above."; \
      cat /tmp/mv; exit 1; \
    fi; \
    rm -f /tmp/mv

# Make the browser START, and speak the protocol the agent drives it
# with. Same reasoning as the masscan check above: `chromium
# --version` prints happily on an image where the browser cannot
# actually run, and the ways this one fails are all at launch.
#
# NOT `--screenshot` or `--dump-dom`. Both exit 0 and produce nothing
# at all in this build -- tested -- so a guard written against either
# would pass on an image with no working browser, which is the exact
# trap the masscan note describes. What the agent needs is DevTools,
# so DevTools is what is checked: the port file chromium writes once
# the protocol is listening.
#
# `--no-sandbox` is here for the same reason the runner passes it,
# and this line is where it is proved rather than assumed: this image
# runs as uid 0 (see the note at the foot of this file) and chromium
# refuses to start as root with the sandbox on -- "Running as root
# without --no-sandbox is not supported". The container is run with
# `--cap-drop=ALL`, which also leaves no CAP_SYS_ADMIN for the
# user-namespace sandbox to be built with. The reasoning, and what
# the flag costs, is written out in internal/tasks/screenshot.go.
# DL3001 objects to `kill` in a build, on the grounds that process
# management belongs outside the container. Here the process being
# killed is one this very RUN started, and leaving it running would
# be the actual mistake: the check starts a browser on purpose and
# has to put it away again. (The pragma has to be the line
# immediately above the instruction, so it goes below this note
# rather than above it.)
# hadolint ignore=DL3001
RUN set -eu; \
    chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage \
      --no-first-run --no-default-browser-check \
      --disable-background-networking \
      --user-data-dir=/tmp/chromecheck --remote-debugging-port=0 \
      >/tmp/chrome.log 2>&1 & \
    pid=$!; i=0; \
    while [ "$i" -lt 60 ]; do \
      [ -s /tmp/chromecheck/DevToolsActivePort ] && break; \
      i=$((i+1)); sleep 0.5; \
    done; \
    kill "$pid" 2>/dev/null || true; \
    : "Waited for, not just signalled. A killed browser goes on"; \
    : "writing its profile out for a moment, and the cleanup below"; \
    : "then races it -- CI caught exactly that: \`rm\` failed with"; \
    : "'/tmp/chromecheck/Default: Directory not empty' and \`set -e\`"; \
    : "turned a successful check into a failed build."; \
    wait "$pid" 2>/dev/null || true; \
    if [ ! -s /tmp/chromecheck/DevToolsActivePort ]; then \
      echo "chromium did not come up: no DevTools port after 30s."; \
      echo "The screenshot task drives it over that protocol, so a"; \
      echo "browser that starts without it is a browser the agent"; \
      echo "cannot use."; \
      cat /tmp/chrome.log; exit 1; \
    fi; \
    : "And tolerated if it still fails. The browser came up -- that"; \
    : "is what this step exists to prove -- and a leftover temporary"; \
    : "profile is not a reason to fail a build."; \
    rm -rf /tmp/chromecheck /tmp/chrome.log || true; \
    chromium --version

COPY --from=build /out/ghost /usr/local/bin/ghost
COPY --from=build /out/gospider /usr/local/bin/gospider
# In the image rather than installed on first use: an agent should not
# need to reach proxy.golang.org from inside a client's network to run
# the task it was just given, and a nuclei task that fails because the
# box is air-gapped is a worse answer than one that never had to ask.
COPY --from=build /out/nuclei /usr/local/bin/nuclei
# nuclei's TEMPLATES, which are not in the binary.
#
# This is the whole tool. Without them nuclei starts, exits 1 with
# "no templates provided for scan", and reports nothing -- which on
# a live estate read as 193 completed CVE scans and zero findings.
# The binary being present is not the same as the scanner working,
# and `tools.Path("nuclei") != ""` only ever checked the first.
#
# Baked at build time rather than fetched on first run. A ghost sits
# inside or beside a client's network; having it reach
# github.com to download 86MB of executable content before it can
# scan is both an availability dependency we do not control and a
# supply-chain question nobody reviewed. Baking them also pins them:
# the image is immutable, so every agent on a given image runs an
# identical, re-creatable template set.
COPY --from=build /nuclei-templates /opt/nuclei-templates

# WorkDir holds identity.json (0600, the agent's private key) and the
# spool of results not yet delivered. Declared as a volume so a
# `docker run` that forgets `-v` still does not lose them on restart —
# the enrollment token is one-time, so a lost identity means creating
# the agent again in Oddjob, and a lost spool means losing results for
# scans that already ran against someone's estate.
# Every tool the agent shells out to, present and the right
# architecture. This image changed base from Debian to Wolfi, where
# masscan is built from source and nmap's scripts come from a
# different package layout — both are the kind of thing that fails
# silently at the point an operator tasks a scan against a client's
# estate, which is the worst possible place to discover it.
#
# The NSE count comes off a glob rather than `find ... | wc -l`. Same
# answer — both say 605, the scripts directory is flat — but no pipe, so
# there is no arrangement where `find` dies and `wc -l` cheerfully
# reports 0 as the pipeline's success (DL4006). `[ -e "$1" ]` covers the
# one case a glob gets wrong: no match leaves the pattern itself in $1,
# which would otherwise count as one file.
RUN set -eu; \
    for b in ghost gospider nuclei masscan nmap gobuster dig chromium; do \
      command -v "$b" >/dev/null || { echo "missing: $b"; exit 1; }; \
    done; \
    set -- /usr/share/nmap/scripts/*.nse; n=$#; \
    [ -e "$1" ] || n=0; \
    [ "$n" -gt 500 ] || { echo "only $n NSE scripts — nmap -sC would be crippled"; exit 1; }; \
    [ -f /usr/share/nmap/scripts/script.db ] || { echo "no script.db"; exit 1; }; \
    find /opt/nuclei-templates -name '*.yaml' > /tmp/t.list; \
    t="$(wc -l < /tmp/t.list)"; rm -f /tmp/t.list; \
    [ "$t" -gt 5000 ] || { echo "only $t nuclei templates — nuclei would find nothing"; exit 1; }; \
    echo "tools present, $n NSE scripts, $t nuclei templates"

# And the right architecture, which the block above only claimed.
#
# This is the check that was missing when `ARG TARGETARCH=amd64`
# shadowed buildx and put x86-64 binaries in the arm64 image. Nothing
# caught it: every tool was present, the image started, and it would
# have failed with "exec format error" the first time an operator
# tasked a scan from an arm64 host.
#
# Bytes 18-19 of an ELF header are e_machine. The expected value is
# read from nmap rather than written down, because nmap comes from
# apk in this stage and is therefore native to the image by
# construction — no table of architectures to get wrong, and it keeps
# working if a third platform is ever added.
#
# `od` output is compared with its spaces left in — "3e 00" against
# "b7 00" — rather than stripped to "3e00". Nothing here needs them
# gone, and removing them is what makes this awkward: `od … | tr -d`
# is a pipe, which wants DL4006's `set -o pipefail`, and there is
# nowhere on this image to put one (inline it still fires the rule
# and adds SC3040; SHELL only accepts bash or ash). Word splitting
# into the positional parameters avoids the pipe and trips SC2046
# instead. Not comparing the spaces away avoids all of it.
RUN set -eu; \
    mach() { od -An -tx1 -j18 -N2 "$(command -v "$1")"; }; \
    want=$(mach nmap); \
    for b in ghost gospider nuclei masscan; do \
      got=$(mach "$b"); \
      [ "$got" = "$want" ] || { \
        echo "$b is ELF e_machine $got but this image is $want —"; \
        echo "cross-compilation targeted the wrong architecture."; \
        exit 1; }; \
    done; \
    echo "all binaries are e_machine $want"

# 0700: proof scripts run as other users and must not read the identity or
# the spool.
RUN mkdir -p /var/lib/ghost/work && chmod 700 /var/lib/ghost/work
VOLUME ["/var/lib/ghost/work"]

WORKDIR /var/lib/ghost
ENV GHOST_WORKDIR=/var/lib/ghost/work

# Runs as root, deliberately, and this is the reasoning rather than an
# oversight.
#
# SYN scanning, OS fingerprinting and masscan need CAP_NET_RAW. The
# first version of this file set file capabilities on the binaries with
# setcap and dropped to a non-root user — and it did not work: file
# capabilities are not honoured through a Docker exec, so the process
# started with CapEff 0 and every privileged scan failed at runtime
# instead of at build time.
#
# What actually constrains this container is the RUN invocation, not a
# USER line: `--cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN`
# leaves root holding two capabilities out of about forty. See
# docs/ghosts.md and docker-compose.yml, which both do this.
#
# nosemgrep: missing-user, missing-user-entrypoint
#
# No default server or key: an agent that starts without being told
# where to report is not useful, and baking either into an image that
# gets copied between engagements is how one client's agent ends up
# talking to another client's Oddjob.
ENTRYPOINT ["/usr/local/bin/ghost"]
CMD ["run", "--workdir", "/var/lib/ghost/work"]
