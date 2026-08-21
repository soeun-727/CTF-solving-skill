FROM ghcr.io/pwndbg/pwndbg:ubuntu24.04

ARG DEBIAN_FRONTEND=noninteractive

USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils \
        checksec \
        file \
    && rm -rf /var/lib/apt/lists/*

# The official launcher creates its libpython link on first use. Initialize it while the
# image is writable so runtime can retain a read-only root filesystem.
RUN /venv/bin/gdb --version >/dev/null

ENV PATH="/venv/bin:${PATH}"
ENV HOME=/tmp
ENV PWNLIB_NOTERM=1
ENV PWNDBG_NO_AUTOUPDATE=1

COPY inspect_elf.py cyclic.py static_tool.py gdb_batch.py format_string.py /opt/ctf-tools/

USER 65534:65534
WORKDIR /workspace
