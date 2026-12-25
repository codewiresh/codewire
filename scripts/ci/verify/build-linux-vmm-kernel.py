#!/usr/bin/env python3
"""Build the pinned, patched Linux VMM kernel without acquiring or installing it.

Each architecture's baseline configuration came from its qualified codewire1
build: x86_64 for Cloud Hypervisor, arm64 for Virtualization.framework. The
admitted configuration changes are PROC_CHILDREN, required by managed-agent
custody, FS_VERITY (with the CRYPTO_HASH_INFO it selects), which the cw
runtime publisher's verity-measured cache needs (codewire#3694), CHECKPOINT_RESTORE
(with KCMP and the UNIX/INET/TCP/UDP/RAW/NETLINK socket diagnostics, keeping
INET_DIAG_DESTROY and x86_64 MEM_SOFT_DIRTY off), which in-VM CRIU requires
(codewire#7119), and on x86_64 only, IA32_EMULATION and COMPAT_32BIT_TIME
(with the compat symbols olddefconfig selects, keeping X86_X32_ABI and arm64
COMPAT off; codewire#5602, #5638) plus AMD SEV-SNP guest support
(EFI, EFI_STUB, AMD_MEM_ENCRYPT, VIRT_DRIVERS, SEV_GUEST) and device-mapper
authenticated storage (MD, BLK_DEV_DM, DM_CRYPT, DM_INTEGRITY, DM_VERITY,
CRYPTO_XTS, keeping INTEL_TDX_GUEST and EFI_SECRET off; codewire#76), plus on
both architectures compressed in-RAM swap (ZRAM, ZSMALLOC, ZRAM_BACKEND_LZ4,
ZRAM_BACKEND_ZSTD, ZRAM_DEF_COMP_LZ4, CRYPTO_LZ4, CRYPTO_ZSTD) and PSI enabled
by default (PSI_DEFAULT_DISABLED unset; codewire#8533), plus on x86_64 built-in
nested KVM host support (VIRTUALIZATION, KVM, KVM_INTEL, KVM_AMD with the
symbols olddefconfig selects, keeping KVM_XEN and X86_SGX_KVM off) for opt-in
local `--nested-kvm` VMs.
Both architectures share the pinned source, DAX compatibility patch, bc and
build identity. Recorded build metadata is reconstructed; this command does not
claim to reproduce the original kernel or verify its historical signing
transaction.
"""
import argparse
import ctypes
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time

INPUTS = Path(__file__).resolve().with_name("linux-vmm-kernel")
STOP = None
WALL = 0x40000000
HOST_TOOLS = ("git", "gcc", "ld", "as", "ar", "nm", "objcopy", "objdump", "make", "patch")
TARGET_TOOLS = ("gcc", "ld", "as", "ar", "nm", "objcopy", "objdump")
# Build shape per architecture; pinned identities live in provenance.json.
ARCHITECTURES = {
    "x86_64": {"config": "x86_64.config", "make": ("ARCH=x86_64",), "prefix": "",
               "target": "bzImage", "image": "arch/x86/boot/bzImage", "published": "vmlinuz-"},
    "arm64": {"config": "arm64.config", "make": ("ARCH=arm64", "CROSS_COMPILE=aarch64-linux-gnu-"),
              "prefix": "aarch64-linux-gnu-", "target": "Image", "image": "arch/arm64/boot/Image",
              "published": "Image-"},
}


def require(value, message):
    if not value:
        raise ValueError(message)


def stamp(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid,
            metadata.st_gid, metadata.st_nlink, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns)


def read_input(path, maximum, allow_empty=False, collect=False, system_tool=False):
    """Keep a bounded regular input open through its final path/FD checks."""
    path = Path(path)
    before = path.lstat()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        metadata = os.fstat(descriptor)
        links_admitted = metadata.st_nlink == 1 or (system_tool and metadata.st_nlink > 0)
        require(not system_tool or (metadata.st_uid == 0 and not metadata.st_mode & 0o022),
                "kernel build tool is not a trusted system executable")
        require(stamp(before) == stamp(metadata) and stat.S_ISREG(metadata.st_mode)
                and links_admitted and (allow_empty or metadata.st_size > 0)
                and metadata.st_size <= maximum, "invalid bounded input file")
        result = bytearray() if collect else hashlib.sha256()
        size = 0
        while True:
            block = os.read(descriptor, min(1024 * 1024, maximum + 1 - size))
            if not block:
                break
            size += len(block)
            require(size <= maximum, "input exceeds its admitted bound")
            if collect:
                result.extend(block)
            else:
                result.update(block)
        require(size == metadata.st_size and stamp(os.fstat(descriptor)) == stamp(metadata)
                and stamp(path.lstat()) == stamp(metadata), "input changed during its held read")
        return bytes(result) if collect else result.hexdigest()
    finally:
        os.close(descriptor)


def regular(path, maximum=1024 * 1024):
    return read_input(path, maximum, collect=True)


def digest(path, maximum=1024 * 1024, allow_empty=False):
    return read_input(path, maximum, allow_empty=allow_empty)


def tool_digest(path):
    # Distribution-managed gcc/ld aliases may share a root-owned inode.
    return read_input(path, 64 * 1024 * 1024, system_tool=True)


def admit_output(target):
    require(target.is_absolute() and target.parent.resolve(strict=True) == target.parent
            and not os.path.lexists(target), "output must be a fresh canonical path")
    parent = target.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
            and not parent.st_mode & 0o022, "output parent must be owned and not foreign-writable")


def private_directory(path):
    path.mkdir(mode=0o700)
    metadata = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(metadata.st_mode)
            and metadata.st_uid == os.geteuid() and stat.S_IMODE(metadata.st_mode) == 0o700,
            "created output directory lost private ownership")


def architecture_pins(document, architecture):
    """Shared source/build pins plus exactly one architecture's config and toolchain pins."""
    shared = {key: value for key, value in document.items() if key != "architectures"}
    require(set(document["architectures"]) == set(ARCHITECTURES)
            and architecture in ARCHITECTURES, "kernel architecture pins differ")
    specific = document["architectures"][architecture]
    require(not set(shared) & set(specific), "architecture pins shadow shared kernel pins")
    return {**shared, **specific, "architecture": architecture}


def configuration(raw, pins):
    require(hashlib.sha256(raw).hexdigest() == pins["config_sha256"], "kernel config differs from its pin")
    # Each admitted change, as olddefconfig writes it, against the baseline.
    admitted = [
        (b"CONFIG_PROC_CHILDREN=y\n", b"# CONFIG_PROC_CHILDREN is not set\n"),
        (b"CONFIG_FS_VERITY=y\n# CONFIG_FS_VERITY_BUILTIN_SIGNATURES is not set\n",
         b"# CONFIG_FS_VERITY is not set\n"),
        (b"CONFIG_CRYPTO_HASH_INFO=y\n", b""),
        (b"CONFIG_CHECKPOINT_RESTORE=y\n", b"# CONFIG_CHECKPOINT_RESTORE is not set\n"),
        (b"CONFIG_KCMP=y\n", b"# CONFIG_KCMP is not set\n"),
        (b"CONFIG_UNIX_DIAG=y\n", b"# CONFIG_UNIX_DIAG is not set\n"),
        (b"CONFIG_INET_DIAG=y\n"
         b"CONFIG_INET_TCP_DIAG=y\n"
         b"CONFIG_INET_UDP_DIAG=y\n"
         b"CONFIG_INET_RAW_DIAG=y\n"
         b"# CONFIG_INET_DIAG_DESTROY is not set\n",
         b"# CONFIG_INET_DIAG is not set\n"),
        (b"CONFIG_NETLINK_DIAG=y\n", b"# CONFIG_NETLINK_DIAG is not set\n"),
        (b"# CONFIG_PROC_MEM_NO_FORCE is not set\nCONFIG_SECURITY=y\n",
         b"# CONFIG_PROC_MEM_NO_FORCE is not set\n"
         b"# CONFIG_MSEAL_SYSTEM_MAPPINGS is not set\n"
         b"CONFIG_SECURITY=y\n"),
        # Compressed in-RAM zram swap and default-enabled PSI (codewire#8533).
        (b"# CONFIG_PSI_DEFAULT_DISABLED is not set\n",
         b"CONFIG_PSI_DEFAULT_DISABLED=y\n"),
        (b"CONFIG_ZSMALLOC=y\n\n"
         b"#\n"
         b"# Zsmalloc allocator options\n"
         b"#\n\n"
         b"#\n"
         b"# Zsmalloc is a common backend allocator for zswap & zram\n"
         b"#\n"
         b"# CONFIG_ZSMALLOC_STAT is not set\n"
         b"CONFIG_ZSMALLOC_CHAIN_SIZE=8\n"
         b"# end of Zsmalloc allocator options\n",
         b""),
        (b"CONFIG_ZRAM=y\n"
         b"CONFIG_ZRAM_BACKEND_LZ4=y\n"
         b"# CONFIG_ZRAM_BACKEND_LZ4HC is not set\n"
         b"CONFIG_ZRAM_BACKEND_ZSTD=y\n"
         b"# CONFIG_ZRAM_BACKEND_DEFLATE is not set\n"
         b"# CONFIG_ZRAM_BACKEND_842 is not set\n"
         b"# CONFIG_ZRAM_BACKEND_LZO is not set\n"
         b"CONFIG_ZRAM_DEF_COMP_LZ4=y\n"
         b"# CONFIG_ZRAM_DEF_COMP_ZSTD is not set\n"
         b'CONFIG_ZRAM_DEF_COMP="lz4"\n'
         b"# CONFIG_ZRAM_WRITEBACK is not set\n"
         b"# CONFIG_ZRAM_TRACK_ENTRY_ACTIME is not set\n"
         b"# CONFIG_ZRAM_MEMORY_TRACKING is not set\n"
         b"# CONFIG_ZRAM_MULTI_COMP is not set\n",
         b"# CONFIG_ZRAM is not set\n"),
        (b"CONFIG_CRYPTO_LZ4=y\n", b"# CONFIG_CRYPTO_LZ4 is not set\n"),
        (b"CONFIG_CRYPTO_ZSTD=y\n", b"# CONFIG_CRYPTO_ZSTD is not set\n"),
        (b"CONFIG_LZ4_COMPRESS=y\n", b""),
        (b"CONFIG_ZSTD_COMMON=y\n"
         b"CONFIG_ZSTD_COMPRESS=y\n"
         b"CONFIG_ZSTD_DECOMPRESS=y\n",
         b""),
    ]
    if pins["architecture"] == "x86_64":
        admitted.extend((
            (b"# CONFIG_MEM_SOFT_DIRTY is not set\n", b""),
            (b"CONFIG_SYSVIPC_COMPAT=y\n", b""),
            (b"CONFIG_HAVE_UID16=y\n", b""),
            (b"CONFIG_UID16=y\n", b""),
            (b"# CONFIG_COMPAT_VDSO is not set\n", b""),
            (b"CONFIG_IA32_EMULATION=y\n"
             b"# CONFIG_IA32_EMULATION_DEFAULT_DISABLED is not set\n"
             b"# CONFIG_X86_X32_ABI is not set\n"
             b"CONFIG_COMPAT_32=y\n"
             b"CONFIG_COMPAT=y\n"
             b"CONFIG_COMPAT_FOR_U64_ALIGNMENT=y\n",
             b"# CONFIG_IA32_EMULATION is not set\n"
             b"# CONFIG_X86_X32_ABI is not set\n"),
            (b"CONFIG_ARCH_WANT_COMPAT_IPC_PARSE_VERSION=y\n"
             b"CONFIG_ARCH_WANT_OLD_COMPAT_IPC=y\n", b""),
            (b"CONFIG_HAVE_ARCH_MMAP_RND_COMPAT_BITS=y\n"
             b"CONFIG_ARCH_MMAP_RND_COMPAT_BITS=8\n"
             b"CONFIG_HAVE_ARCH_COMPAT_MMAP_BASES=y\n", b""),
            (b"CONFIG_OLD_SIGSUSPEND3=y\n"
             b"CONFIG_COMPAT_OLD_SIGACTION=y\n"
             b"CONFIG_COMPAT_32BIT_TIME=y\n",
             b"# CONFIG_COMPAT_32BIT_TIME is not set\n"),
            (b"CONFIG_COMPAT_BINFMT_ELF=y\n", b""),
            (b"# CONFIG_XFRM_USER_COMPAT is not set\n", b""),
            (b"# CONFIG_NETFILTER_XTABLES_COMPAT is not set\n", b""),
            # Confidential SEV-SNP guest + dm-crypt/dm-integrity/dm-verity (codewire#76).
            (b"CONFIG_DYNAMIC_PHYSICAL_MASK=y\n", b""),
            (b"# CONFIG_AMD_SECURE_AVIC is not set\n", b""),
            (b"# CONFIG_INTEL_TDX_GUEST is not set\n", b""),
            (b"CONFIG_X86_MEM_ENCRYPT=y\n"
             b"CONFIG_AMD_MEM_ENCRYPT=y\n", b""),
            (b"CONFIG_EFI=y\n"
             b"CONFIG_EFI_STUB=y\n"
             b"CONFIG_EFI_HANDOVER_PROTOCOL=y\n"
             b"# CONFIG_EFI_MIXED is not set\n"
             b"# CONFIG_EFI_RUNTIME_MAP is not set\n",
             b"# CONFIG_EFI is not set\n"),
            (b"# CONFIG_ACPI_BGRT is not set\n", b""),
            (b"CONFIG_ACPI_PRMT=y\n", b""),
            (b"CONFIG_ARCH_USE_MEMREMAP_PROT=y\n", b""),
            (b"CONFIG_ARCH_HAS_CC_PLATFORM=y\n", b""),
            (b"CONFIG_BLK_DEV_INTEGRITY=y\n", b"# CONFIG_BLK_DEV_INTEGRITY is not set\n"),
            (b"CONFIG_BLOCK_HOLDER_DEPRECATED=y\n"
             b"CONFIG_BLK_MQ_STACKING=y\n\n", b""),
            (b"#\n"
             b"# EFI (Extensible Firmware Interface) Support\n"
             b"#\n"
             b"CONFIG_EFI_ESRT=y\n"
             b"CONFIG_EFI_DXE_MEM_ATTRIBUTES=y\n"
             b"CONFIG_EFI_RUNTIME_WRAPPERS=y\n"
             b"# CONFIG_EFI_BOOTLOADER_CONTROL is not set\n"
             b"# CONFIG_EFI_CAPSULE_LOADER is not set\n"
             b"# CONFIG_EFI_TEST is not set\n"
             b"# CONFIG_APPLE_PROPERTIES is not set\n"
             b"# CONFIG_RESET_ATTACK_MITIGATION is not set\n"
             b"# CONFIG_EFI_RCI2_TABLE is not set\n"
             b"# CONFIG_EFI_DISABLE_PCI_DMA is not set\n"
             b"CONFIG_EFI_EARLYCON=y\n"
             b"CONFIG_EFI_CUSTOM_SSDT_OVERLAYS=y\n"
             b"# CONFIG_EFI_DISABLE_RUNTIME is not set\n"
             b"# CONFIG_EFI_COCO_SECRET is not set\n"
             b"# CONFIG_OVMF_DEBUG_LOG is not set\n"
             b"CONFIG_UNACCEPTED_MEMORY=y\n"
             b"CONFIG_EFI_SBAT_FILE=\"\"\n"
             b"# end of EFI (Extensible Firmware Interface) Support\n\n", b""),
            (b"CONFIG_MD=y\n"
             b"# CONFIG_BLK_DEV_MD is not set\n"
             b"# CONFIG_BCACHE is not set\n"
             b"CONFIG_BLK_DEV_DM_BUILTIN=y\n"
             b"CONFIG_BLK_DEV_DM=y\n"
             b"# CONFIG_DM_DEBUG is not set\n"
             b"CONFIG_DM_BUFIO=y\n"
             b"# CONFIG_DM_DEBUG_BLOCK_MANAGER_LOCKING is not set\n"
             b"# CONFIG_DM_UNSTRIPED is not set\n"
             b"CONFIG_DM_CRYPT=y\n"
             b"# CONFIG_DM_SNAPSHOT is not set\n"
             b"# CONFIG_DM_THIN_PROVISIONING is not set\n"
             b"# CONFIG_DM_CACHE is not set\n"
             b"# CONFIG_DM_WRITECACHE is not set\n"
             b"# CONFIG_DM_EBS is not set\n"
             b"# CONFIG_DM_ERA is not set\n"
             b"# CONFIG_DM_CLONE is not set\n"
             b"# CONFIG_DM_MIRROR is not set\n"
             b"# CONFIG_DM_RAID is not set\n"
             b"# CONFIG_DM_ZERO is not set\n"
             b"# CONFIG_DM_MULTIPATH is not set\n"
             b"# CONFIG_DM_DELAY is not set\n"
             b"# CONFIG_DM_DUST is not set\n"
             b"# CONFIG_DM_INIT is not set\n"
             b"# CONFIG_DM_UEVENT is not set\n"
             b"# CONFIG_DM_FLAKEY is not set\n"
             b"CONFIG_DM_VERITY=y\n"
             b"# CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG is not set\n"
             b"# CONFIG_DM_VERITY_FEC is not set\n"
             b"# CONFIG_DM_SWITCH is not set\n"
             b"# CONFIG_DM_LOG_WRITES is not set\n"
             b"CONFIG_DM_INTEGRITY=y\n"
             b"CONFIG_DM_AUDIT=y\n"
             b"# CONFIG_DM_VDO is not set\n",
             b"# CONFIG_MD is not set\n"),
            (b"CONFIG_INFINIBAND_ADDR_TRANS_CONFIGFS=y\n", b""),
            (b"CONFIG_VIRT_DRIVERS=y\n"
             b"CONFIG_VMGENID=y\n"
             b"# CONFIG_VBOXGUEST is not set\n"
             b"# CONFIG_NITRO_ENCLAVES is not set\n"
             b"# CONFIG_EFI_SECRET is not set\n"
             b"CONFIG_SEV_GUEST=y\n"
             b"CONFIG_TSM_GUEST=y\n"
             b"CONFIG_TSM_REPORTS=y\n",
             b"# CONFIG_VIRT_DRIVERS is not set\n"),
            (b"# CONFIG_MOST is not set\n", b""),
            (b"# CONFIG_OCFS2_FS is not set\n", b""),
            (b"CONFIG_CONFIGFS_FS=y\n"
             b"CONFIG_EFIVAR_FS=y\n",
             b"# CONFIG_CONFIGFS_FS is not set\n"),
            (b"# CONFIG_DLM is not set\n", b""),
            (b"# CONFIG_IMA_SECURE_AND_OR_TRUSTED_BOOT is not set\n", b""),
            (b"CONFIG_XOR_BLOCKS=y\n"
             b"CONFIG_ASYNC_CORE=y\n"
             b"CONFIG_ASYNC_XOR=y\n", b""),
            (b"CONFIG_CRYPTO_XTS=y\n", b"# CONFIG_CRYPTO_XTS is not set\n"),
            (b"CONFIG_CRYPTO_ESSIV=y\n", b"# CONFIG_CRYPTO_ESSIV is not set\n"),
            (b"CONFIG_CRC_T10DIF=y\n"
             b"CONFIG_CRC_T10DIF_ARCH=y\n", b""),
            (b"CONFIG_CRC64=y\n"
             b"CONFIG_CRC64_ARCH=y\n", b""),
            (b"CONFIG_CRYPTO_LIB_AESGCM=y\n", b""),
            (b"CONFIG_ARCH_HAS_FORCE_DMA_UNENCRYPTED=y\n", b""),
            (b"CONFIG_DMA_COHERENT_POOL=y\n", b""),
            (b"CONFIG_UCS2_STRING=y\n", b""),
            (b"CONFIG_FONT_SUPPORT=y\n"
             b"CONFIG_FONT_8x16=y\n"
             b"CONFIG_FONT_AUTOSELECT=y\n", b""),
            (b"# CONFIG_EFI_PGT_DUMP is not set\n", b""),
            # Built-in x86_64 KVM for opt-in local `--nested-kvm` VMs.
            (b"CONFIG_GUEST_PERF_EVENTS=y\n", b""),
            (b"CONFIG_X86_FRED=y\n", b"# CONFIG_X86_FRED is not set\n"),
            (b"CONFIG_MITIGATION_VMSCAPE=y\n", b""),
            (b"CONFIG_KVM_COMMON=y\n"
             b"CONFIG_HAVE_KVM_PFNCACHE=y\n"
             b"CONFIG_HAVE_KVM_IRQCHIP=y\n"
             b"CONFIG_HAVE_KVM_IRQ_ROUTING=y\n"
             b"CONFIG_HAVE_KVM_DIRTY_RING=y\n"
             b"CONFIG_HAVE_KVM_DIRTY_RING_TSO=y\n"
             b"CONFIG_HAVE_KVM_DIRTY_RING_ACQ_REL=y\n"
             b"CONFIG_KVM_MMIO=y\n"
             b"CONFIG_KVM_ASYNC_PF=y\n"
             b"CONFIG_HAVE_KVM_MSI=y\n"
             b"CONFIG_HAVE_KVM_READONLY_MEM=y\n"
             b"CONFIG_HAVE_KVM_CPU_RELAX_INTERCEPT=y\n"
             b"CONFIG_KVM_VFIO=y\n"
             b"CONFIG_KVM_GENERIC_DIRTYLOG_READ_PROTECT=y\n"
             b"CONFIG_KVM_GENERIC_PRE_FAULT_MEMORY=y\n"
             b"CONFIG_KVM_COMPAT=y\n"
             b"CONFIG_HAVE_KVM_IRQ_BYPASS=y\n"
             b"CONFIG_HAVE_KVM_NO_POLL=y\n"
             b"CONFIG_VIRT_XFER_TO_GUEST_WORK=y\n"
             b"CONFIG_KVM_GENERIC_HARDWARE_ENABLING=y\n"
             b"CONFIG_KVM_GENERIC_MMU_NOTIFIER=y\n"
             b"CONFIG_KVM_ELIDE_TLB_FLUSH_IF_YOUNG=y\n"
             b"CONFIG_KVM_MMU_LOCKLESS_AGING=y\n"
             b"CONFIG_KVM_GUEST_MEMFD=y\n"
             b"CONFIG_VIRTUALIZATION=y\n"
             b"CONFIG_KVM_X86=y\n"
             b"CONFIG_KVM=y\n"
             b"# CONFIG_KVM_WERROR is not set\n"
             b"# CONFIG_KVM_SW_PROTECTED_VM is not set\n"
             b"CONFIG_KVM_INTEL=y\n"
             b"# CONFIG_KVM_INTEL_PROVE_VE is not set\n"
             b"# CONFIG_X86_SGX_KVM is not set\n"
             b"CONFIG_KVM_AMD=y\n"
             b"CONFIG_KVM_IOAPIC=y\n"
             b"CONFIG_KVM_SMM=y\n"
             b"CONFIG_KVM_HYPERV=y\n"
             b"# CONFIG_KVM_XEN is not set\n"
             b"# CONFIG_KVM_PROVE_MMU is not set\n"
             b"CONFIG_KVM_MAX_NR_VCPUS=1024\n",
             b"# CONFIG_VIRTUALIZATION is not set\n"),
            (b"CONFIG_X86_DISABLED_FEATURE_IBT=y\n"
             b"CONFIG_X86_DISABLED_FEATURE_SEV_SNP=y\n",
             b"CONFIG_X86_DISABLED_FEATURE_IBT=y\n"
             b"CONFIG_X86_DISABLED_FEATURE_FRED=y\n"
             b"CONFIG_X86_DISABLED_FEATURE_SEV_SNP=y\n"),
            (b"CONFIG_USER_RETURN_NOTIFIER=y\n", b""),
            (b"CONFIG_PREEMPT_NOTIFIERS=y\n", b""),
            (b"CONFIG_VHOST_TASK=y\n", b""),
        ))
    before = raw
    for change, baseline in admitted:
        require(raw.count(change) == 1, "kernel config lacks an admitted change")
        before = before.replace(change, baseline)
    require(hashlib.sha256(before).hexdigest() == pins["baseline_config_sha256"],
            "kernel config has more than the admitted changes")
    require(b"CONFIG_PROC_FS=y\n" in raw
            and b"CONFIG_CHECKPOINT_RESTORE=y\n" in raw
            and b"CONFIG_KCMP=y\n" in raw
            and b"# CONFIG_INET_DIAG_DESTROY is not set\n" in raw,
            "kernel process-listing or checkpoint prerequisites differ")
    require(b"CONFIG_ZRAM=y\n" in raw
            and b"CONFIG_ZSMALLOC=y\n" in raw
            and b"CONFIG_ZRAM_BACKEND_LZ4=y\n" in raw
            and b"CONFIG_ZRAM_BACKEND_ZSTD=y\n" in raw
            and b'CONFIG_ZRAM_DEF_COMP="lz4"\n' in raw
            and b"CONFIG_CRYPTO_LZ4=y\n" in raw
            and b"CONFIG_CRYPTO_ZSTD=y\n" in raw
            and b"# CONFIG_PSI_DEFAULT_DISABLED is not set\n" in raw,
            "kernel zram swap or PSI prerequisites differ")
    if pins["architecture"] == "x86_64":
        require(b"CONFIG_AMD_MEM_ENCRYPT=y\n" in raw
                and b"CONFIG_SEV_GUEST=y\n" in raw
                and b"CONFIG_BLK_DEV_DM=y\n" in raw
                and b"CONFIG_DM_CRYPT=y\n" in raw
                and b"CONFIG_DM_INTEGRITY=y\n" in raw
                and b"CONFIG_DM_VERITY=y\n" in raw
                and b"CONFIG_CRYPTO_XTS=y\n" in raw
                and b"# CONFIG_INTEL_TDX_GUEST is not set\n" in raw,
                "x86_64 confidential SEV-SNP or device-mapper prerequisites differ")
        require(b"CONFIG_VIRTUALIZATION=y\n" in raw
                and b"CONFIG_KVM=y\n" in raw
                and b"CONFIG_KVM_INTEL=y\n" in raw
                and b"CONFIG_KVM_AMD=y\n" in raw
                and b"# CONFIG_KVM_XEN is not set\n" in raw
                and b"# CONFIG_X86_SGX_KVM is not set\n" in raw,
                "x86_64 nested KVM prerequisites differ")
    # pahole only reports its version to Kconfig: no BTF is generated.
    pahole = pins["pahole_version"]
    detected = 0 if pahole is None else int(pahole.removeprefix("v").replace(".", ""))
    require(b"CONFIG_DEBUG_INFO_NONE=y\n" in raw
            and raw.count(b"CONFIG_PAHOLE_VERSION=%d\n" % detected) == 1,
            "kernel config pahole detection differs from its pinned tool")
    return before


def check_image(raw, pins):
    release = pins["release"].encode()
    if pins["architecture"] == "x86_64":
        require(release in raw[:65536], "kernel header does not contain its release")
    else:
        # arm64 Image: header magic at 0x38; the uncompressed banner names the release.
        require(raw[0x38:0x3c] == b"ARM\x64" and b"Linux version " + release + b" " in raw,
                "arm64 kernel image header or release banner differs")


def arm_custody():
    require(sys.platform == "linux" and hasattr(os, "pidfd_open")
            and hasattr(signal, "pidfd_send_signal"), "Linux pidfd custody is required")
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(36, 1, 0, 0, 0) == 0, "cannot enable build-family subreaper")
    active = ctypes.c_int()
    require(libc.prctl(37, ctypes.byref(active), 0, 0, 0) == 0 and active.value == 1,
            "build-family subreaper was not enabled")
    # children() scans /proc, so /proc must be this PID namespace's.
    require(os.readlink("/proc/self") == str(os.getpid()), "/proc does not show this process")
    try:
        os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT | WALL)
    except ChildProcessError:
        return
    raise ValueError("the kernel producer must begin without existing children")


def children():
    """Every process whose parent is this one. Scanning /proc works on every
    Linux kernel; the per-task children file needs CONFIG_PROC_CHILDREN,
    which a Kata guest kernel lacks."""
    me = os.getpid()
    result = set()
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        try:
            stat = Path(f"/proc/{entry.name}/stat").read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if int(stat.rsplit(") ", 1)[1].split()[1]) == me:
            result.add(int(entry.name))
    return result


def child_stat(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    require(int(fields[1]) == os.getpid(), "build process is not an owned child")
    return fields[19]


def bind_child(pid):
    birth = child_stat(pid)
    descriptor = os.pidfd_open(pid)
    try:
        require(child_stat(pid) == birth, "build process birth changed")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def send(descriptor, sig):
    try:
        signal.pidfd_send_signal(descriptor, sig)
    except ProcessLookupError:
        pass


def abort_family(process, adopted, bound=30):
    """Error cleanup preserves the leader until the last group signal."""
    if process.returncode is None:
        # Only this owner reaps the leader. Confirm it is still a child before
        # using its reserved process-group identity, including bind failures.
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + bound
    while True:
        require(time.monotonic() < deadline, "build-family error cleanup remains unknown")
        for pid in children():
            if pid not in adopted:
                adopted[pid] = bind_child(pid)
            send(adopted[pid], signal.SIGKILL)
        try:
            pid, status = os.waitpid(-1, os.WNOHANG | WALL)
        except ChildProcessError:
            return
        if pid:
            if pid == process.pid:
                process.returncode = os.waitstatus_to_exitcode(status)
            if pid in adopted:
                os.close(adopted.pop(pid))
        else:
            time.sleep(0.05)


def run_owned(command, cwd, environment, log, deadline, grace=3, cleanup_bound=30, on_deadline=None):
    """Reserve the leader through group cleanup; join adopted children to ECHILD.

    on_deadline(session) runs once when the deadline passes, before any signal,
    so a caller can record what the still-live family was doing."""
    began = time.monotonic()
    adopted = {}
    timed_out = interrupted = unexpected_family = False
    with Path(log).open("xb") as output:
        process = subprocess.Popen(command, cwd=cwd, env=environment,
                                   stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        leader = None
        try:
            leader = bind_child(process.pid)
            # WNOWAIT holds the group leader's PID until all numeric group signals
            # are finished. The producer alone owns the final reap.
            while not os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                if STOP is not None or time.monotonic() >= deadline:
                    interrupted = STOP is not None
                    timed_out = not interrupted
                    if timed_out and on_deadline is not None:
                        # Only a record: whatever it raises, the family is
                        # still stopped below.
                        try:
                            on_deadline(process.pid)
                        except Exception as error:
                            print(f"run_owned: deadline snapshot failed: {type(error).__name__}", file=sys.stderr)
                    break
                time.sleep(0.05)
            cleanup_started = time.monotonic()
            killed = False
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            while True:
                require(time.monotonic() - cleanup_started < cleanup_bound,
                        "build-family cleanup is unknown; retained artifacts are not accepted")
                for pid in children() - {process.pid}:
                    if pid not in adopted:
                        adopted[pid] = bind_child(pid)
                        unexpected_family = unexpected_family or not (timed_out or interrupted)
                        send(adopted[pid], signal.SIGKILL if killed else signal.SIGTERM)
                for pid, descriptor in list(adopted.items()):
                    waited, _ = os.waitpid(pid, os.WNOHANG | WALL)
                    if waited:
                        os.close(descriptor)
                        del adopted[pid]
                terminal = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if not killed and (time.monotonic() - cleanup_started >= grace or (terminal and not adopted)):
                    # The unreaped leader still reserves the group identity.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    killed = True
                    for descriptor in adopted.values():
                        send(descriptor, signal.SIGKILL)
                if killed and terminal and not adopted and children() == {process.pid}:
                    break
                time.sleep(0.05)
            exit_code = process.wait()
            # No more numeric group signals after the final reap. A detached
            # orphan still in flight prevents ECHILD and therefore publication.
            try:
                os.waitpid(-1, os.WNOHANG | WALL)
            except ChildProcessError:
                pass
            else:
                raise ValueError("build-family completion did not prove ECHILD")
        finally:
            abort_family(process, adopted, cleanup_bound)
            if leader is not None:
                os.close(leader)
            for descriptor in adopted.values():
                os.close(descriptor)
    result = {"command": command, "exit": exit_code, "elapsed_seconds": round(time.monotonic() - began, 3),
              "log": str(log), "log_sha256": digest(log, 256 * 1024 * 1024, allow_empty=True), "timed_out": timed_out,
              "interrupted": interrupted, "unexpected_family": unexpected_family, "cleanup_unknown": False}
    try:
        require(exit_code == 0 and not (timed_out or interrupted or unexpected_family),
                "kernel command failed after owned-family cleanup: " + json.dumps(result))
    except ValueError as error:
        # A caller's refusal reads the exit status from here, never the message.
        error.owned_result = result
        raise
    return result


def on_signal(sig, _frame):
    global STOP
    STOP = sig


def build(args):
    shape = ARCHITECTURES[args.arch]
    pins = architecture_pins(json.loads(regular(INPUTS / "provenance.json")), args.arch)
    config_path = INPUTS / shape["config"]
    config = regular(config_path)
    configuration(config, pins)
    patch = regular(INPUTS / "dax.patch")
    require(hashlib.sha256(patch).hexdigest() == pins["patch_sha256"], "kernel compatibility patch changed")
    source = args.source
    require(source.is_absolute() and source.resolve(strict=True) == source and source.is_dir(),
            "kernel source must be an existing canonical directory")
    bc = args.bc
    require(bc.is_absolute() and bc.resolve(strict=True) == bc, "bc must be canonical")
    bc_raw = regular(bc, 2 * 1024 * 1024)
    require(hashlib.sha256(bc_raw).hexdigest() == pins["bc_sha256"], "bc differs from its pin")
    target = args.output
    admit_output(target)
    environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    def query(command):
        return subprocess.check_output(command, cwd=source, env=environment, text=True, timeout=15).strip()
    def system_tool(name):
        found = shutil.which(name, path="/usr/bin:/bin")
        require(found, "kernel build tool is missing: " + name)
        return Path(found).resolve(strict=True)
    require(query(["git", "rev-parse", pins["source_commit"] + "^{tree}"]) == pins["source_tree"],
            "kernel source commit/tree does not match")
    prefix = shape["prefix"]
    require(query([prefix + "gcc", "--version"]).splitlines()[0] == pins["gcc_version"], "kernel GCC differs")
    require(query([prefix + "ld", "--version"]).splitlines()[0] == pins["ld_version"], "kernel linker differs")
    names = [*HOST_TOOLS, *(prefix + name for name in TARGET_TOOLS if prefix)]
    if pins["pahole_version"] is None:
        # The qualified x86_64 config predates the host's optional pahole
        # installation. Keep its detected version 0; BTF is disabled.
        pahole_setting = "PAHOLE="
        pahole_note = "PAHOLE=: preserve baseline CONFIG_PAHOLE_VERSION=0"
    else:
        # The qualified arm64 config detected pahole; BTF is still disabled,
        # so pahole only reports the version that Kconfig records.
        pahole = system_tool("pahole")
        require(query([str(pahole), "--version"]) == pins["pahole_version"], "kernel pahole differs")
        names.append("pahole")
        pahole_setting = "PAHOLE=" + str(pahole)
        pahole_note = pahole_setting + " " + pins["pahole_version"] + ": preserve baseline CONFIG_PAHOLE_VERSION; BTF disabled"
    admitted = {"architecture": args.arch, "source_commit": pins["source_commit"], "source_tree": pins["source_tree"],
                "config_sha256": digest(config_path), "patch_sha256": digest(INPUTS / "dax.patch"),
                "release": pins["release"], "bc_sha256": pins["bc_sha256"]}
    input_paths = [Path(__file__).resolve(), config_path, INPUTS / "dax.patch", INPUTS / "provenance.json"]
    producer_inputs = {str(p.relative_to(INPUTS.parent)): digest(p) for p in input_paths}
    tool_identities = {}
    for name in names:
        executable = system_tool(name)
        metadata = executable.stat()
        require(metadata.st_uid == 0 and stat.S_ISREG(metadata.st_mode) and not metadata.st_mode & 0o022,
                "kernel build tool is not a trusted system executable")
        tool_identities[name] = {"path": str(executable), "sha256": tool_digest(executable), "size": metadata.st_size}
    if args.admit_only:
        return {"status": "admitted", "proof": "kernel-build-inputs-only", **admitted}
    arm_custody()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, on_signal)
    private_directory(target)
    home = target / "home"; private_directory(home)
    scratch = target / "tmp"; private_directory(scratch)
    environment.update({"HOME": str(home), "TMPDIR": str(scratch)})
    deadline = time.monotonic() + args.timeout
    commands = []
    def run(argv, name, cwd=source):
        require(STOP is None and time.monotonic() < deadline, "kernel build cancelled or expired")
        result = run_owned(argv, cwd, environment, target / (name + ".log"), deadline)
        commands.append(result)
        print("[linux-vmm-kernel] " + name + " completed", flush=True)
    archive = target / "source.tar"
    run(["git", "archive", "--format=tar", "--output=" + str(archive), pins["source_commit"]], "archive")
    tree = target / "source"; private_directory(tree)
    with tarfile.open(archive) as tar:
        tar.extractall(tree, filter="data")
    # Kata applies this fs/dax.c fix to every 6.18 guest kernel. The upstream
    # report is an arm64 boot panic; both qualified codewire1 builds carried it.
    run(["patch", "--fuzz=0", "-p1", "--input=" + str(INPUTS / "dax.patch")], "patch", tree)
    require(digest(tree / "fs/dax.c") == pins["patched_dax_sha256"], "patched kernel source differs")
    (tree / ".config").write_bytes(config)
    tools = target / "tools"; private_directory(tools)
    with (tools / "bc").open("xb") as output:
        output.write(bc_raw)
    (tools / "bc").chmod(0o500)
    require(digest(tools / "bc", 2 * 1024 * 1024) == pins["bc_sha256"], "staged bc differs")
    environment.update({"PATH": str(tools) + ":/usr/bin:/bin", "KBUILD_BUILD_USER": "codewire",
                        "KBUILD_BUILD_HOST": "codewire", "KBUILD_BUILD_VERSION": "1",
                        "KBUILD_BUILD_TIMESTAMP": pins["build_timestamp"]})
    make = ["make", *shape["make"], "LOCALVERSION=-codewire8", pahole_setting]
    run([*make, "olddefconfig"], "configure", tree)
    require(regular(tree / ".config") == config, "processed kernel config drifted")
    run([*make, "-j" + str(args.jobs), shape["target"]], "compile", tree)
    require(regular(tree / ".config") == config, "compiled kernel config drifted")
    require(regular(tree / "include/config/kernel.release").decode().strip() == pins["release"], "kernel release differs")
    raw = regular(tree / shape["image"], 64 * 1024 * 1024)
    check_image(raw, pins)
    require(STOP is None and time.monotonic() < deadline, "kernel publication cancelled or expired")
    published = target / (shape["published"] + pins["release"])
    with published.open("xb") as output:
        output.write(raw)
    published.chmod(0o400)
    result = {"schema": "codewire.linux-vmm-kernel-build/v1", "status": "passed", "proof": "kernel-source-build",
              **admitted, "source_archive_sha256": digest(archive, 2 * 1024 * 1024 * 1024), "source_archive_size": archive.stat().st_size,
              "producer_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=INPUTS, text=True).strip(),
              "producer_inputs": producer_inputs, "tools": tool_identities,
              "build_settings": {"origin": "reconstructed-recorded-metadata", "baseline_reproduction": False,
                                 "user": "codewire", "host": "codewire", "version": 1, "timestamp": pins["build_timestamp"],
                                 "make": make[1:], "gcc": pins["gcc_version"], "ld": pins["ld_version"], "jobs": args.jobs,
                                 "pahole": pahole_note},
              "kernel": {"path": str(published), "sha256": digest(published, 64 * 1024 * 1024), "size": len(raw), "architecture": args.arch},
              "commands": commands, "cleanup_unknown": False, "observed_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    require(producer_inputs == {str(p.relative_to(INPUTS.parent)): digest(p) for p in input_paths},
            "kernel producer inputs changed during the build")
    for identity in tool_identities.values():
        require(tool_digest(identity["path"]) == identity["sha256"], "kernel build tool changed")
    require(STOP is None and time.monotonic() < deadline, "kernel receipt cancelled or expired")
    result["source_unchanged"] = True
    with (target / "build.json").open("x") as output:
        json.dump(result, output, indent=2); output.write("\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=sorted(ARCHITECTURES), default="x86_64",
                        help="guest architecture: x86_64 bzImage or arm64 Image (cross-compiled)")
    parser.add_argument("--source", type=Path, required=True, help="existing pinned upstream Linux Git repository")
    parser.add_argument("--bc", type=Path, required=True, help="pinned static BusyBox executable, invoked as bc")
    parser.add_argument("--output", type=Path, required=True, help="fresh private build directory; never an installed kernel path")
    parser.add_argument("--jobs", type=int, choices=range(1, 9), default=4)
    parser.add_argument("--timeout", type=int, choices=range(1, 3601), default=3300)
    parser.add_argument("--admit-only", action="store_true", help="read-only admission; no build or output creation")
    args = parser.parse_args()
    try:
        print(json.dumps(build(args)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("linux VMM kernel: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
