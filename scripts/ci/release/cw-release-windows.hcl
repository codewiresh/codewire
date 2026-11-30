# The Windows x86_64 cw.exe release build on the trusted BuildKit builder
# (#6797). build-cw-windows.sh runs this from the workflow checkout's root with
# the variables below and exports with --output type=local.

variable "CW_RELEASE_CONTEXT" {
  # A credential-free clone of exactly the selected source commit.
  default = ""
}

variable "CW_RELEASE_DOCKERFILE" {
  # Absolute, so its per-Dockerfile ignore applies to the context above.
  default = ""
}

variable "CW_RELEASE_SCRIPTS" {
  # The workflow ref's scripts/ tree.
  default = ""
}

variable "CW_RELEASE_VERSION" {
  default = ""
}

variable "CW_RELEASE_SOURCE_SHA" {
  default = ""
}

variable "CW_RELEASE_TARGET_CACHE" {
  default = "warm"
}

variable "CODEWIRE_CARGO_BUILD_JOBS" {
  default = ""
}

variable "CW_RELEASE_CARGO_BUILD_JOBS" {
  # Bounded like build-cw-linux.sh so parallel cw compiles fit the builder.
  default = ""
}

variable "ZIG_VERSION" {
  default = ""
}

variable "ZIG_X86_64_LINUX_SHA256" {
  default = ""
}

variable "CARGO_ZIGBUILD_VERSION" {
  default = ""
}

target "cw-release-rust-base" {
  context    = "."
  dockerfile = "deployments/docker/rust-base.Dockerfile"
  platforms  = ["linux/amd64"]
}

target "_cw-release-windows" {
  context    = CW_RELEASE_CONTEXT
  dockerfile = CW_RELEASE_DOCKERFILE
  # The builder is linux/amd64 only and the release cross-compiles; nothing
  # here runs under emulation.
  platforms = ["linux/amd64"]
  contexts = {
    codewire-rust-base = "target:cw-release-rust-base"
    workflow-scripts   = CW_RELEASE_SCRIPTS
  }
  args = {
    ZIG_VERSION             = ZIG_VERSION
    ZIG_X86_64_LINUX_SHA256 = ZIG_X86_64_LINUX_SHA256
    CARGO_ZIGBUILD_VERSION  = CARGO_ZIGBUILD_VERSION
    TOOLS_CARGO_BUILD_JOBS  = CODEWIRE_CARGO_BUILD_JOBS
    CW_RELEASE_VERSION      = CW_RELEASE_VERSION
    CW_RELEASE_SOURCE_SHA   = CW_RELEASE_SOURCE_SHA
    CW_RELEASE_TARGET_CACHE = CW_RELEASE_TARGET_CACHE
    CARGO_BUILD_JOBS        = CW_RELEASE_CARGO_BUILD_JOBS
  }
  # The export is the executable and its two records only.
  attest = ["type=provenance,disabled=true", "type=sbom,disabled=true"]
}

target "cw-release-x86_64-pc-windows-gnu" {
  inherits = ["_cw-release-windows"]
  target   = "cw-x86_64-pc-windows-gnu"
}

group "cw-release-windows" {
  targets = ["cw-release-x86_64-pc-windows-gnu"]
}
