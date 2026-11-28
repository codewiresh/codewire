#!/usr/bin/env node
// Cloud-Hypervisor-CLI-compatible Wasm Linux runner (`unkernel`) for KVM-less local VMs.
//
// Accepts the subset of CLI flags produced by `CloudHypervisorConfig::command()`
// that the Wasm runner implements, boots `unkernel.wasm` with the supplied
// initramfs and raw ext4 disk images, appends
// `codewire.kwblk_serials=wda:SERIAL,...` so `codewire-vmm-guest-probe`
// discovers each `kwblk` device by serial, serves the supported Cloud
// Hypervisor HTTP/1.1 management endpoints on `--api-socket`, and bridges
// binary-safe `AF_VSOCK` (`vm.vsock`) streams to the `--vsock` hybrid-vsock
// Unix domain socket.
//
// Confinement note: this runner does not implement in-process Landlock or
// seccomp and refuses `--landlock`, `--landlock-rules`, and `--seccomp` rather
// than ignoring them or spoofing a Landlock negative probe.

import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import path from "node:path";
import { pathToFileURL } from "node:url";

const HOST_PORTS = [5100, 5101, 5102, 5103, 5104];
const MAX_VSOCK_HEADER_BYTES = 128;
const MAX_API_REQUEST_BYTES = 16 * 1024;
const SERIAL_PATTERN = /^[\x21-\x2b\x2d-\x39\x3b-\x7e]{1,64}$/;

function parseKvList(spec) {
  const map = new Map();
  for (const part of spec.split(",")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    map.set(part.slice(0, eq), part.slice(eq + 1));
  }
  return map;
}

function kwblkName(index) {
  let n = index;
  let suffix = "";
  do {
    suffix = String.fromCharCode(97 + (n % 26)) + suffix;
    n = Math.floor(n / 26) - 1;
  } while (n >= 0);
  return `wd${suffix}`;
}

export function parseChArgs(argv) {
  const cfg = {
    apiSocket: null,
    kernel: null,
    initramfs: null,
    cmdline: "console=hvc0 rdinit=/init panic=-1",
    cpus: 1,
    memoryMiB: 512,
    disks: [],
    vsockSocket: null,
    vsockCid: 3,
    serialMode: "null",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`missing argument for ${arg}`);
      }
      i += 1;
      return argv[i];
    };
    switch (arg) {
      case "--api-socket": {
        const kv = parseKvList(next());
        cfg.apiSocket = kv.get("path") ?? null;
        break;
      }
      case "--kernel":
        cfg.kernel = next();
        break;
      case "--initramfs":
        cfg.initramfs = next();
        break;
      case "--cmdline":
        cfg.cmdline = next();
        break;
      case "--cpus": {
        const kv = parseKvList(next());
        cfg.cpus = Number(kv.get("boot") ?? "1") || 1;
        break;
      }
      case "--memory": {
        const kv = parseKvList(next());
        const size = kv.get("size") ?? "512M";
        const m = /^(\d+)M$/i.exec(size);
        cfg.memoryMiB = m ? Number(m[1]) : 512;
        break;
      }
      case "--disk": {
        while (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
          const kv = parseKvList(next());
          const diskPath = kv.get("path");
          const serial = kv.get("serial");
          const readOnly = kv.get("readonly") === "on";
          if (!diskPath || !serial) {
            throw new Error("each --disk requires path= and serial=");
          }
          if (!SERIAL_PATTERN.test(serial)) {
            throw new Error(
              `invalid disk serial ${JSON.stringify(serial)}: expected 1..64 ASCII-graphic bytes without ',' or ':'`,
            );
          }
          cfg.disks.push({ path: diskPath, serial, readOnly });
        }
        break;
      }
      case "--vsock": {
        const kv = parseKvList(next());
        cfg.vsockCid = Number(kv.get("cid") ?? "3") || 3;
        cfg.vsockSocket = kv.get("socket") ?? null;
        break;
      }
      case "--serial":
        cfg.serialMode = next();
        break;
      case "--console":
      case "--rng":
        next();
        break;
      case "--landlock":
      case "--landlock-rules":
      case "--seccomp":
        throw new Error(
          `codewire-wasm-runner does not implement in-process ${arg}; apply confinement in the parent supervisor before exec`,
        );
      default:
        throw new Error(`unsupported argument: ${arg}`);
    }
  }
  if (!cfg.apiSocket || !cfg.vsockSocket) {
    throw new Error("--api-socket and --vsock are required");
  }
  return cfg;
}

function writeHttpResponse(socket, status, statusText, bodyObj) {
  const body =
    bodyObj === null
      ? Buffer.alloc(0)
      : Buffer.from(
          typeof bodyObj === "string" ? bodyObj : JSON.stringify(bodyObj),
          "utf8",
        );
  const header =
    `HTTP/1.1 ${status} ${statusText}\r\n` +
    `Content-Type: application/json\r\n` +
    `Content-Length: ${body.length}\r\n` +
    `Connection: close\r\n\r\n`;
  socket.end(Buffer.concat([Buffer.from(header, "utf8"), body]));
}

function resolveUnkernelModule() {
  const requireFromRunner = createRequire(import.meta.url);
  return pathToFileURL(requireFromRunner.resolve("unkernel/node")).href;
}

async function main() {
  const cfg = parseChArgs(process.argv.slice(2));
  const { createKernel, openDisk } = await import(resolveUnkernelModule());

  try {
    fs.unlinkSync(cfg.apiSocket);
  } catch {}
  try {
    fs.unlinkSync(cfg.vsockSocket);
  } catch {}

  const serialPairs = cfg.disks.map(
    (d, idx) => `${kwblkName(idx)}:${d.serial}`,
  );
  const cmdline =
    serialPairs.length > 0
      ? `${cfg.cmdline} codewire.kwblk_serials=${serialPairs.join(",")}`
      : cfg.cmdline;

  const openedDisks = [];
  for (const d of cfg.disks) {
    openedDisks.push(await openDisk(d.path, { readOnly: d.readOnly }));
  }

  let vmState = "Running";
  const memoryBytes = cfg.memoryMiB * 1024 * 1024;
  const initrd =
    cfg.initramfs && fs.existsSync(cfg.initramfs)
      ? fs.readFileSync(cfg.initramfs)
      : undefined;

  let vm = null;

  // 2. Serve host -> guest hybrid-vsock (`CONNECT <port>\n` -> `OK <port>\n`)
  // Buffers raw bytes so pipelined binary payloads (gRPC/SSH/protobuf) are never UTF-8 transcoded.
  const vsockServer = net.createServer((client) => {
    let headerBuf = Buffer.alloc(0);
    client.on("error", () => client.destroy());
    const onData = async (chunk) => {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      const nl = headerBuf.indexOf(0x0a);
      if (nl === -1) {
        if (headerBuf.length > MAX_VSOCK_HEADER_BYTES) {
          client.destroy();
        }
        return;
      }
      client.off("data", onData);
      if (nl > MAX_VSOCK_HEADER_BYTES) {
        client.destroy();
        return;
      }
      const line = headerBuf
        .subarray(0, nl)
        .toString("ascii")
        .replace(/\r$/, "");
      const rest = headerBuf.subarray(nl + 1);
      headerBuf = Buffer.alloc(0);
      const m = /^CONNECT (\d+)$/.exec(line);
      if (!m || !vm) {
        client.destroy();
        return;
      }
      const port = Number(m[1]);
      try {
        const vconn = await vm.vsock.connect(port, { timeout: 2000 });
        client.write(`OK ${port}\n`);
        const writer = vconn.writable.getWriter();
        if (rest.length > 0) {
          await writer.write(
            new Uint8Array(rest.buffer, rest.byteOffset, rest.byteLength),
          );
        }
        client.on("data", (data) => {
          writer
            .write(
              new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
            )
            .catch(() => {});
        });
        client.on("end", () => {
          writer.close().catch(() => {});
        });
        const reader = vconn.readable.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            client.end();
            break;
          }
          client.write(value);
        }
      } catch {
        client.destroy();
      }
    };
    client.on("data", onData);
  });

  // 3. Serve Cloud Hypervisor HTTP/1.1 management socket (`ChApiClient`)
  const apiServer = net.createServer((client) => {
    let raw = Buffer.alloc(0);
    let handled = false;
    client.on("error", () => client.destroy());
    client.on("data", async (chunk) => {
      if (handled) return;
      if (raw.length + chunk.length > MAX_API_REQUEST_BYTES) {
        handled = true;
        writeHttpResponse(client, 413, "Payload Too Large", [
          "request exceeds 16 KiB limit",
        ]);
        return;
      }
      raw = Buffer.concat([raw, chunk]);
      const headerEnd = raw.indexOf("\r\n\r\n");
      if (headerEnd === -1) return;
      const headerText = raw.subarray(0, headerEnd).toString("ascii");
      const lines = headerText.split("\r\n");
      const [method, urlPath] = (lines[0] ?? "").split(" ");
      let contentLength = 0;
      for (const line of lines.slice(1)) {
        const [k, v] = line.split(":");
        if (k && k.trim().toLowerCase() === "content-length") {
          const parsed = Number(v.trim());
          if (!Number.isInteger(parsed) || parsed < 0 || parsed > MAX_API_REQUEST_BYTES) {
            handled = true;
            writeHttpResponse(client, 400, "Bad Request", ["invalid content-length"]);
            return;
          }
          contentLength = parsed;
        }
      }
      if (raw.length < headerEnd + 4 + contentLength) return;
      handled = true;

      if (method === "GET" && urlPath === "/api/v1/vmm.ping") {
        writeHttpResponse(client, 200, "OK", { version: "unkernel-wasm" });
      } else if (method === "GET" && urlPath === "/api/v1/vm.info") {
        writeHttpResponse(client, 200, "OK", {
          state: vmState,
          memory_actual_size: memoryBytes,
        });
      } else if (
        method === "PUT" &&
        (urlPath === "/api/v1/vm.add-disk" ||
          urlPath === "/api/v1/vm.pause" ||
          urlPath === "/api/v1/vm.resume" ||
          urlPath === "/api/v1/vm.snapshot")
      ) {
        writeHttpResponse(client, 501, "Not Implemented", [
          `${urlPath} is not implemented in codewire-wasm-runner`,
        ]);
      } else if (
        method === "PUT" &&
        (urlPath === "/api/v1/vm.shutdown" || urlPath === "/api/v1/vmm.shutdown")
      ) {
        vmState = "Shutdown";
        writeHttpResponse(client, 204, "No Content", null);
        if (urlPath === "/api/v1/vmm.shutdown") {
          setTimeout(() => {
            if (vm) vm.stop();
            process.exit(0);
          }, 20);
        }
      } else {
        writeHttpResponse(client, 404, "Not Found", ["not found"]);
      }
    });
  });

  // Restrict socket creation mode before bind/listen so there is no world-readable window.
  process.umask(0o077);
  await new Promise((r) => vsockServer.listen(cfg.vsockSocket, r));
  await new Promise((r) => apiServer.listen(cfg.apiSocket, r));
  fs.chmodSync(cfg.vsockSocket, 0o600);
  fs.chmodSync(cfg.apiSocket, 0o600);

  vm = await createKernel({
    memoryMiB: Math.min(cfg.memoryMiB, 3584),
    initrd,
    cmdline,
    disks: openedDisks,
    onOutput:
      cfg.serialMode === "null"
        ? undefined
        : (bytes) => process.stdout.write(bytes),
  });

  // 1. Forward guest -> host vsock connections to <vsockSocket>_<port>
  for (const port of HOST_PORTS) {
    vm.vsock.listen(port, async (vconn) => {
      const targetPath = `${cfg.vsockSocket}_${port}`;
      const sock = net.createConnection(targetPath);
      const reader = vconn.readable.getReader();
      const writer = vconn.writable.getWriter();
      sock.on("error", () => vconn.reset());
      sock.on("data", (chunk) => {
        writer
          .write(
            new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength),
          )
          .catch(() => {});
      });
      sock.on("end", () => {
        writer.close().catch(() => {});
      });
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            sock.end();
            break;
          }
          sock.write(value);
        }
      } catch {
        sock.destroy();
      }
    });
  }

  vm.exited.then(() => {
    vsockServer.close();
    apiServer.close();
    process.exit(0);
  });
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
