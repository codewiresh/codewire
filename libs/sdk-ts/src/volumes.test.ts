import assert from "node:assert/strict";
import test from "node:test";
import { create } from "@bufbuild/protobuf";
import {
  CreateVolumeResponseSchema,
  GetVolumeResponseSchema,
  ListVolumesResponseSchema,
  VolumeSchema,
  VolumeState,
} from "@codewire/proto-ts/gen/codewire/v1/volume_pb";
import { toProtoCreateEnvironmentRequest } from "./convert.js";
import type { VolumeClient } from "./transport.js";
import { Volumes } from "./volumes.js";

test("Volumes client CRUD and sizeBytes rounding", async () => {
  const calls: unknown[] = [];
  const client = {
    createVolume: async (req: unknown) => {
      calls.push(req);
      return create(CreateVolumeResponseSchema, {
        volume: create(VolumeSchema, {
          id: "vol-1",
          orgId: "org-1",
          name: "bench-vol",
          sizeGib: 2,
          sizeBytes: 2n * 1073741824n,
          region: "eu",
          isolationTier: "standard",
          state: VolumeState.AVAILABLE,
        }),
      });
    },
    getVolume: async () =>
      create(GetVolumeResponseSchema, {
        volume: create(VolumeSchema, {
          id: "vol-1",
          orgId: "org-1",
          name: "bench-vol",
          sizeGib: 2,
          sizeBytes: 2n * 1073741824n,
          region: "eu",
          isolationTier: "standard",
          state: VolumeState.ATTACHED,
          attachedEnvironmentId: "env-1",
        }),
      }),
    listVolumes: async () =>
      create(ListVolumesResponseSchema, {
        volumes: [
          create(VolumeSchema, {
            id: "vol-1",
            orgId: "org-1",
            name: "bench-vol",
            sizeGib: 2,
            sizeBytes: 2n * 1073741824n,
            region: "eu",
            isolationTier: "standard",
            state: VolumeState.AVAILABLE,
          }),
        ],
      }),
    deleteVolume: async (req: unknown) => {
      calls.push(req);
      return {};
    },
  } as unknown as VolumeClient;

  const volumes = new Volumes(client, "org-1");
  const created = await volumes.create({
    name: "bench-vol",
    sizeBytes: 1_500_000_000,
  });
  assert.deepEqual(calls[0], {
    orgId: "org-1",
    name: "bench-vol",
    sizeGib: 2,
  });
  assert.equal(created.id, "vol-1");
  assert.equal(created.state, "available");
  assert.equal(created.sizeGib, 2);

  const fetched = await volumes.get("bench-vol");
  assert.equal(fetched.state, "attached");
  assert.equal(fetched.attachedEnvironmentId, "env-1");

  const listed = await volumes.list({ limit: 10 });
  assert.equal(listed.length, 1);

  await volumes.delete("vol-1");
  assert.deepEqual(calls[1], { orgId: "org-1", volumeId: "vol-1" });
});

test("toProtoCreateEnvironmentRequest encodes persistent volume mounts", () => {
  const req = toProtoCreateEnvironmentRequest("org-1", {
    project_spec: {
      schema_version: 1,
      image: "ubuntu:24.04",
      working_directory: "/workspace",
    },
    volumes: [
      { volume_id: "vol-1", mount_path: "/mnt/bench-volume", read_only: false },
      { volume_id: "vol-2", mount_path: "/mnt/ro", read_only: true },
    ],
  });
  assert.deepEqual(req.volumes, [
    { volumeId: "vol-1", mountPath: "/mnt/bench-volume", readOnly: false },
    { volumeId: "vol-2", mountPath: "/mnt/ro", readOnly: true },
  ]);
});
