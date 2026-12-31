#!/usr/bin/env python3
"""Unit tests for scripts/checks/repo_policy/metal_worker_split_pod.py (#8109)."""

from __future__ import annotations

import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "checks"))

from repo_policy import metal_worker_split_pod as guard  # noqa: E402

HG_PATH = "crates/codewire-metal-worker/src/hosted_guest.rs"
HG_SUB_PATH = "crates/codewire-metal-worker/src/hosted_guest_warm_pool.rs"
HG_TEST_PATH = "crates/codewire-metal-worker/src/hosted_guest_counters_tests.rs"
MANAGER_PATH = "crates/codewire-metal-worker/src/manager.rs"


class ProcProbeGuardTests(unittest.TestCase):
    def test_rejects_pid_format_probes(self) -> None:
        for snippet in (
            'fn f(pid: u32) { let _ = fs::read_to_string(format!("/proc/{pid}/status")); }',
            'fn f(pid: u32) { let _ = fs::metadata(format!("/proc/{}/stat", pid)); }',
            'fn f(pid: u32) { let _ = format!("/proc/{}", pid); }',
            'fn f() { let _ = Path::new("/proc").join("42"); }',
            'fn f() { let _ = fs::read_dir("/proc"); }',
            'fn f() { let _ = fs::metadata("/proc/1234/comm"); }',
            'fn f() { let _ = r#"/proc/1234/maps"#; }',
            'fn f() { let _ = c"/proc/1234/ns/net"; }',
        ):
            errs = guard.check_hosted_guest_proc_probes(HG_PATH, snippet)
            self.assertEqual(len(errs), 1, f"expected 1 error for {snippet!r}, got {errs}")

    def test_rejects_proc_self_dotdot_escape(self) -> None:
        src = 'fn f() { let _ = fs::read_to_string("/proc/self/../1234/status"); }'
        errs = guard.check_hosted_guest_proc_probes(HG_PATH, src)
        self.assertEqual(len(errs), 1, errs)

    def test_allowlist_comment_cannot_exempt_pid_probe(self) -> None:
        src = """
fn probe(pid: u32) {
    // split-pod-proc-allow: trying to exempt a PID probe
    let _ = fs::metadata(format!("/proc/{pid}/exe"));
}
"""
        errs = guard.check_hosted_guest_proc_probes(HG_SUB_PATH, src)
        self.assertEqual(len(errs), 1, errs)

    def test_allows_proc_self_and_proc_net_route(self) -> None:
        src = """
fn verify() {
    let _ = fs::metadata("/proc/self/pagemap");
    let _ = fs::read_to_string("/proc/self");
    // split-pod-proc-allow: host default route lookup
    let _ = fs::read_to_string("/proc/net/route");
}
"""
        self.assertEqual(guard.check_hosted_guest_proc_probes(HG_PATH, src), [])

    def test_ignores_comments_prose_strings_and_tests(self) -> None:
        src = """
/// Never probe `/proc/<pid>/environ` from the worker Pod.
/* Nested /* /proc/123/stat */ comment with "/proc/456/comm" */
fn ok() {
    // /proc/{pid}/status
    let msg = "holder-backed supervisor skips local /proc PID check";
    let _ = msg;
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_probe_string() {
        let _ = "/proc/1234/status";
    }
}
"""
        self.assertEqual(guard.check_hosted_guest_proc_probes(HG_PATH, src), [])
        self.assertEqual(
            guard.check_hosted_guest_proc_probes(HG_TEST_PATH, 'fn t() { let _ = "/proc/1/stat"; }'),
            [],
        )


class PrepareEngineRootDirGuardTests(unittest.TestCase):
    def test_rejects_create_dir_all_on_engine_root(self) -> None:
        src = """
impl HostedGuestVmm {
    fn prepare_engine_root_dir(&self, engine_root: &Path, uid: u32, gid: u32) -> Result<(), WorkerError> {
        if let Some(parent) = engine_root.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(engine_root)?;
        Ok(())
    }
}
"""
        errs, found = guard.check_prepare_engine_root_dir(HG_PATH, src)
        self.assertTrue(found)
        self.assertTrue(any("create_dir_all(engine_root)" in e for e in errs), errs)

    def test_rejects_recursive_dir_builder_on_engine_root(self) -> None:
        src = """
fn prepare_engine_root_dir(&self, engine_root: &Path, uid: u32, gid: u32) -> Result<(), WorkerError> {
    std::fs::DirBuilder::new().recursive(true).create(engine_root)?;
    Ok(())
}
"""
        errs, found = guard.check_prepare_engine_root_dir(HG_PATH, src)
        self.assertTrue(found)
        self.assertTrue(any("recursive DirBuilder" in e for e in errs), errs)

    def test_allows_create_dir_all_on_parent_and_create_dir_on_engine_root(self) -> None:
        src = """
impl HostedGuestVmm {
    fn prepare_engine_root_dir(&self, engine_root: &Path, uid: u32, gid: u32) -> Result<(), WorkerError> {
        if let Some(parent) = engine_root.parent() {
            fs::create_dir_all(parent)?;
        }
        // Fail closed if the per-VM engine root already exists (never create_dir_all(engine_root)).
        fs::create_dir(engine_root)?;
        ensure_engine_root_dir_permissions(engine_root, uid, gid)?;
        Ok(())
    }
}
"""
        errs, found = guard.check_prepare_engine_root_dir(HG_PATH, src)
        self.assertTrue(found)
        self.assertEqual(errs, [])

    def test_tracks_renamed_path_parameter(self) -> None:
        src = """
fn prepare_engine_root_dir(&self, root_dir: &Path, uid: u32, gid: u32) -> Result<(), WorkerError> {
    std::fs::create_dir_all(&root_dir)?;
    Ok(())
}
"""
        errs, found = guard.check_prepare_engine_root_dir(HG_PATH, src)
        self.assertTrue(found)
        self.assertTrue(any("create_dir_all(root_dir)" in e for e in errs), errs)


class DropSyncUidReleaseGuardTests(unittest.TestCase):
    def test_rejects_sync_uid_release_after_spawned_holder_teardown(self) -> None:
        src = """
impl<M: std::borrow::Borrow<MetalVmManager>> Drop for ProvisioningGuard<M> {
    fn drop(&mut self) {
        let manager = self.manager.borrow();
        if let Some(vmm_handle) = self.launched_vmm.take() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    if let Some(holder) = holder {
                        let _ = holder.teardown_vm_async(id, Some(0)).await;
                    }
                    let _ = vmm.destroy(&vm_id, &vmm_handle).await;
                });
            }
        }
        if let Some(uid_slot) = self.uid_slot.take() {
            if cgroup_destroyed {
                manager.uid_pool.release(uid_slot);
            } else {
                manager.uid_pool.quarantine(uid_slot);
            }
        }
    }
}
"""
        errs, found = guard.check_drop_sync_uid_release(MANAGER_PATH, src)
        self.assertTrue(found)
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("ProvisioningGuard::drop", errs[0])

    def test_allows_moving_uid_slot_into_async_teardown_task(self) -> None:
        src = """
impl<M: std::borrow::Borrow<MetalVmManager>> Drop for ProvisioningGuard<M> {
    fn drop(&mut self) {
        let manager = self.manager.borrow();
        if let Some(vmm_handle) = self.launched_vmm.take() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let uid_slot = self.uid_slot.take();
                let uid_pool = Arc::clone(&manager.uid_pool);
                rt.spawn(async move {
                    let ok = holder.teardown_vm_async(id, Some(0)).await.is_ok();
                    let _ = vmm.destroy(&vm_id, &vmm_handle).await;
                    if let Some(slot) = uid_slot {
                        if ok {
                            uid_pool.release(slot);
                        } else {
                            uid_pool.quarantine(slot);
                        }
                    }
                });
            }
        }
        if let Some(uid_slot) = self.uid_slot.take() {
            if cgroup_destroyed {
                manager.uid_pool.release(uid_slot);
            } else {
                manager.uid_pool.quarantine(uid_slot);
            }
        }
    }
}
"""
        errs, found = guard.check_drop_sync_uid_release(MANAGER_PATH, src)
        self.assertTrue(found)
        self.assertEqual(errs, [])

    def test_allows_flag_guarded_sync_release_or_quarantine(self) -> None:
        src = """
impl<M: std::borrow::Borrow<MetalVmManager>> Drop for ProvisioningGuard<M> {
    fn drop(&mut self) {
        let mut async_teardown_spawned = false;
        if let Some(vmm_handle) = self.launched_vmm.take() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                async_teardown_spawned = true;
                rt.spawn(async move {
                    let _ = holder.teardown_vm_async(id, Some(0)).await;
                });
            }
        }
        if let Some(uid_slot) = self.uid_slot.take() {
            if cgroup_destroyed && !async_teardown_spawned {
                manager.uid_pool.release(uid_slot);
            } else {
                manager.uid_pool.quarantine(uid_slot);
            }
        }
    }
}
"""
        errs, found = guard.check_drop_sync_uid_release(MANAGER_PATH, src)
        self.assertTrue(found)
        self.assertEqual(errs, [])

    def test_allows_let_if_flag_guarded_sync_release(self) -> None:
        src = """
impl<M: std::borrow::Borrow<MetalVmManager>> Drop for ProvisioningGuard<M> {
    fn drop(&mut self) {
        let async_teardown_spawned = if let Some(vmm_handle) = self.launched_vmm.take() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = holder.teardown_vm_async(id, Some(0)).await;
                });
                true
            } else {
                false
            }
        } else {
            false
        };
        if let Some(uid_slot) = self.uid_slot.take() {
            if cgroup_destroyed && !async_teardown_spawned {
                manager.uid_pool.release(uid_slot);
            } else {
                manager.uid_pool.quarantine(uid_slot);
            }
        }
    }
}
"""
        errs, found = guard.check_drop_sync_uid_release(MANAGER_PATH, src)
        self.assertTrue(found)
        self.assertEqual(errs, [])

    def test_rejects_releasing_uid_before_awaiting_teardown_inside_spawn(self) -> None:
        src = """
impl Drop for ProvisioningGuard<MetalVmManager> {
    fn drop(&mut self) {
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let uid_slot = self.uid_slot.take();
            rt.spawn(async move {
                if let Some(slot) = uid_slot {
                    uid_pool.release(slot);
                }
                let _ = holder.teardown_vm_async(id, Some(0)).await;
            });
        }
    }
}
"""
        errs, found = guard.check_drop_sync_uid_release(MANAGER_PATH, src)
        self.assertTrue(found)
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("before holder teardown completes", errs[0])

    def test_rejects_releasing_uid_without_awaiting_teardown_inside_spawn(self) -> None:
        src = """
impl Drop for ProvisioningGuard<MetalVmManager> {
    fn drop(&mut self) {
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let uid_slot = self.uid_slot.take();
            rt.spawn(async move {
                let _fut = holder.teardown_vm_async(id, Some(0));
                if let Some(slot) = uid_slot {
                    uid_pool.release(slot);
                }
            });
        }
    }
}
"""
        errs, found = guard.check_drop_sync_uid_release(MANAGER_PATH, src)
        self.assertTrue(found)
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("without awaiting holder teardown", errs[0])

    def test_cli_self_test_fast_and_passes(self) -> None:
        start = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/checks/repo_checks.py"), "metal-worker-split-pod", "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        elapsed = time.monotonic() - start
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertLess(elapsed, 2.0, f"self-test took {elapsed:.3f}s")


if __name__ == "__main__":
    unittest.main()
