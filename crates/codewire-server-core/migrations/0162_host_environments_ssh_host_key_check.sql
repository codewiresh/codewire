-- Bound host_environments.ssh_host_key to 1..=1024 bytes when present (#8600).
--
-- Clear any preexisting out-of-range values before adding the constraint so
-- the migration applies cleanly on existing databases.
--
-- Compatible: older binaries that write valid OpenSSH host keys or NULL keep
-- working; oversized or empty strings are refused at the database boundary.
-- Rolling back is forward only (docs/dev/DATABASE-MIGRATIONS.md); the test
-- rollback drops only host_environments_ssh_host_key_check.

UPDATE public.host_environments
   SET ssh_host_key = NULL
 WHERE ssh_host_key IS NOT NULL
   AND octet_length(ssh_host_key) NOT BETWEEN 1 AND 1024;

ALTER TABLE public.host_environments
    ADD CONSTRAINT host_environments_ssh_host_key_check
    CHECK (ssh_host_key IS NULL OR octet_length(ssh_host_key) BETWEEN 1 AND 1024);
