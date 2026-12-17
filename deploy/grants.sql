GRANT USAGE ON SCHEMA public TO hashserv_reader, hashserv_portal;
REVOKE ALL ON users FROM hashserv_reader;
GRANT SELECT ON outhashes_v2, unihashes_v3, config, hs_grants, hs_devices TO hashserv_reader;
GRANT SELECT, INSERT, UPDATE ON hs_grants, hs_devices TO hashserv_portal;
GRANT INSERT ON hs_audit TO hashserv_portal;
GRANT USAGE ON SEQUENCE hs_grants_id_seq, hs_devices_id_seq, hs_audit_id_seq TO hashserv_portal;
