BEGIN;

-- RAY-1171: insole-use certificates and bind licences (smart-insole protocol
-- V1.6). Additive only. Numbers are u64 on the insole and stored as the
-- bigint with the same 64 bits. Institution rows are RLS-scoped; the owner
-- directory is an opaque route (device number and tenant only) whose primary
-- key makes the first institution to ask for a bind licence the owner.
CREATE TABLE iam.insole_authority_orgs (
    tenant_id uuid PRIMARY KEY REFERENCES iam.tenants(tenant_id),
    org bigint NOT NULL UNIQUE CHECK (org <> 0),
    epoch bigint NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
    min_epoch bigint NOT NULL CHECK (min_epoch >= 0 AND min_epoch <= epoch),
    pending_min_epoch bigint
        CHECK (pending_min_epoch IS NULL OR (pending_min_epoch > min_epoch AND pending_min_epoch <= epoch)),
    pending_since timestamptz,
    supervisor_password_hash text
        CHECK (char_length(supervisor_password_hash) BETWEEN 1 AND 256),
    supervisor_generation integer NOT NULL DEFAULT 0 CHECK (supervisor_generation >= 0),
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    failed_window_start timestamptz,
    updated_at timestamptz NOT NULL,
    CHECK ((pending_min_epoch IS NULL) = (pending_since IS NULL))
);

CREATE TABLE iam.insole_authority_terminals (
    tenant_id uuid NOT NULL REFERENCES iam.tenants(tenant_id),
    client_installation_id uuid NOT NULL,
    tablet bigint NOT NULL UNIQUE CHECK (tablet <> 0),
    public_key bytea CHECK (octet_length(public_key) = 64),
    certificate_epoch bigint CHECK (certificate_epoch >= 0),
    supervisor_public_key bytea CHECK (octet_length(supervisor_public_key) = 64),
    supervisor_generation integer CHECK (supervisor_generation >= 0),
    supervisor_certificate_epoch bigint CHECK (supervisor_certificate_epoch >= 0),
    retired_at timestamptz,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, client_installation_id),
    FOREIGN KEY (tenant_id, client_installation_id)
        REFERENCES iam.access_terminals(tenant_id, client_installation_id),
    CHECK ((supervisor_public_key IS NULL) = (supervisor_generation IS NULL)),
    CHECK (supervisor_public_key IS NULL OR supervisor_public_key IS DISTINCT FROM public_key)
);

CREATE TABLE device.insole_owner_directory (
    device bigint PRIMARY KEY CHECK (device <> 0),
    tenant_id uuid NOT NULL REFERENCES iam.tenants(tenant_id),
    claimed_at timestamptz NOT NULL
);

CREATE TABLE device.insole_authority_insoles (
    tenant_id uuid NOT NULL REFERENCES iam.tenants(tenant_id),
    device bigint NOT NULL REFERENCES device.insole_owner_directory(device),
    claimed_at timestamptz NOT NULL,
    claimed_by uuid NOT NULL,
    identity_key bytea CHECK (octet_length(identity_key) = 64),
    identity_reported_at timestamptz,
    PRIMARY KEY (tenant_id, device),
    CHECK ((identity_key IS NULL) = (identity_reported_at IS NULL))
);

CREATE TABLE device.insole_takeover_records (
    record_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES iam.tenants(tenant_id),
    device bigint NOT NULL CHECK (device <> 0),
    mode text NOT NULL CHECK (mode IN ('take', 'supervisor', 'ticket', 'licence')),
    right_seq bigint NOT NULL CHECK (right_seq BETWEEN 0 AND 4294967295),
    previous_holder bigint,
    client_installation_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL
);

CREATE INDEX ix_insole_takeover_records_tenant_device
ON device.insole_takeover_records (tenant_id, device, occurred_at);

ALTER TABLE iam.insole_authority_orgs ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.insole_authority_orgs FORCE ROW LEVEL SECURITY;
ALTER TABLE iam.insole_authority_terminals ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam.insole_authority_terminals FORCE ROW LEVEL SECURITY;
ALTER TABLE device.insole_authority_insoles ENABLE ROW LEVEL SECURITY;
ALTER TABLE device.insole_authority_insoles FORCE ROW LEVEL SECURITY;
ALTER TABLE device.insole_takeover_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE device.insole_takeover_records FORCE ROW LEVEL SECURITY;

CREATE POLICY iam_insole_authority_orgs_tenant_isolation ON iam.insole_authority_orgs
USING (tenant_id = ops.current_tenant_id())
WITH CHECK (tenant_id = ops.current_tenant_id());
CREATE POLICY iam_insole_authority_terminals_tenant_isolation ON iam.insole_authority_terminals
USING (tenant_id = ops.current_tenant_id())
WITH CHECK (tenant_id = ops.current_tenant_id());
CREATE POLICY device_insole_authority_insoles_tenant_isolation ON device.insole_authority_insoles
USING (tenant_id = ops.current_tenant_id())
WITH CHECK (tenant_id = ops.current_tenant_id());
CREATE POLICY device_insole_takeover_records_tenant_isolation ON device.insole_takeover_records
USING (tenant_id = ops.current_tenant_id())
WITH CHECK (tenant_id = ops.current_tenant_id());

REVOKE ALL ON device.insole_owner_directory FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE ON iam.insole_authority_orgs TO ffp_activation_app;
GRANT SELECT, INSERT, UPDATE ON iam.insole_authority_terminals TO ffp_activation_app;
-- DELETE only for Platform release of an insole to another institution.
GRANT SELECT, INSERT, DELETE ON device.insole_owner_directory TO ffp_activation_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON device.insole_authority_insoles TO ffp_activation_app;
GRANT SELECT, INSERT ON device.insole_takeover_records TO ffp_activation_app;

COMMIT;
