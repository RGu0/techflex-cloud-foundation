BEGIN;

CREATE TABLE ops.ffp_pending_reviews (
    tenant_id uuid NOT NULL,
    session_id uuid NOT NULL,
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    actor_id uuid NOT NULL,
    verdict text NOT NULL CHECK (verdict IN ('VALID', 'INVALID')),
    completed boolean[] NOT NULL CHECK (
        cardinality(completed) = 4 AND array_position(completed, NULL) IS NULL
    ),
    decided_at timestamptz NOT NULL DEFAULT now(),
    report jsonb,
    published_at timestamptz,
    PRIMARY KEY (tenant_id, session_id),
    FOREIGN KEY (tenant_id, session_id) REFERENCES screening.sessions(tenant_id, session_id),
    CHECK (verdict <> 'VALID' OR true = ALL(completed)),
    CHECK ((report IS NULL) = (published_at IS NULL)),
    CHECK (report IS NULL OR (verdict = 'VALID' AND jsonb_typeof(report) = 'object'))
);

ALTER TABLE ops.ffp_pending_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.ffp_pending_reviews FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ops.ffp_pending_reviews
    USING (tenant_id = ops.current_tenant_id()) WITH CHECK (tenant_id = ops.current_tenant_id());

GRANT SELECT, INSERT ON ops.ffp_pending_reviews TO ffp_platform_app;
GRANT UPDATE (report, published_at) ON ops.ffp_pending_reviews TO ffp_platform_app;
GRANT SELECT ON ops.ffp_pending_reviews TO ffp_seed_backup;

COMMIT;
