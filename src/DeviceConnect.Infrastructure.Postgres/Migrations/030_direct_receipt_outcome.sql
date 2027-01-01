BEGIN;

ALTER TABLE dc.capture_direct_receipt
    ALTER COLUMN external_commit_id DROP NOT NULL,
    ADD COLUMN outcome text NOT NULL DEFAULT 'APPLICATION_CONFIRMED',
    ADD COLUMN rejection_code text,
    ADD CONSTRAINT capture_direct_receipt_outcome_exact CHECK (
        (outcome = 'APPLICATION_CONFIRMED' AND external_commit_id IS NOT NULL
            AND external_commit_id <> '00000000-0000-0000-0000-000000000000'::uuid AND rejection_code IS NULL)
        OR
        (outcome = 'APPLICATION_REJECTED' AND external_commit_id IS NULL AND rejection_code IS NOT NULL
            AND rejection_code IN ('TARGET_REJECTED', 'TARGET_CONTEXT_INVALID', 'TARGET_VALIDATION_FAILED'))
    );

COMMIT;
