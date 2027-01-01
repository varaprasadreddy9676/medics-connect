BEGIN;

ALTER TABLE dc.relay_application_receipt
    DROP CONSTRAINT relay_application_receipt_check,
    ADD CONSTRAINT relay_application_receipt_observed_clock_bound
        CHECK (observed_at <= recorded_at + interval '2 minutes');

COMMIT;
