-- Replace redact_results (default true, but easy to store as false by
-- accident) with allow_pii_in_results, where leaving it out keeps redaction on.
ALTER TABLE tools ADD COLUMN IF NOT EXISTS allow_pii_in_results boolean NOT NULL DEFAULT false;
ALTER TABLE tools DROP COLUMN IF EXISTS redact_results;
