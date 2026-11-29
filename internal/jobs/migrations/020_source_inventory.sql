-- Derived, display-only counts of container records in each immutable source file.
-- Computed by the API from the stored bytes; never an input to preflight, analysis or publication.
ALTER TABLE v3_source_files ADD COLUMN IF NOT EXISTS inventory jsonb;
