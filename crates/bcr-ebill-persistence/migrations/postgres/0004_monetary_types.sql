-- Invalidate derived bill data after the payment
-- monetary representation changed.
DELETE FROM bill_cache;
