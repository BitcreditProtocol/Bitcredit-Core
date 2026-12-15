-- Invalidate derived bill data after the payment
-- monetary representation changed.
DELETE FROM bill_cache;

-- change monetary field in mint offers
ALTER TABLE mint_offers
    RENAME COLUMN discounted_sum_amount
    TO discounted_amount;

ALTER TABLE mint_offers
    RENAME COLUMN discounted_sum_currency_code
    TO discounted_amount_unit;

ALTER TABLE mint_offers
    DROP COLUMN discounted_sum_currency_decimals;

ALTER TABLE mint_offers
    DROP COLUMN discounted_sum_reference_exchange_rate;

