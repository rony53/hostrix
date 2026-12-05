-- +goose Up
-- The web firewall (ModSecurity) can be switched off for one website. The unused waf_enabled column
-- of the first schema is 0 on every row, so the choice is stored the other way round: every site
-- starts protected.
ALTER TABLE domains ADD COLUMN waf_off INTEGER NOT NULL DEFAULT 0 CHECK (waf_off IN (0,1));

-- +goose Down
ALTER TABLE domains DROP COLUMN waf_off;
