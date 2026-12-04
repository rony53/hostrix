-- +goose Up
-- A token can be copied again by its owner: it is kept encrypted with the panel key (token_hash
-- stays the way requests are checked). Tokens made before this have no copy and stay that way.
ALTER TABLE api_tokens ADD COLUMN token_enc BLOB;

-- +goose Down
ALTER TABLE api_tokens DROP COLUMN token_enc;
