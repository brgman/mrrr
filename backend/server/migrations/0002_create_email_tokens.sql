-- One-time tokens sent by email: email validation and password reset.
-- We store only the SHA-256 hash of a token, never the token itself: a leaked
-- database copy cannot be used to validate emails or reset passwords.
CREATE TABLE email_tokens (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Deleting a user deletes their tokens.
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose     text        NOT NULL,
    token_hash  bytea       NOT NULL,
    expires_at  timestamptz NOT NULL,
    -- NULL until the token is used. A used token can never be used again.
    used_at     timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT email_tokens_hash_unique UNIQUE (token_hash),
    CONSTRAINT email_tokens_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT email_tokens_purpose     CHECK (purpose IN ('verify_email', 'reset_password'))
);

CREATE INDEX email_tokens_user_purpose_idx ON email_tokens (user_id, purpose);
