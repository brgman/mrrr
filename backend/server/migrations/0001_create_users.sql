-- Users table. Profile fields (public / friends / private) come in a later migration.

CREATE TABLE users (
    id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Stored already normalized (lowercase, trimmed) by the application.
    -- The CHECK constraints make the database refuse anything else, even if
    -- a future code path forgets to normalize.
    email             text        NOT NULL,
    -- NULL for accounts created with Google/Facebook only (no password).
    -- Holds an Argon2id PHC string, never a plain password.
    password_hash     text,
    -- NULL until the user clicks the link in the validation email.
    email_verified_at timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT users_email_unique     UNIQUE (email),
    CONSTRAINT users_email_normalized CHECK (email = lower(btrim(email))),
    CONSTRAINT users_email_length     CHECK (char_length(email) BETWEEN 3 AND 254),
    CONSTRAINT users_email_has_at     CHECK (position('@' IN email) > 1)
);
