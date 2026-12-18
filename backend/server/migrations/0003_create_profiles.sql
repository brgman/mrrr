-- User profile, in the 4 levels asked by the subject (V.1):
--   public, only for friends, private (only for the owner), music preferences.
-- One row per user, created the first time the user saves their profile.
-- The CHECK limits repeat the limits of the application: the database refuses
-- oversized data even if a future code path forgets to validate.
CREATE TABLE profiles (
    user_id        uuid        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,

    -- Level 1: public (everybody can see it).
    display_name   text        NOT NULL DEFAULT '',
    bio            text        NOT NULL DEFAULT '',
    -- Level 2: friends only.
    phone          text        NOT NULL DEFAULT '',
    -- Level 3: private (only the owner).
    address        text        NOT NULL DEFAULT '',
    -- Level 4: music preferences.
    music_genres   text[]      NOT NULL DEFAULT '{}',

    updated_at     timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT profiles_display_name_length CHECK (char_length(display_name) <= 50),
    CONSTRAINT profiles_bio_length          CHECK (char_length(bio) <= 300),
    CONSTRAINT profiles_phone_length        CHECK (char_length(phone) <= 30),
    CONSTRAINT profiles_address_length      CHECK (char_length(address) <= 200),
    CONSTRAINT profiles_genres_count        CHECK (cardinality(music_genres) <= 20)
);