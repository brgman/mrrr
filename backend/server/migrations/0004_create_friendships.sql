-- Friendships between users (subject V.1: "informations only available to
-- their friends"). A friendship starts as a request and becomes real only when
-- the other user accepts it.
CREATE TABLE friendships (
    requester_id  uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    addressee_id  uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- 'pending': waiting for the addressee. 'accepted': they are friends.
    status        text        NOT NULL DEFAULT 'pending',
    created_at    timestamptz NOT NULL DEFAULT now(),
    responded_at  timestamptz,

    PRIMARY KEY (requester_id, addressee_id),
    CONSTRAINT friendships_status CHECK (status IN ('pending', 'accepted')),
    CONSTRAINT friendships_not_self CHECK (requester_id <> addressee_id)
);

-- At most ONE row per pair of users, whatever the direction: if A asked B,
-- B cannot also ask A. The database guarantees it, even for two requests
-- sent at the very same moment.
CREATE UNIQUE INDEX friendships_pair_unique
    ON friendships (LEAST(requester_id, addressee_id), GREATEST(requester_id, addressee_id));

-- Fast "who sent me a request?" and "who are my friends?".
CREATE INDEX friendships_addressee_idx ON friendships (addressee_id, status);