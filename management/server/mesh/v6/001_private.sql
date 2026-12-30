-- 001_private.sql|management/server/mesh/v6/001_private.sql|rev 4.0.0
-- Migration owner only, in the dedicated Management database. Apply 001_pending.sql first.
BEGIN;
SET LOCAL search_path = pg_catalog;
DO $$ BEGIN
 IF current_setting('server_version_num')::integer NOT BETWEEN 170011 AND 179999
    OR pg_is_in_recovery() OR to_regclass('netbranch_browser.pending') IS NULL
 THEN RAISE EXCEPTION 'requires PostgreSQL 17.11+ writer and browser pending schema'; END IF;
END $$;
CREATE SCHEMA netbranch_v6;
REVOKE ALL ON SCHEMA netbranch_v6 FROM PUBLIC;
CREATE TABLE netbranch_v6.link (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 issuer text NOT NULL, origin text NOT NULL, client_id uuid UNIQUE NOT NULL,
 operation_id uuid UNIQUE NOT NULL, encrypted_secret bytea NOT NULL,
 pairing_digest bytea NOT NULL CHECK (octet_length(pairing_digest)=32),
 CHECK (origin<>issuer AND client_id<>operation_id)
);
CREATE TABLE netbranch_v6.network (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 id uuid UNIQUE NOT NULL, client_id uuid NOT NULL REFERENCES netbranch_v6.link(client_id),
 organization uuid NOT NULL, revision bigint NOT NULL CHECK (revision>0),
 name text NOT NULL DEFAULT 'Private' CHECK (name='Private'),
 pool cidr NOT NULL DEFAULT '100.64.0.0/10' CHECK(pool='100.64.0.0/10'::cidr),
 suffix text NOT NULL, generation bigint NOT NULL DEFAULT 1 CHECK (generation>0),
 next_address integer NOT NULL DEFAULT 1 CHECK(next_address BETWEEN 1 AND 4194302),
 enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE netbranch_v6.policy (
 network uuid PRIMARY KEY REFERENCES netbranch_v6.network(id),
 group_name text NOT NULL DEFAULT 'All' CHECK(group_name='All'),
 bidirectional_allow_all boolean NOT NULL
);
CREATE TABLE netbranch_v6.challenge (
 digest bytea PRIMARY KEY CHECK(octet_length(digest)=32),
 expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '30 seconds'
);
CREATE INDEX challenge_expiry ON netbranch_v6.challenge(expires_at);
CREATE TABLE netbranch_v6.admission (
 id uuid PRIMARY KEY,
 network uuid NOT NULL REFERENCES netbranch_v6.network(id),
 operation_id uuid UNIQUE NOT NULL,
 installation_id uuid NOT NULL, device_key bytea NOT NULL CHECK (octet_length(device_key)=32),
 label text NOT NULL, expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '30 minutes',
 subject text, encrypted_grant bytea, grant_expires timestamptz, checked_at timestamptz,
 revoked boolean NOT NULL DEFAULT false,
 CHECK ((subject IS NULL AND encrypted_grant IS NULL AND grant_expires IS NULL AND checked_at IS NULL)
   OR (subject IS NOT NULL AND grant_expires IS NOT NULL AND checked_at IS NOT NULL
       AND (revoked OR encrypted_grant IS NOT NULL)))
);
CREATE INDEX admission_expiry ON netbranch_v6.admission(expires_at);
CREATE TABLE netbranch_v6.peer (
 id uuid PRIMARY KEY, admission uuid UNIQUE NOT NULL REFERENCES netbranch_v6.admission(id),
 installation_id uuid UNIQUE NOT NULL, device_key bytea UNIQUE NOT NULL,
 address inet UNIQUE NOT NULL CHECK(masklen(address)=32 AND
   address BETWEEN inet '100.64.0.1' AND inet '100.127.255.253'),
 label text UNIQUE NOT NULL, serial bigint NOT NULL DEFAULT 0 CHECK(serial>=0)
);
REVOKE ALL ON ALL TABLES IN SCHEMA netbranch_v6 FROM PUBLIC;
COMMIT;
