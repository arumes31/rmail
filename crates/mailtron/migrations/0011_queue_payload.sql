-- Private unpublished payloads. Neither seal nor these service capabilities
-- publish a message, create delivery jobs or establish acceptance authority.
CREATE TABLE mailtron.queue_payload_preparations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    capability_hash bytea NOT NULL UNIQUE CHECK (octet_length(capability_hash)=32),
    state text COLLATE "C" NOT NULL DEFAULT 'uploading'
        CHECK (state IN ('uploading','sealed','aborted')),
    max_bytes bigint NOT NULL CHECK (max_bytes BETWEEN 1 AND 67108864),
    max_chunks integer NOT NULL CHECK (max_chunks BETWEEN 1 AND 65536),
    bytes bigint NOT NULL DEFAULT 0 CHECK (bytes BETWEEN 0 AND max_bytes),
    chunks integer NOT NULL DEFAULT 0 CHECK (chunks BETWEEN 0 AND max_chunks),
    raw_sha256 bytea CHECK (octet_length(raw_sha256)=32),
    chain bytea NOT NULL DEFAULT pg_catalog.sha256(pg_catalog.convert_to('mailtron-payload-v1','UTF8'))
        CHECK (octet_length(chain)=32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT (clock_timestamp()+interval '1 hour'),
    CHECK ((state='sealed') = (raw_sha256 IS NOT NULL))
);
CREATE TABLE mailtron.queue_payload_chunks (
    preparation_id bigint NOT NULL REFERENCES mailtron.queue_payload_preparations(id),
    sequence integer NOT NULL CHECK (sequence BETWEEN 0 AND 65535),
    "offset" bigint NOT NULL CHECK ("offset" BETWEEN 0 AND 67108863),
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 65536),
    chain bytea NOT NULL CHECK (octet_length(chain)=32),
    PRIMARY KEY (preparation_id,sequence),
    UNIQUE (preparation_id,"offset")
);
CREATE INDEX queue_payload_expiration ON mailtron.queue_payload_preparations(expires_at,id);
REVOKE ALL ON mailtron.queue_payload_preparations,mailtron.queue_payload_chunks
    FROM PUBLIC,mailtron_app,mailtron_dovecot;
REVOKE ALL ON SEQUENCE mailtron.queue_payload_preparations_id_seq
    FROM PUBLIC,mailtron_app,mailtron_dovecot;

-- Internal helper is NOT a service capability. All mutations/readbacks lock
-- the same parent before examining state, expiration or any chunks.
CREATE FUNCTION mailtron.queue_payload_lock(p_id bigint,p_cap bytea)
RETURNS mailtron.queue_payload_preparations
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations;
BEGIN
    IF session_user <> 'mailtron_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='payload service role required';
    END IF;
    IF p_id IS NULL OR p_cap IS NULL OR octet_length(p_cap)<>32 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    SELECT * INTO r FROM mailtron.queue_payload_preparations WHERE id=p_id FOR UPDATE;
    IF NOT FOUND OR r.capability_hash<>pg_catalog.sha256(p_cap)
        OR r.expires_at<=clock_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    RETURN r;
END $$;

CREATE FUNCTION mailtron.queue_payload_begin(p_cap bytea,p_max_bytes bigint,p_max_chunks integer)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations;
BEGIN
    IF session_user <> 'mailtron_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='payload service role required';
    END IF;
    IF p_cap IS NULL OR octet_length(p_cap)<>32 OR p_max_bytes IS NULL
        OR p_max_bytes NOT BETWEEN 1 AND 67108864 OR p_max_chunks IS NULL
        OR p_max_chunks NOT BETWEEN 1 AND 65536 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    INSERT INTO mailtron.queue_payload_preparations(capability_hash,max_bytes,max_chunks)
        VALUES(pg_catalog.sha256(p_cap),p_max_bytes,p_max_chunks)
        ON CONFLICT(capability_hash) DO NOTHING;
    SELECT * INTO r FROM mailtron.queue_payload_preparations
        WHERE capability_hash=pg_catalog.sha256(p_cap) FOR UPDATE;
    IF NOT FOUND OR r.state<>'uploading' OR r.expires_at<=clock_timestamp()
        OR r.max_bytes<>p_max_bytes OR r.max_chunks<>p_max_chunks THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    RETURN r.id;
END $$;

CREATE FUNCTION mailtron.queue_payload_append(p_id bigint,p_cap bytea,p_offset bigint,p_body bytea)
RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations; c mailtron.queue_payload_chunks; next_chain bytea;
BEGIN
    r:=mailtron.queue_payload_lock(p_id,p_cap);
    IF r.state<>'uploading' OR p_offset IS NULL OR p_offset<0 OR p_body IS NULL
        OR octet_length(p_body) NOT BETWEEN 1 AND 65536 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    IF p_offset<r.bytes THEN
        SELECT * INTO c FROM mailtron.queue_payload_chunks
            WHERE preparation_id=p_id AND "offset"=p_offset;
        IF NOT FOUND OR c.body<>p_body THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
        END IF;
        RETURN c.chain;
    END IF;
    IF p_offset<>r.bytes OR r.chunks>=r.max_chunks
        OR octet_length(p_body)>r.max_bytes-r.bytes THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    next_chain:=pg_catalog.sha256(r.chain || pg_catalog.int8send(p_offset)
        || pg_catalog.int4send(octet_length(p_body)) || pg_catalog.sha256(p_body));
    INSERT INTO mailtron.queue_payload_chunks(preparation_id,sequence,"offset",body,chain)
        VALUES(p_id,r.chunks,p_offset,p_body,next_chain);
    UPDATE mailtron.queue_payload_preparations
        SET bytes=bytes+octet_length(p_body),chunks=chunks+1,chain=next_chain WHERE id=p_id;
    RETURN next_chain;
END $$;

CREATE FUNCTION mailtron.queue_payload_seal(p_id bigint,p_cap bytea,p_bytes bigint,
    p_chunks integer,p_raw_sha256 bytea,p_chain bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations; c mailtron.queue_payload_chunks;
    actual_bytes bigint:=0; actual_chunks integer:=0;
    actual_chain bytea:=pg_catalog.sha256(pg_catalog.convert_to('mailtron-payload-v1','UTF8'));
BEGIN
    r:=mailtron.queue_payload_lock(p_id,p_cap);
    IF r.state NOT IN ('uploading','sealed') OR p_bytes IS NULL OR p_bytes<>r.bytes
        OR p_chunks IS NULL OR p_chunks<>r.chunks OR p_raw_sha256 IS NULL
        OR octet_length(p_raw_sha256)<>32 OR p_chain IS NULL OR p_chain<>r.chain THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    IF r.state='sealed' THEN
        IF r.raw_sha256<>p_raw_sha256 THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
        END IF;
        RETURN true;
    END IF;
    -- Bounded per-row hashing, never string_agg or a whole-message bytea.
    FOR c IN SELECT * FROM mailtron.queue_payload_chunks WHERE preparation_id=p_id ORDER BY sequence LOOP
        IF c.sequence<>actual_chunks OR c."offset"<>actual_bytes THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
        END IF;
        actual_chain:=pg_catalog.sha256(actual_chain || pg_catalog.int8send(actual_bytes)
            || pg_catalog.int4send(octet_length(c.body)) || pg_catalog.sha256(c.body));
        IF actual_chain<>c.chain THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
        END IF;
        actual_bytes:=actual_bytes+octet_length(c.body); actual_chunks:=actual_chunks+1;
    END LOOP;
    IF actual_bytes<>r.bytes OR actual_chunks<>r.chunks OR actual_chain<>r.chain THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    -- The raw digest is a Rust-measured assertion, NOT a SQL raw-SHA witness.
    UPDATE mailtron.queue_payload_preparations SET state='sealed',raw_sha256=p_raw_sha256 WHERE id=p_id;
    RETURN true;
END $$;

CREATE FUNCTION mailtron.queue_payload_read(p_id bigint,p_cap bytea,p_sequence integer)
RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations; data bytea;
BEGIN
    r:=mailtron.queue_payload_lock(p_id,p_cap);
    IF r.state<>'sealed' OR p_sequence IS NULL OR p_sequence<0 OR p_sequence>=r.chunks THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    SELECT body INTO data FROM mailtron.queue_payload_chunks
        WHERE preparation_id=p_id AND sequence=p_sequence;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    RETURN data;
END $$;

CREATE FUNCTION mailtron.queue_payload_abort(p_id bigint,p_cap bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations;
BEGIN
    r:=mailtron.queue_payload_lock(p_id,p_cap);
    -- Only unpublished preparations exist in this schema. Future publication
    -- MUST introduce a linkage/state gate here before granting publish rights.
    DELETE FROM mailtron.queue_payload_chunks WHERE preparation_id=p_id;
    UPDATE mailtron.queue_payload_preparations SET state='aborted',raw_sha256=NULL WHERE id=p_id;
    RETURN true;
END $$;

REVOKE ALL ON FUNCTION mailtron.queue_payload_lock(bigint,bytea),
    mailtron.queue_payload_begin(bytea,bigint,integer),
    mailtron.queue_payload_append(bigint,bytea,bigint,bytea),
    mailtron.queue_payload_seal(bigint,bytea,bigint,integer,bytea,bytea),
    mailtron.queue_payload_read(bigint,bytea,integer),mailtron.queue_payload_abort(bigint,bytea)
    FROM PUBLIC,mailtron_app,mailtron_dovecot;
GRANT EXECUTE ON FUNCTION mailtron.queue_payload_begin(bytea,bigint,integer),
    mailtron.queue_payload_append(bigint,bytea,bigint,bytea),
    mailtron.queue_payload_seal(bigint,bytea,bigint,integer,bytea,bytea),
    mailtron.queue_payload_read(bigint,bytea,integer),mailtron.queue_payload_abort(bigint,bytea)
    TO mailtron_app;
