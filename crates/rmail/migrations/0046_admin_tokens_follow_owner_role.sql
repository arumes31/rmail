-- An API token acts as a full admin, so it only works while its owner is
-- still an enabled full admin: demoting the owner to viewer or domain admin
-- suspends its tokens at the next accept-set reload (promotion restores them).
-- Legacy ownerless tokens (owner NULL, from before migration 37) are not tied
-- to any account or role and stay valid until they expire or are deleted.
-- Same signature, guards and grants as migration 37.
CREATE OR REPLACE FUNCTION rmail.admin_api_tokens_valid()
RETURNS TABLE(token_hash text, expires_unix bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    RETURN QUERY
        SELECT t.token_hash::text, floor(extract(epoch FROM t.expires_at))::bigint
        FROM rmail.admin_api_tokens t
        LEFT JOIN rmail.admin_users a ON a.username = t.owner
        WHERE t.expires_at > clock_timestamp()
          AND (t.owner IS NULL OR (a.disabled IS FALSE AND a.role = 'admin'));
END $$;
