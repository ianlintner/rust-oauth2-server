-- OIDC RP-Initiated / Back-Channel Logout: persist the authentication time
-- (`auth_time`, consumed in R-12/2) and the browser session id (`sid`, used to
-- put the same sid on ID tokens and logout tokens) on authorization codes.
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS auth_time BIGINT;
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS sid TEXT;
