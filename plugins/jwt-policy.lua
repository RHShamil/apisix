local core  = require("apisix.core")
local redis = require("resty.redis")
local ngx      = ngx
local type     = type
local ipairs   = ipairs

local schema = {
    type = "object",
    properties = {
        max_lifetime       = { type = "integer", minimum = 1, default = 900 },
        clock_skew         = { type = "integer", minimum = 0, default = 30 },
        require_jti        = { type = "boolean", default = true },
        reject_query_token = { type = "boolean", default = true },
        revoked_jti        = { type = "array", items = { type = "string" }, default = {} }, -- legacy static list
        redis_host         = { type = "string", default = "redis" },
        redis_port         = { type = "integer", default = 6379 },
        redis_password     = { type = "string" },
        redis_timeout      = { type = "integer", minimum = 100, default = 1000 },
        redis_prefix       = { type = "string", default = "revoked:" },
        fail_open          = { type = "boolean", default = false },
    },
}

local _M = {
    version  = 0.2,
    priority = 2400,        -- after jwt-auth (2510), before bola-guard (2305)
    name     = "jwt-policy",
    schema   = schema,
}

function _M.check_schema(conf)
    return core.schema.check(schema, conf)
end

local function b64url_decode(s)
    s = s:gsub("%-", "+"):gsub("_", "/")
    local pad = #s % 4
    if pad > 0 then s = s .. string.rep("=", 4 - pad) end
    return ngx.decode_base64(s)
end

-- Signature was already verified by jwt-auth, so the claims can be trusted here.
local function get_claims(ctx)
    local auth = core.request.header(ctx, "Authorization")
    local token
    if auth then
        token = auth:match("^[Bb]earer%s+(.+)$") or auth
    else
        token = ctx.var.cookie_jwt
    end
    if not token then return nil end
    local payload = token:match("^[^.]+%.([^.]+)%.[^.]+$")
    if not payload then return nil end
    local json = b64url_decode(payload)
    if not json then return nil end
    local claims = core.json.decode(json)
    return type(claims) == "table" and claims or nil
end

-- returns: jti_revoked (bool), user_cutoff (number|nil)   |   nil, err on failure
local function check_denylist(conf, jti, user_key)
    local red = redis:new()
    red:set_timeouts(conf.redis_timeout, conf.redis_timeout, conf.redis_timeout)

    local ok, err = red:connect(conf.redis_host, conf.redis_port)
    if not ok then return nil, "connect: " .. (err or "?") end

    if conf.redis_password and conf.redis_password ~= "" then
        local res, aerr = red:auth(conf.redis_password)
        if not res then return nil, "auth: " .. (aerr or "?") end
    end

    red:init_pipeline()
    red:exists(conf.redis_prefix .. "jti:" .. jti)
    red:get(conf.redis_prefix .. "user:" .. user_key)
    local res, perr = red:commit_pipeline()
    if not res then return nil, "pipeline: " .. (perr or "?") end

    red:set_keepalive(10000, 50)

    local cutoff = nil
    if res[2] ~= nil and res[2] ~= ngx.null then cutoff = tonumber(res[2]) end
    return res[1] == 1, cutoff
end

function _M.access(conf, ctx)
    if conf.reject_query_token and core.request.get_uri_args(ctx).jwt ~= nil then
        return 400, { message = "jwt-policy: tokens in the query string are not allowed" }
    end

    local c = get_claims(ctx)
    if not c then
        return 401, { message = "jwt-policy: unreadable token" }
    end

    if type(c.exp) ~= "number" then
        return 401, { message = "jwt-policy: exp claim required" }
    end
    if type(c.iat) ~= "number" then
        return 401, { message = "jwt-policy: iat claim required" }
    end

    local now = ngx.time()
    if c.iat > now + conf.clock_skew then
        return 401, { message = "jwt-policy: iat is in the future" }
    end
    if c.exp - c.iat > conf.max_lifetime then
        return 401, { message = "jwt-policy: token lifetime too long" }
    end

    if conf.require_jti and (type(c.jti) ~= "string" or c.jti == "") then
        return 401, { message = "jwt-policy: jti claim required" }
    end
    local jti = (type(c.jti) == "string") and c.jti or ""

    -- legacy static list (still honoured)
    for _, revoked in ipairs(conf.revoked_jti) do
        if jti ~= "" and revoked == jti then
            return 401, { message = "jwt-policy: token revoked" }
        end
    end

    -- shared denylist in Redis
    local user_key = type(c.key) == "string" and c.key or ""
    local jti_revoked, cutoff = check_denylist(conf, jti, user_key)
    if jti_revoked == nil then
        core.log.error("jwt-policy: redis check failed: ", cutoff)
        if not conf.fail_open then
            return 503, { message = "jwt-policy: revocation service unavailable" }
        end
        return
    end

    if jti_revoked then
        core.log.warn("jwt-policy: revoked jti used: ", jti)
        return 401, { message = "jwt-policy: token revoked" }
    end
    if cutoff and c.iat <= cutoff then
        core.log.warn("jwt-policy: token issued before user revocation, key=", user_key)
        return 401, { message = "jwt-policy: all tokens for this user were revoked" }
    end
end

return _M
