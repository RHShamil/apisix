local core     = require("apisix.core")
local http     = require("resty.http")
local lrucache = require("resty.lrucache")
local ngx      = ngx
local ipairs   = ipairs
local type     = type
local tostring = tostring

local plugin_name = "bola-guard"

-- per-worker cache of positive ownership answers
local owner_cache = lrucache.new(5000)

local schema = {
    type = "object",
    properties = {
        resource_type = { type = "string", minLength = 1 },
        id_locations = {
            type = "array",
            minItems = 1,
            items = {
                type = "object",
                properties = {
                    source = { type = "string", enum = { "path", "query", "header", "body" } },
                    name   = { type = "string", minLength = 1 },
                },
                required = { "source", "name" },
            },
        },
        id_pattern       = { type = "string" },   -- e.g. "^[0-9]+$"
        ownership_url    = { type = "string" },
        internal_token   = { type = "string" },
        identity_claim   = { type = "string" },   -- optional: use a JWT claim (e.g. "sub") instead of consumer name
        bypass_consumers = { type = "array", items = { type = "string" }, default = {} },
        timeout          = { type = "integer", minimum = 100, default = 2000 },
        cache_ttl        = { type = "integer", minimum = 0, default = 30 },
        max_ids          = { type = "integer", minimum = 1, default = 20 },
        deny_status      = { type = "integer", enum = { 403, 404 }, default = 403 },
        fail_open        = { type = "boolean", default = false },
        forward_user_header = { type = "string", default = "X-Authenticated-User" },
    },
    required = { "resource_type", "id_locations", "ownership_url" },
}

local _M = {
    version  = 0.1,
    priority = 2305,        -- below jwt-auth (2510): runs AFTER authentication
    name     = plugin_name,
    schema   = schema,
}

function _M.check_schema(conf)
    return core.schema.check(schema, conf)
end

---------------------------------------------------------------------------
-- helpers
---------------------------------------------------------------------------
local function b64url_decode(s)
    s = s:gsub("%-", "+")
    s = s:gsub("_", "/")
    local pad = #s % 4
    if pad > 0 then s = s .. string.rep("=", 4 - pad) end
    return ngx.decode_base64(s)
end

-- Safe to decode without re-verifying: jwt-auth already validated the token
local function jwt_claim(ctx, claim)
    local auth = core.request.header(ctx, "Authorization")
    if not auth then return nil end
    local token = auth:match("^[Bb]earer%s+(.+)$") or auth
    local payload = token:match("^[^.]+%.([^.]+)%.[^.]+$")
    if not payload then return nil end
    local json = b64url_decode(payload)
    if not json then return nil end
    local claims = core.json.decode(json)
    if type(claims) ~= "table" then return nil end
    return claims[claim]
end

-- Accept only scalars or arrays of scalars. Anything else (objects, booleans,
-- null) is rejected so it can't slip past the check.
local function add_value(ids, v)
    local t = type(v)
    if t == "string" or t == "number" then
        ids[#ids + 1] = tostring(v)
        return true
    end
    if t == "table" then
        if #v == 0 then return false end
        for _, x in ipairs(v) do
            if not add_value(ids, x) then return false end
        end
        return true
    end
    return false
end

local function collect_ids(ctx, conf)
    local ids = {}
    for _, loc in ipairs(conf.id_locations) do
        local v
        if loc.source == "path" then
            local params = ctx.curr_req_matched
            if params then v = params[loc.name] end
        elseif loc.source == "query" then
            v = core.request.get_uri_args(ctx)[loc.name]   -- table if repeated (?id=1&id=2)
        elseif loc.source == "header" then
            v = core.request.header(ctx, loc.name)
        else -- body
            local body = core.request.get_body(1024 * 1024, ctx)
            if body and body ~= "" then
                local data = core.json.decode(body)
                if type(data) ~= "table" then return nil, "invalid JSON body" end
                v = data[loc.name]
            end
        end
        if v ~= nil and not add_value(ids, v) then
            return nil, "malformed object id"
        end
    end
    return ids
end

-- returns: owner string | false (object not found) | nil, err (lookup failed)
local function get_owner(conf, id)
    local key = conf.ownership_url .. "|" .. conf.resource_type .. "|" .. id
    local ttl = conf.cache_ttl or 30
    if ttl > 0 then
        local cached = owner_cache:get(key)
        if cached then return cached end
    end

    local httpc = http.new()
    httpc:set_timeout(conf.timeout or 2000)
    local res, err = httpc:request_uri(conf.ownership_url, {
        method  = "GET",
        query   = { type = conf.resource_type, id = id },
        headers = { ["X-Internal-Token"] = conf.internal_token },
    })
    if not res then return nil, "request failed: " .. (err or "unknown") end
    if res.status == 404 then return false end
    if res.status ~= 200 then return nil, "unexpected status " .. res.status end

    local data = core.json.decode(res.body)
    if type(data) ~= "table" or data.owner == nil then
        return nil, "malformed ownership response"
    end
    local owner = tostring(data.owner)
    if ttl > 0 then owner_cache:set(key, owner, ttl) end
    return owner
end

---------------------------------------------------------------------------
-- access phase
---------------------------------------------------------------------------
function _M.access(conf, ctx)
    -- 1. who is the caller? (verified earlier by jwt-auth)
    local user
    if conf.identity_claim then
        user = jwt_claim(ctx, conf.identity_claim)
    else
        user = ctx.consumer_name
    end
    if user == nil or user == "" then
        return 401, { message = "bola-guard: no authenticated identity" }
    end
    user = tostring(user)

    -- assert identity to the backend; overwrites anything the client sent
    core.request.set_header(ctx, conf.forward_user_header or "X-Authenticated-User", user)

    for _, name in ipairs(conf.bypass_consumers or {}) do
        if name == user then return end
    end

    -- 2. which objects does this request touch?
    local ids, err = collect_ids(ctx, conf)
    if not ids then
        return 400, { message = "bola-guard: " .. err }
    end
    if #ids == 0 then return end                     -- e.g. GET /orders (list), POST /orders
    if #ids > (conf.max_ids or 20) then
        return 400, { message = "bola-guard: too many object ids" }
    end

    -- 3. does the caller own every one of them?
    for _, id in ipairs(ids) do
        if conf.id_pattern and not ngx.re.find(id, conf.id_pattern, "jo") then
            return 400, { message = "bola-guard: invalid object id" }
        end

        local owner, lerr = get_owner(conf, id)
        if owner == nil then
            core.log.error("bola-guard: ownership lookup failed: ", lerr)
            if not conf.fail_open then
                return 503, { message = "authorization service unavailable" }
            end
        elseif owner == false or owner ~= user then
            -- same response for "not yours" and "doesn't exist" (no enumeration)
            core.log.warn("bola-guard: DENY user=", user,
                          " type=", conf.resource_type, " id=", id)
            return conf.deny_status or 403, { message = "Forbidden" }
        end
    end
end

return _M
