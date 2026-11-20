-- Compact HTTP fingerprint, computed on sampled requests and on every
-- request while a fingerprint decision is live.
--
-- The key records method, version, a fixed header set, a hash of the
-- User-Agent, the first Accept-Language tag, and whether a cookie exists.
-- The cookie value is never part of the key. HTTP/1 keeps the wire order of
-- that header set. HTTP/2 and HTTP/3 do not: raw_header() aborts those
-- requests, so the version tag changes and the order is omitted.

local bit = require "bit"
local clear = require "table.clear"
local sha = require "resty.surge.sha256"
local byte = string.byte
local find, sub, lower = string.find, string.sub, string.lower
local band, bxor, rshift = bit.band, bit.bxor, bit.rshift

local _M = {}

_M.CAP = 32

-- One letter per header so the order string stays short.
local CODE = {
    ["accept"] = "a",
    ["accept-language"] = "l",
    ["accept-encoding"] = "e",
    ["user-agent"] = "u",
    ["cookie"] = "c",
    ["referer"] = "r",
    ["connection"] = "n",
    ["sec-ch-ua"] = "h",
    ["sec-fetch-site"] = "s",
    ["sec-fetch-mode"] = "m",
    ["sec-fetch-dest"] = "d",
}

local crc_tab
local function crc_table()
    if crc_tab then
        return crc_tab
    end
    crc_tab = {}
    for i = 0, 255 do
        local c = i
        for _ = 1, 8 do
            if band(c, 1) == 1 then
                c = bxor(rshift(c, 1), 0xEDB88320)
            else
                c = rshift(c, 1)
            end
        end
        crc_tab[i + 1] = c
    end
    return crc_tab
end

function _M.crc32(s)
    local tab = crc_table()
    local c = 0xffffffff
    for i = 1, #s do
        c = bxor(rshift(c, 8), tab[band(bxor(c, byte(s, i)), 0xff) + 1])
    end
    c = bxor(c, 0xffffffff)
    if c < 0 then
        c = c + 4294967296
    end
    return c
end

-- Same IEEE CRC-32, in C. The Lua loop stays for plain-luajit specs.
if ngx and ngx.crc32_short then
    _M.crc32 = ngx.crc32_short
end

-- Header names, User-Agents, language tags and methods repeat across
-- requests, and the work on them (lower, gsub, format) is what the JIT
-- cannot compile. A client that varies them only refills the table; past
-- 1024 entries it starts over.
local function memo(fn)
    local cache, n = {}, 0
    return function(k)
        local v = cache[k]
        if v == nil then
            v = fn(k)
            if n >= 1024 then
                clear(cache)
                n = 0
            end
            cache[k] = v
            n = n + 1
        end
        return v
    end
end

local name_code = memo(function(name)
    return CODE[lower(name)] or false
end)

-- CRC-32 is affine over GF(2): a UA colliding with a benign one can be solved
-- for, not searched for, and the attacker inherits that fingerprint. Truncated
-- SHA-256 has no such structure. Still 8 hex chars, so the key layout is unchanged.
local ua_hash = memo(function(ua)
    local d = sha.sha256(ua)
    return string.format("%02x%02x%02x%02x",
        byte(d, 1), byte(d, 2), byte(d, 3), byte(d, 4))
end)

local first_lang = memo(function(s)
    s = s:match("^%s*([^,;]+)") or ""
    s = s:lower():gsub("[^a-z0-9%-]", "")
    if #s > 8 then
        s = s:sub(1, 8)
    end
    return s
end)

local clean_method = memo(function(m)
    m = m:upper():gsub("[^A-Z]", "")
    if m == "" then
        m = "GET"
    end
    if #m > 7 then
        m = m:sub(1, 7)
    end
    return m
end)

local clean_ja4 = memo(function(ja)
    ja = ja:lower():gsub("[^0-9a-z_]", "")
    if #ja > 48 then
        ja = ja:sub(1, 48)
    end
    return ja
end)

-- Scratch for parse_raw, presence and capture. Filled and consumed within one
-- call; nothing here yields, so one set per worker is enough.
local order_buf, seen_buf, fields_buf, codes_buf = {}, {}, {}, {}

-- Pure byte/plain-find cookie name check: avoids allocating Cookie substrings,
-- gmatch closures, and LuaJIT NYI pattern aborts.
local function foreign_cookie_bytes(s, from, to)
    local pos = from
    while pos <= to do
        local semi = find(s, ";", pos, true)
        local seg_end = (semi and semi <= to) and (semi - 1) or to
        local ns = pos
        while ns <= seg_end do
            local b = byte(s, ns)
            if b ~= 32 and b ~= 9 then
                break
            end
            ns = ns + 1
        end
        if ns <= seg_end then
            local ne = ns
            while ne <= seg_end do
                local b = byte(s, ne)
                if b == 61 or b == 32 or b == 9 then
                    break
                end
                ne = ne + 1
            end
            local nlen = ne - ns
            if nlen > 0 then
                -- "srg_pow" = 115, 114, 103, 95, 112, 111, 119
                if nlen ~= 7
                    or byte(s, ns) ~= 115
                    or byte(s, ns + 1) ~= 114
                    or byte(s, ns + 2) ~= 103
                    or byte(s, ns + 3) ~= 95
                    or byte(s, ns + 4) ~= 112
                    or byte(s, ns + 5) ~= 111
                    or byte(s, ns + 6) ~= 119
                then
                    return true
                end
            end
        end
        pos = seg_end + 2
    end
    return false
end

-- The challenge cookie must not change the key. A solved browser would
-- otherwise become a new fingerprint and miss the decision it just passed.
function _M.foreign_cookie(value)
    if type(value) == "table" then
        for i = 1, #value do
            if _M.foreign_cookie(value[i]) then
                return true
            end
        end
        return false
    end
    if type(value) ~= "string" or value == "" then
        return false
    end
    return foreign_cookie_bytes(value, 1, #value)
end

function _M.presence(headers)
    local codes = codes_buf
    clear(codes)
    for name, code in pairs(CODE) do
        if headers[name] ~= nil
            and (code ~= "c" or _M.foreign_cookie(headers[name]))
        then
            codes[#codes + 1] = code
        end
    end
    table.sort(codes)
    return table.concat(codes)
end

-- `raw` is the header block without the request line (raw_header(true)).
-- Walks it by index: no string per line, and a value is cut only for UA and
-- Accept-Language (Cookie is scanned in-place). Header names are short and
-- repeat, so their sub() is usually an interned hit. `out` is filled if given.
function _M.parse_raw(raw, cap, out)
    cap = cap or _M.CAP
    raw = raw or ""
    local order, seen = order_buf, seen_buf
    clear(order)
    clear(seen)
    local ua, lang, cookie
    local n, pos, len = 0, 1, #raw
    -- Plain finds and byte checks only: a pattern find is not compiled by
    -- the JIT, and that alone made this walk several microseconds.
    while pos <= len do
        local eol = find(raw, "\n", pos, true) or len + 1
        local stop = eol
        if stop > pos and byte(raw, stop - 1) == 13 then
            stop = stop - 1
        end
        if stop > pos then
            n = n + 1
            if n > cap then
                break
            end
            local colon = find(raw, ":", pos, true)
            if colon and colon > pos and colon < stop then
                local code = name_code(sub(raw, pos, colon - 1)) or nil
                if (code == "u" and not ua) or (code == "l" and not lang)
                    or (code == "c" and not cookie)
                then
                    local vs = colon + 1
                    while vs < stop do
                        local b = byte(raw, vs)
                        if b ~= 32 and b ~= 9 and b ~= 11 and b ~= 12 then
                            break
                        end
                        vs = vs + 1
                    end
                    if code == "u" then
                        ua = sub(raw, vs, stop - 1)
                    elseif code == "l" then
                        lang = sub(raw, vs, stop - 1)
                    elseif foreign_cookie_bytes(raw, vs, stop - 1) then
                        cookie = true
                    else
                        -- A Cookie line holding only srg_pow is not in the
                        -- order either, or the solve still changes the key.
                        code = nil
                    end
                end
                if code and not seen[code] then
                    seen[code] = true
                    order[#order + 1] = code
                end
            end
        end
        pos = eol + 1
    end
    out = out or {}
    out.ordered = true
    out.order = table.concat(order)
    out.ua = ua
    out.lang = lang
    out.cookie = cookie and true or false
    return out
end

function _M.short(key)
    return string.format("%08x", _M.crc32(key or ""))
end

function _M.build(fields)
    fields = fields or {}
    local method = clean_method(fields.method or "GET")
    local http = fields.http or "11"
    local seq = fields.ordered and (fields.order or "") or (fields.presence or "")
    local tag = fields.ordered and "1" or "2"
    local ja = ""
    if type(fields.ja4) == "string" and fields.ja4 ~= "" then
        ja = clean_ja4(fields.ja4)
    end
    local lang = type(fields.lang) == "string" and first_lang(fields.lang) or ""
    local key = tag .. method .. http .. seq .. ua_hash(fields.ua or "")
        .. lang .. (fields.cookie and "1" or "0") .. ja
    return key
end

local function one(v)
    if type(v) == "table" then
        return v[1]
    end
    return v
end

-- Reads headers. Callers keep it to sampled requests unless a fingerprint
-- decision is live.
function _M.capture()
    local ver = ngx.req.http_version() or 0
    local http = "09"
    if ver >= 3 then
        http = "30"
    elseif ver >= 2 then
        http = "20"
    elseif ver >= 1.1 then
        http = "11"
    elseif ver >= 1 then
        http = "10"
    end
    local fields = fields_buf
    clear(fields)
    if ver > 0 and ver < 2 then
        _M.parse_raw(ngx.req.raw_header(true), _M.CAP, fields)
    else
        local h = ngx.req.get_headers(_M.CAP) or {}
        fields.ordered = false
        fields.presence = _M.presence(h)
        fields.ua = one(h["user-agent"])
        fields.lang = one(h["accept-language"])
        fields.cookie = _M.foreign_cookie(h["cookie"])
    end
    fields.method = ngx.req.get_method()
    fields.http = http
    local ctx = ngx.ctx
    if ctx and type(ctx.ja4) == "string" then
        fields.ja4 = ctx.ja4
    end
    return _M.build(fields)
end

return _M
