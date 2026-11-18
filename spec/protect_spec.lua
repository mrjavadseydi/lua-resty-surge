local challenge = require "resty.surge.challenge"

local has_cjson = pcall(require, "cjson.safe")
if not has_cjson then
    package.preload["cjson.safe"] = function()
        return {
            array_mt = {},
            encode = function() return "{}" end,
            decode = function() return nil end,
        }
    end
end

local has_lru = pcall(require, "resty.lrucache")
if not has_lru then
    package.preload["resty.lrucache"] = function()
        local M = {}
        function M.new()
            local store = {}
            return {
                get = function(_, k) return store[k] end,
                set = function(_, k, v) store[k] = v end,
            }
        end
        return M
    end
end

local function make_dict()
    local kv, lists = {}, {}
    local d = {}
    function d:capacity() return 16 * 1024 * 1024 end
    function d:free_space() return 15 * 1024 * 1024 end
    function d:get(k) return kv[k] end
    function d:set(k, v) kv[k] = v; return true end
    function d:safe_set(k, v) kv[k] = v; return true end
    function d:add(k, v)
        if kv[k] ~= nil then return false, "exists" end
        kv[k] = v
        return true
    end
    function d:safe_add(k, v) return self:add(k, v) end
    function d:delete(k) kv[k] = nil end
    function d:incr(k, by, init)
        if kv[k] == nil then
            if init == nil then return nil, "not found" end
            kv[k] = init
        end
        kv[k] = kv[k] + by
        return kv[k]
    end
    function d:rpush(k, v)
        local l = lists[k]
        if not l then l = {}; lists[k] = l end
        l[#l + 1] = v
        return #l
    end
    function d:lpop(k)
        local l = lists[k]
        if not l or #l == 0 then return nil end
        return table.remove(l, 1)
    end
    d._lists = lists
    return d
end

local function with_surge(opts, fn)
    local saved_ngx = rawget(_G, "ngx")
    local dict = make_dict()
    local now = 1000
    local exited, printed, headers, tick_fn
    local mock_ngx = {
        ERR = 4, WARN = 5, NOTICE = 6, ERROR = -1,
        shared = { surge = dict },
        var = {},
        header = {},
        ctx = {},
        status = 200,
        now = function() return now end,
        get_phase = function() return "init_worker" end,
        log = function() end,
        sleep = function() end,
        print = function(s) printed = (printed or "") .. tostring(s or "") end,
        exit = function(code) exited = code; return code end,
        worker = {
            id = function() return 0 end,
            pid = function() return 4242 end,
            count = function() return 1 end,
            exiting = function() return false end,
        },
        timer = {
            at = function() return true end,
            every = function(_, cb) tick_fn = cb; return true end,
        },
        req = {
            http_version = function() return 1.1 end,
            raw_header = function() return "user-agent: Mozilla/5.0\r\naccept: text/html\r\n" end,
            get_headers = function() return { ["user-agent"] = "Mozilla/5.0" } end,
            get_method = function() return "GET" end,
        },
    }

    rawset(_G, "ngx", mock_ngx)
    package.loaded["resty.surge"] = nil
    package.loaded["resty.surge.log"] = nil

    local ok, err = xpcall(function()
        local surge = require "resty.surge"
        dict:set("pow:cur", "unit-test-secret-key-0123456789abcdef")
        dict:set("pow:ver", 1)
        dict:set("pow:at", now)
        surge.start(opts or { advanced = { pow_bits = 4, sample = 1, chal_ignore = 3 } })

        local function request(vars)
            exited = nil
            printed = nil
            headers = {}
            mock_ngx.header = headers
            mock_ngx.status = 200
            mock_ngx.var = vars
            surge.protect()
            return exited or 200, headers, printed
        end

        fn(surge, request, dict, function(dt)
            now = now + (dt or 0)
            if tick_fn then tick_fn(false) end
            return now
        end)
    end, debug.traceback)

    package.loaded["resty.surge"] = nil
    package.loaded["resty.surge.log"] = nil
    rawset(_G, "ngx", saved_ngx)
    if not has_cjson then package.loaded["cjson.safe"] = nil end
    if not has_lru then package.loaded["resty.lrucache"] = nil end
    if not ok then
        error(err, 0)
    end
end

local function solve(bin, now, bits)
    local token = challenge.token(bin, now, 1200, bits)
    for i = 0, 10000 do
        local n = tostring(i)
        if challenge.proof_ok(token, n, bits, now, bin, 1200) then
            return token, n
        end
    end
    error("no nonce found")
end

describe("protect request path", function()
    it("accepts a PoW proof and serves the script after a /24 escalates to block, but not for own /32", function()
        with_surge({ advanced = { pow_bits = 4, sample = 1 } }, function(surge, request)
            local client = "\10\1\2\9"
            -- /24 already moved to block while the browser was solving.
            assert(surge._publish({
                { cidr = "10.1.2.0/24", action = "block", reason = "heavy_hitter", manual = false },
            }, "attack"))

            local code, hdrs = request({
                binary_remote_addr = client,
                uri = challenge.SCRIPT_PATH,
                request_uri = challenge.SCRIPT_PATH,
                host = "victim.io",
            })
            assert(code == 200 and hdrs["Content-Type"] == "application/javascript",
                "script blocked under skippable /24: " .. tostring(code))

            local token, nonce = solve(client, 1000, 4)
            code, hdrs = request({
                binary_remote_addr = client,
                uri = "/",
                request_uri = "/?srg_pow=" .. nonce .. "&srg_ch=" .. token,
                arg_srg_pow = nonce,
                arg_srg_ch = token,
                host = "victim.io",
                scheme = "https",
            })
            assert(code == 204 and hdrs["Set-Cookie"], "proof rejected on /24 block: " .. tostring(code))
            local cookie = hdrs["Set-Cookie"]:match("^([^;]+)")

            code = request({
                binary_remote_addr = client,
                uri = "/",
                request_uri = "/",
                http_cookie = cookie,
                host = "victim.io",
            })
            assert(code == 200, "solved cookie rejected on /24 block: " .. tostring(code))

            -- Own /32 block must still reject both proof and cookie.
            assert(surge._publish({
                { cidr = "10.1.2.9/32", action = "block", reason = "heavy_hitter", manual = false },
            }, "attack"))
            code = request({
                binary_remote_addr = client,
                uri = "/",
                request_uri = "/?srg_pow=" .. nonce .. "&srg_ch=" .. token,
                arg_srg_pow = nonce,
                arg_srg_ch = token,
                http_cookie = cookie,
                host = "victim.io",
            })
            assert(code == 403, "own /32 block bypassed: " .. tostring(code))
        end)
    end)

    it("still accepts an in-flight PoW proof and script right after a host challenge clears", function()
        with_surge({ advanced = { pow_bits = 4, sample = 1 } }, function(surge, request, dict, tick)
            local client = "\10\2\3\4"
            assert(surge._publish({
                { host = "victim.io", action = "challenge", reason = "host_surge", manual = false },
            }, "attack"))
            -- Surge ends before browser finishes hashing: empty snapshot pulled on tick.
            local decisions = require "resty.surge.decisions"
            assert(dict:set("dec", decisions.encode({ mode = "normal", list = {} })))
            dict:incr("v:dec", 1, 0)
            tick(0.25)

            local token, nonce = solve(client, 1000.25, 4)
            local code, hdrs = request({
                binary_remote_addr = client,
                uri = challenge.SCRIPT_PATH,
                request_uri = challenge.SCRIPT_PATH,
                host = "victim.io",
            })
            assert(code == 200, "script 404 right after challenge cleared: " .. tostring(code))

            code, hdrs = request({
                binary_remote_addr = client,
                uri = "/checkout",
                request_uri = "/checkout?srg_pow=" .. nonce .. "&srg_ch=" .. token,
                arg_srg_pow = nonce,
                arg_srg_ch = token,
                host = "victim.io",
            })
            assert(code == 204 and hdrs["Set-Cookie"],
                "in-flight proof leaked to upstream after challenge cleared: " .. tostring(code))
        end)
    end)

    it("keeps global rps for already-blocked traffic without polluting host or fingerprint sketches", function()
        with_surge({ advanced = { pow_bits = 4, sample = 1 } }, function(surge, request, dict, tick)
            local blocked_ip = "\203\0\113\9"
            assert(surge._publish({
                { cidr = "203.0.113.9/32", action = "block", reason = "manual" },
            }, "normal"))
            for _ = 1, 20 do
                local code = request({
                    binary_remote_addr = blocked_ip,
                    uri = "/login",
                    request_uri = "/login",
                    host = "victim.io",
                })
                assert(code == 403)
            end
            tick(0.25)
            local sync = require "resty.surge.sync"
            local _, _, i4_total = sync.decode_topk(dict:get("w0:i4"))
            local h_items, _, h_total = sync.decode_topk(dict:get("w0:h"))
            local f_items, _, f_total = sync.decode_topk(dict:get("w0:f"))
            assert(i4_total == 20, "blocked traffic vanished from i4 total: " .. tostring(i4_total))
            assert(h_total == 0 and #h_items == 0, "blocked traffic polluted host sketch")
            assert(f_total == 0 and #f_items == 0, "blocked traffic polluted fp sketch")
        end)
    end)

    it("does not run HMAC verification on non-skippable blocks in attack mode", function()
        local hmac_calls = 0
        local orig_valid = challenge.valid_value
        challenge.valid_value = function(...)
            hmac_calls = hmac_calls + 1
            return orig_valid(...)
        end
        local ok, err = pcall(function()
            with_surge({ advanced = { pow_bits = 4, sample = 1 } }, function(surge, request)
                local client = "\10\9\9\9"
                assert(surge._publish({
                    { cidr = "10.9.9.9/32", action = "block", reason = "manual" },
                }, "attack"))
                local code = request({
                    binary_remote_addr = client,
                    uri = "/",
                    request_uri = "/",
                    http_cookie = "srg_pow=v1.99999.40000000000000000.4.1." .. string.rep("a", 64),
                    host = "victim.io",
                })
                assert(code == 403)
                assert(hmac_calls == 0, "ran HMAC " .. hmac_calls .. " times on manual block")
            end)
        end)
        challenge.valid_value = orig_valid
        if not ok then error(err, 0) end
    end)

    it("never admits a trusted_proxies peer into IP top-K or challenge_ignored when XFF is missing", function()
        with_surge({
            trusted_proxies = { "173.245.48.0/20" },
            advanced = { pow_bits = 4, sample = 1, chal_ignore = 3 },
        }, function(surge, request, dict)
            local proxy = string.char(173, 245, 48, 5)
            assert(surge._publish({
                { host = "victim.io", action = "challenge", reason = "host_surge", manual = false },
            }, "attack"))
            for _ = 1, 5 do
                local code = request({
                    binary_remote_addr = proxy,
                    remote_addr = "173.245.48.5",
                    uri = "/",
                    request_uri = "/",
                    host = "victim.io",
                })
                assert(code == 403)
            end
            assert(dict:lpop("ops") == nil, "trusted proxy queued for challenge_ignored block")

            -- Explicit manual block on the proxy address still applies in protect().
            assert(surge._publish({
                { cidr = "173.245.48.5/32", action = "block", reason = "manual" },
            }, "attack"))
            local code = request({
                binary_remote_addr = proxy,
                remote_addr = "173.245.48.5",
                uri = "/",
                request_uri = "/",
                host = "other.io",
            })
            assert(code == 403, "manual block did not apply: " .. tostring(code))
        end)
    end)

    it("decodes URL-encoded CIDRs in status(), rejects %00 and ::ffff:0:0/96, and drops dead i6 dim", function()
        with_surge({
            feeds = {},
            advanced = { pow_bits = 4, sample = 1 },
        }, function(surge, request, dict, tick)
            -- IPv6 request updates s6 without creating an unused w0:i6 shm key.
            local v6_client = "\32\1\13\184\0\0\0\1\0\0\0\0\0\0\0\5"
            assert(request({
                binary_remote_addr = v6_client,
                uri = "/",
                request_uri = "/",
                host = "victim.io",
            }) == 200)
            tick(0.25)
            assert(dict:get("w0:s6") ~= nil, "missing s6 flush")
            assert(dict:get("w0:i6") == nil, "dead i6 slot still flushed")

            local function post_status(vars)
                local out = ""
                ngx.status = 200
                ngx.header = {}
                ngx.var = vars
                ngx.req.get_method = function() return "POST" end
                ngx.print = function(s) out = out .. tostring(s or "") end
                surge.status()
                ngx.req.get_method = function() return "GET" end
                return ngx.status, out
            end

            -- URL-encoded IPv4 CIDR (%2F) and IPv6 CIDR (%3A, %2F) with default port on Host.
            local st = post_status({
                scheme = "https",
                http_host = "admin.test:443",
                http_origin = "https://admin.test",
                http_sec_fetch_site = "same-origin",
                arg_block = "198.51.100.0%2F24",
                arg_ttl = "120",
            })
            assert(st == 200, "rejected URL-encoded IPv4 CIDR: " .. tostring(st))

            st = post_status({
                arg_block = "2001%3Adb8%3A%3A%2F32",
                arg_ttl = "120",
            })
            assert(st == 200, "rejected URL-encoded IPv6 CIDR: " .. tostring(st))
            tick(0.25)

            st = post_status({ arg_unblock = "198.51.100.0%2F24" })
            assert(st == 200, "rejected URL-encoded unblock CIDR: " .. tostring(st))

            -- A peer worker's newly published block in shm is pulled before unblock checks box.list.
            local decisions = require "resty.surge.decisions"
            assert(dict:set("dec", decisions.encode({
                mode = "normal",
                list = { {
                    family = "v4", bits = 32, key = "\198\51\100\77",
                    action = "block", reason = "manual", manual = true,
                    until_ts = 5000, ttl = 60, incident = "srg-peer-new",
                } },
            })))
            dict:incr("v:dec", 1, 0)
            assert(post_status({ arg_unblock = "198.51.100.77" }) == 200,
                "unblock 404'd on peer worker before tick")

            -- Reject %00 NUL injection, ::ffff:0.0.0.0/96 (/0 v4), and http->https downgrade.
            assert(post_status({ arg_block = "198.51.100.1%00evil" }) == 400)
            assert(post_status({ arg_block = "::ffff:0.0.0.0/96" }) == 400)
            assert(post_status({
                scheme = "https",
                http_host = "admin.test",
                http_origin = "http://admin.test",
                arg_block = "198.51.100.1",
            }) == 403)
        end)
    end)
end)
