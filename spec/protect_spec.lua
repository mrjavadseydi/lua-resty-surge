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

    it("reuses pass_cache across /24 neighbors without re-running HMAC", function()
        local hmac_calls = 0
        local orig_valid = challenge.valid_value
        challenge.valid_value = function(...)
            hmac_calls = hmac_calls + 1
            return orig_valid(...)
        end
        local ok, err = pcall(function()
            with_surge({ advanced = { pow_bits = 4, sample = 1 } }, function(surge, request)
                assert(surge._publish({
                    { host = "victim.io", action = "challenge", reason = "host_surge", manual = false },
                }, "attack"))
                local cookie = "srg_pow=" .. challenge.issue(
                    "\10\1\2\9", 1000, 1200, 4, 1, "unit-test-secret-key-0123456789abcdef")

                local code = request({
                    binary_remote_addr = "\10\1\2\9",
                    uri = "/",
                    request_uri = "/",
                    http_cookie = cookie,
                    host = "victim.io",
                })
                assert(code == 200 and hmac_calls == 1,
                    "expected 200 and 1 HMAC on first client, got " .. tostring(code) .. "/" .. hmac_calls)

                -- Another host in the same /24 shares the cached subnet verification.
                code = request({
                    binary_remote_addr = "\10\1\2\42",
                    uri = "/",
                    request_uri = "/",
                    http_cookie = cookie,
                    host = "victim.io",
                })
                assert(code == 200 and hmac_calls == 1,
                    "expected pass_cache /24 hit without extra HMAC, got " .. tostring(code) .. "/" .. hmac_calls)

                -- A host in another /24 misses the prefix check and is rejected.
                code = request({
                    binary_remote_addr = "\10\1\3\42",
                    uri = "/",
                    request_uri = "/",
                    http_cookie = cookie,
                    host = "victim.io",
                })
                assert(code == 403 and hmac_calls == 2,
                    "expected 403 and re-verification on different /24, got " .. tostring(code) .. "/" .. hmac_calls)
            end)
        end)
        challenge.valid_value = orig_valid
        if not ok then error(err, 0) end
    end)

    it("preserves full decision fields for on_block on 429 limit responses", function()
        local seen
        with_surge({
            api = { "/api/" },
            on_block = function(dec) seen = dec end,
            advanced = { pow_bits = 4, sample = 1, limit_rps = 1, gcra_burst = 1 },
        }, function(surge, request)
            assert(surge._publish({
                { host = "victim.io", action = "challenge", reason = "host_surge", manual = false },
            }, "attack"))
            assert(request({
                binary_remote_addr = "\10\2\3\4",
                uri = "/api/items",
                request_uri = "/api/items",
                host = "victim.io",
            }) == 200)
            local code = request({
                binary_remote_addr = "\10\2\3\4",
                uri = "/api/items",
                request_uri = "/api/items",
                host = "victim.io",
            })
            assert(code == 429, "expected 429, got " .. tostring(code))
            assert(seen and seen.family == "host" and seen.key == "victim.io",
                "on_block lost decision identity on 429")
            assert(seen.reason == "host_surge" and seen.action == "challenge" and seen.incident,
                "on_block lost decision metadata on 429")
        end)
    end)

    it("early() aborts blocked peers before calling ja4.capture()", function()
        local ja4 = require "resty.surge.ja4"
        local saved_ssl_mod = package.loaded["ngx.ssl"]
        local saved_ssl_pre = package.preload["ngx.ssl"]
        local orig_avail = ja4.available
        local orig_capture = ja4.capture
        local peer_raw = "\203\0\113\50"
        local capture_calls = 0

        package.loaded["ngx.ssl"] = nil
        package.preload["ngx.ssl"] = function()
            return {
                raw_client_addr = function() return peer_raw, "inet" end,
            }
        end
        ja4.available = function() return true end
        ja4.capture = function()
            capture_calls = capture_calls + 1
            return "t13d010100_aaaabbbbcccc_ddddeeeeffff"
        end

        local ok, err = pcall(function()
            with_surge({ advanced = { pow_bits = 4, sample = 1 } }, function(surge)
                assert(surge._publish({
                    { cidr = "203.0.113.50/32", action = "block", reason = "manual" },
                }, "normal"))

                ngx.ctx = {}
                local rc = surge.early()
                assert(rc == ngx.ERROR, "expected blocked handshake to abort: " .. tostring(rc))
                assert(capture_calls == 0, "called ja4.capture on blocked peer " .. capture_calls .. " times")
                assert(ngx.ctx.ja4 == nil, "set ngx.ctx.ja4 on blocked peer")

                peer_raw = "\203\0\113\51"
                ngx.ctx = {}
                rc = surge.early()
                assert(rc == nil, "allowed peer aborted")
                assert(capture_calls == 1, "expected 1 ja4.capture for allowed peer")
                assert(ngx.ctx.ja4 == "t13d010100_aaaabbbbcccc_ddddeeeeffff")
            end)
        end)

        ja4.available = orig_avail
        ja4.capture = orig_capture
        package.loaded["ngx.ssl"] = saved_ssl_mod
        package.preload["ngx.ssl"] = saved_ssl_pre
        if not ok then error(err, 0) end
    end)

    it("suppresses 1 Hz snapshot republishes until half an automatic decision TTL elapses", function()
        with_surge({
            advanced = {
                tick = 1, warmup = 2, ttl_base = 60, cooldown = 30,
                consecutive = 1, min_rps = 10, min_key_rps = 5,
                host_share_rise = 0.2, abs_share = 0.5, multiplier = 10,
                confidence_skip = 0.5, sample = 1, pow_bits = 4, chal_ignore = 0,
            },
        }, function(surge, request, dict, tick)
            local orig_raw = ngx.req.raw_header
            local cur_id = 0
            ngx.req.raw_header = function()
                return "user-agent: Bot/" .. cur_id .. "\r\naccept: text/html\r\n"
            end
            local ok, err = pcall(function()
                local function send(host, n, offset)
                    for i = 1, n do
                        local id = i + (offset or 0)
                        cur_id = id
                        request({
                            binary_remote_addr = string.char(10, id % 256, math.floor(id / 256) % 256, 1),
                            uri = "/p/" .. id,
                            request_uri = "/p/" .. id,
                            host = host,
                        })
                    end
                end

                -- Warm up steady baseline across a.io and b.io.
                for t = 1, 3 do
                    local n = (t % 2 == 0) and 20 or 30
                    send("a.io", n, t * 100)
                    send("b.io", n, t * 100 + 50)
                    tick(1)
                end
                local v_before = dict:get("v:dec") or 0

                -- Sudden spike on victim.io climbs limit -> challenge on ticks 1..2.
                send("victim.io", 200, 1000)
                tick(1)
                send("victim.io", 200, 1200)
                tick(1)
                local v_pub = dict:get("v:dec") or 0
                assert(v_pub > v_before, "expected automatic host decision publish")

                -- Ongoing identical surge ticks before half TTL (30s) must not republish.
                for i = 1, 20 do
                    send("victim.io", 200, 1400 + i * 200)
                    tick(1)
                    assert(dict:get("v:dec") == v_pub,
                        "republished prematurely at +" .. i .. "s (v:dec=" .. tostring(dict:get("v:dec")) .. ")")
                end

                -- Once remaining published TTL drops below 0.5 * ttl_base (30s), republish refreshes it.
                for _ = 1, 12 do
                    send("victim.io", 200, 6000)
                    tick(1)
                end
                assert(dict:get("v:dec") > v_pub,
                    "did not refresh decision after half TTL elapsed")
            end)
            ngx.req.raw_header = orig_raw
            if not ok then error(err, 0) end
        end)
    end)
end)
