local analyzer = require "resty.surge.analyzer"
local baseline = require "resty.surge.baseline"

local function params()
    return {
        tick = 0.25,
        half_life = 20,
        k_elev = 3,
        k_attack = 5,
        min_rps = 20,
        abs_share = 0.05,
        multiplier = 10,
        consecutive = 2,
        ttl_base = 60,
        ttl_max = 600,
        cooldown = 30,
        warmup = 0,
        max_growth_per_hour = 5,
        min_key_rps = 5,
        limit_rps = 80,
        entropy_drop = 0.2,
        entropy_rise = 0.2,
        confidence_skip = 0.99,
        challenge_ready = true,
    }
end

local attacker = "\10\0\0\9"
local nat = "\10\1\2\3"

local function quiet()
    return {
        i4 = {
            [attacker] = { key = attacker, count = 1, error = 0 },
            [nat] = { key = nat, count = 30, error = 0 },
        },
        i6 = {}, s4 = {}, s6 = {},
        u = { ["/"] = { key = "/", count = 100, error = 0 } },
        _totals = { i4 = 100, i6 = 0, s4 = 0, s6 = 0, u = 100 },
    }
end

local function flood()
    return {
        i4 = {
            [attacker] = { key = attacker, count = 8000, error = 0 },
            [nat] = { key = nat, count = 30, error = 0 },
        },
        i6 = {}, s4 = {}, s6 = {},
        u = { ["/login"] = { key = "/login", count = 8030, error = 0 } },
        _totals = { i4 = 10000, i6 = 0, s4 = 0, s6 = 0, u = 8030 },
    }
end

local function absent()
    return {
        i4 = { [nat] = { key = nat, count = 30, error = 0 } },
        i6 = {}, s4 = {}, s6 = {},
        u = { ["/"] = { key = "/", count = 100, error = 0 } },
        _totals = { i4 = 100, i6 = 0, s4 = 0, s6 = 0, u = 100 },
    }
end

local function empty()
    return {
        i4 = {}, i6 = {}, s4 = {}, s6 = {}, u = {},
        _totals = { i4 = 0, i6 = 0, s4 = 0, s6 = 0, u = 0 },
    }
end

local function find(list, key, action)
    for i = 1, #list do
        if list[i].key == key and (not action or list[i].action == action) then
            return list[i]
        end
    end
end

local function reach_block(ctx, now)
    for _ = 1, 40 do
        now = now + 0.25
        analyzer.run(ctx, quiet(), now, nil)
    end
    local snap
    for _ = 1, 8 do
        now = now + 0.25
        snap = analyzer.run(ctx, flood(), now, nil)
        if find(snap.list, attacker, "block") then
            return snap, now
        end
    end
    return snap, now
end

-- Twenty sites share the node. victim.io is 1% of normal traffic.
local function sites(victim_count)
    local h = {}
    local total = 0
    for i = 1, 19 do
        local name = "site" .. i .. ".io"
        local n = i == 1 and 400 or 30
        h[name] = { key = name, count = n, error = 0 }
        total = total + n
    end
    h["victim.io"] = { key = "victim.io", count = victim_count, error = 0 }
    total = total + victim_count
    -- A spread botnet: no ip or subnet is heavy, so i4 carries only the total.
    return {
        i4 = { [nat] = { key = nat, count = 30, error = 0 } },
        i6 = {}, s4 = {}, s6 = {},
        u = { ["/"] = { key = "/", count = total, error = 0 } },
        h = h,
        _totals = { i4 = total, i6 = 0, s4 = 0, s6 = 0, u = total, h = total },
    }
end

local function spread(n)
    local traffic = empty()
    for i = 1, n do
        local ip = string.char(10, i, 0, 1)
        traffic.i4[ip] = { count = 960 / n }
        traffic.s4[ip:sub(1, 3)] = { count = 960 / n }
        traffic.u["/page" .. i] = { count = 960 / n }
    end
    traffic._totals = { i4 = 960, s4 = 960, u = 960 }
    return traffic
end

describe("analyzer", function()
    it("does not read sampling noise in a steady mix as an entropy attack", function()
        -- 600 rps at 1/16: nine sampled requests a tick, each counted 16 times.
        math.randomseed(7)
        local p = params()
        p.warmup = 30
        local ctx = analyzer.new(p)
        local now = 1000
        for t = 1, 2400 do
            local w = empty()
            for _ = 1, 9 do
                local ip = string.char(10, 2, math.random(0, 255), math.random(0, 255))
                local path = "/p" .. math.floor(50 ^ math.random())
                w.i4[ip] = { key = ip, count = 16, error = 0 }
                local e = w.u[path]
                if e then
                    e.count = e.count + 16
                else
                    w.u[path] = { key = path, count = 16, error = 0 }
                end
            end
            w._totals = { i4 = 150, i6 = 0, s4 = 0, s6 = 0, u = 150 }
            w._samples = { i4 = 9, u = 9 }
            now = now + 0.25
            local snap = analyzer.run(ctx, w, now, nil)
            assert(snap.mode ~= "attack", "attack at tick " .. t)
        end
    end)

    it("does not learn empty entropy windows before delayed steady traffic", function()
        local p = require("resty.surge.presets").copy("balanced")
        local ctx = analyzer.new(p)
        -- Idle for longer than warmup, then traffic.
        local idle = math.ceil(p.warmup / p.tick) + 5
        for i = 0, idle do
            analyzer.run(ctx, empty(), 1000 + i * p.tick)
        end
        for _, dim in ipairs({ "s4", "s6", "u", "f" }) do
            assert(ctx.entropy[dim]:mean() == nil, dim .. " learned empty traffic")
        end

        local traffic = spread(10)
        local snap
        for i = 1, 800 do
            snap = analyzer.run(ctx, traffic, 1000 + (idle + i) * p.tick,
                snap and snap.list)
            assert(snap.mode == "normal", "steady traffic entered " .. snap.mode)
            assert(#snap.list == 0, "steady traffic received a decision")
        end
        assert(not snap.warming)
        assert(ctx.entropy.s4:mean() > 0.9)
        assert(ctx.entropy.u:mean() > 0.9)
    end)

    it("does not judge entropy against one odd window after a reload", function()
        local p = require("resty.surge.presets").copy("balanced")
        local ctx = analyzer.new(p)
        local now = 1000
        for _ = 1, math.ceil(p.warmup / p.tick) + 10 do
            now = now + p.tick
            analyzer.run(ctx, spread(10), now)
        end
        -- Reload: the rate baseline is restored, the entropy trackers are new.
        local fresh = analyzer.new(p)
        baseline.restore(fresh.baseline, baseline.snapshot(ctx.baseline), now)
        now = now + p.tick
        local snap = analyzer.run(fresh, spread(1), now)
        assert(not snap.warming)
        for _ = 1, 40 do
            now = now + p.tick
            snap = analyzer.run(fresh, spread(10), now, snap.list)
            assert(snap.mode == "normal", "odd first window led to " .. snap.mode)
        end
    end)

    it("does not challenge steady sites after an empty startup tick", function()
        local p = require("resty.surge.presets").copy("balanced")
        local ctx = analyzer.new(p)
        analyzer.run(ctx, empty(), 1000)
        local snap
        for i = 1, 500 do
            snap = analyzer.run(ctx, sites(10), 1000 + i * p.tick,
                snap and snap.list)
            assert(snap.mode == "normal", "steady sites entered " .. snap.mode)
            assert(#snap.list == 0, "steady sites received a decision")
        end
        assert(not snap.warming)
        assert(snap.mean > 1000, "baseline stayed near zero: " .. snap.mean)
    end)

    it("still applies the warmup hard cap when first traffic arrives late", function()
        local p = require("resty.surge.presets").copy("balanced")
        local ctx = analyzer.new(p)
        analyzer.run(ctx, empty(), 1000)
        analyzer.run(ctx, empty(), 1000 + p.warmup + 1)
        local snap = analyzer.run(ctx, flood(), 1000 + p.warmup + 2)
        assert(snap.warming, "idle time used up calibration warmup")
        assert(find(snap.list, attacker, "limit"), "first flood missed the hard cap")
    end)

    it("challenges the flooded site, never blocks it, and leaves the others", function()
        local ctx = analyzer.new(params())
        local now = 0
        for _ = 1, 80 do
            now = now + 0.25
            local snap = analyzer.run(ctx, sites(10), now, nil)
            assert(#snap.list == 0)
        end
        local seen = {}
        local snap
        for _ = 1, 12 do
            now = now + 0.25
            snap = analyzer.run(ctx, sites(8000), now, snap and snap.list)
            assert(snap.mode ~= "normal")
            local rec = find(snap.list, "victim.io")
            if rec then
                seen[rec.action] = true
                assert(rec.family == "host")
                assert(rec.reason == "host_surge")
                assert(rec.uri == nil)
                assert(rec.message:find("victim.io", 1, true))
                assert(rec.rate >= 20)
            end
            assert(find(snap.list, "site1.io") == nil)
            assert(find(snap.list, "site2.io") == nil)
        end
        assert(seen.limit, "no limit stage")
        assert(seen.challenge, "no challenge stage")
        assert(not seen.block, "a whole site was blocked")
    end)

    it("keeps proposed host and IP actions visible in dry run", function()
        local ctx = analyzer.new(params())
        ctx.dry_run = true
        local now = 0
        for _ = 1, 80 do
            now = now + 0.25
            analyzer.run(ctx, sites(10), now, nil)
        end
        local seen = {}
        for _ = 1, 8 do
            now = now + 0.25
            local snap = analyzer.run(ctx, sites(8000), now, nil)
            local rec = find(snap.list, "victim.io")
            if rec then seen[rec.action] = true end
        end
        assert(seen.limit and seen.challenge)
        local ip_ctx = analyzer.new(params())
        ip_ctx.dry_run = true
        local snap = reach_block(ip_ctx, 0)
        assert(find(snap.list, attacker, "block"))
    end)

    it("restores share history during an attack without challenging an unchanged site", function()
        local p = require("resty.surge.presets").copy("balanced")
        local function traffic(a, b)
            return {i4={}, h={ ["steady.test"]={count=a}, ["flooded.test"]={count=b} },
                _totals={i4=a+b, h=a+b}}
        end
        local ctx = analyzer.new(p, "old-")
        local now, snap = 1000
        for _ = 1, 600 do
            now = now + p.tick
            snap = analyzer.run(ctx, traffic(200, 50), now, snap and snap.list)
        end
        for _ = 1, 8 do
            now = now + p.tick
            snap = analyzer.run(ctx, traffic(200, 200), now, snap.list)
        end
        assert(snap.mode == "attack")
        assert(not find(snap.list, "steady.test"))
        local fresh = analyzer.new(p, "new-")
        analyzer.restore(fresh, analyzer.snapshot(ctx), now)
        for _ = 1, 8 do
            now = now + p.tick
            snap = analyzer.run(fresh, traffic(200, 200), now, snap.list)
            assert(not find(snap.list, "steady.test"))
        end
        assert(find(snap.list, "flooded.test", "challenge"))
    end)

    it("recalibrates shares when restoring an older rate-only snapshot", function()
        local p = require("resty.surge.presets").copy("balanced")
        local ctx = analyzer.new(p)
        analyzer.restore(ctx, {baseline={mean=1000,var=0,mode="attack",seeded=true,
            started_at=0,updated_at=1000}}, 1000)
        local snap = analyzer.run(ctx, sites(8000), 1000)
        assert(snap.warming and #snap.list == 0)
    end)

    it("does not reuse an adopted incident ID in a new leader", function()
        local ctx = analyzer.new(params(), "new-")
        local previous = {{family="v4",bits=32,key=nat,action="block",
            reason="heavy_hitter",incident="srg-1",until_ts=2000,ttl=600}}
        baseline.restore(ctx.baseline, {mean=400,var=0,mode="attack",seeded=true,
            started_at=0,updated_at=1000}, 1000)
        local snap = analyzer.run(ctx, flood(), 1000, previous)
        local old = assert(find(snap.list, nat))
        local new = assert(find(snap.list, attacker))
        assert(old.incident == "srg-1")
        assert(new.incident ~= old.incident)
        assert(new.incident:find("srg-new-", 1, true) == 1)
    end)

    it("blocks a flood and leaves a steady NAT alone", function()
        local ctx = analyzer.new(params())
        local now = 0
        for _ = 1, 80 do
            now = now + 0.25
            analyzer.run(ctx, quiet(), now, nil)
        end
        assert(ctx.baseline.mode == "normal")

        local stages = {}
        for _ = 1, 6 do
            now = now + 0.25
            local snap = analyzer.run(ctx, flood(), now, nil)
            local rec = find(snap.list, attacker)
            stages[#stages + 1] = rec and rec.action or "none"
            assert(find(snap.list, nat, "block") == nil)
            assert(find(snap.list, nat, "limit") == nil)
            assert(snap.mode == "attack")
            if rec then
                assert(rec.uri == "/login")
                assert(rec.reason == "heavy_hitter")
                assert(rec.message:find("10.0.0.9", 1, true))
            end
        end
        local joined = table.concat(stages, ",")
        assert(joined:find("limit", 1, true), "stages " .. joined)
        assert(joined:find("block", 1, true), "stages " .. joined)
    end)

    it("does not turn a URI into a decision by itself", function()
        local ctx = analyzer.new(params())
        local now = 0
        for _ = 1, 40 do
            now = now + 0.25
            local snap = analyzer.run(ctx, quiet(), now, nil)
            for i = 1, #snap.list do
                assert(snap.list[i].key ~= "/")
            end
        end
    end)

    it("keeps a block for its ttl after the ip leaves the top-k", function()
        local ctx = analyzer.new(params())
        local snap, now = reach_block(ctx, 0)
        local held = find(snap.list, attacker, "block")
        assert(held, "flood did not reach block")
        assert(held.until_ts)
        local quiet_snap = analyzer.run(ctx, absent(), now + 1, snap.list)
        local still = find(quiet_snap.list, attacker, "block")
        assert(still, "block dropped while ttl remained")
        assert(still.incident == held.incident)

        local fresh = analyzer.new(params())
        local adopted = analyzer.run(fresh, absent(), now + 1, snap.list)
        assert(find(adopted.list, attacker, "block"),
            "a new leader dropped the published block")
    end)

    it("does not put a block back after the snapshot drops it", function()
        local ctx = analyzer.new(params())
        local snap, now = reach_block(ctx, 0)
        assert(find(snap.list, attacker, "block"))
        local gone = analyzer.run(ctx, absent(), now + 1, {})
        assert(find(gone.list, attacker, "block") == nil)
        local later = analyzer.run(ctx, absent(), now + 2, {})
        assert(find(later.list, attacker) == nil)
    end)

    it("keeps a manual block that arrived in the snapshot", function()
        local ctx = analyzer.new(params())
        local manual = {
            family = "v4",
            bits = 32,
            key = attacker,
            action = "block",
            reason = "manual",
            message = "operator",
            ttl = 600,
            until_ts = 5000,
            manual = true,
            incident = "srg-manual",
        }
        local snap = analyzer.run(ctx, flood(), 100, { manual })
        local rec = find(snap.list, attacker, "block")
        assert(rec)
        assert(rec.manual == true)
        assert(rec.incident == "srg-manual")
        assert(rec.reason == "manual")
        local later = analyzer.run(ctx, absent(), 200, snap.list)
        rec = find(later.list, attacker, "block")
        assert(rec and rec.manual == true)
    end)

    it("requires consecutive ticks again after a block expires", function()
        local ctx = analyzer.new(params())
        local snap, _ = reach_block(ctx, 0)
        local held = find(snap.list, attacker, "block")
        assert(held and held.until_ts)
        local again = analyzer.run(ctx, flood(), held.until_ts + 1, snap.list)
        local rec = find(again.list, attacker)
        assert(rec, "expected the first returning tick to be recorded")
        assert(rec.action == "observe", "returned as " .. tostring(rec.action))
    end)

    it("limits a single hot ipv4 during warmup", function()
        local p = params()
        p.warmup = 500
        p.hard_ip_rps = 1000
        local ctx = analyzer.new(p)
        local window = flood()
        window.s4 = { ["\10\0\0"] = { key = "\10\0\0", count = 8000, error = 0 } }
        window._totals.s4 = 8000
        local snap = analyzer.run(ctx, window, 10, nil)
        assert(ctx.baseline.warming == true)
        local rec = find(snap.list, attacker)
        assert(rec and rec.action == "limit", rec and rec.action)
        assert(rec.reason == "hard_ip")
        assert(find(snap.list, nat) == nil)
        assert(find(snap.list, "\10\0\0") == nil)
        snap = analyzer.run(ctx, window, 10.25, nil)
        rec = find(snap.list, attacker)
        assert(rec.action == "limit")

        local mild = analyzer.new(p)
        local quiet_snap = analyzer.run(mild, quiet(), 10, nil)
        assert(mild.baseline.warming == true)
        assert(#quiet_snap.list == 0)
    end)

    it("drops idle share and state entries after one half-life", function()
        local ctx = analyzer.new(params())
        local now = 100
        local merged = empty()
        merged._totals.i4 = 100
        for i = 1, 40 do
            local key = string.char(10, 0, i, 1)
            merged.i4[key] = { key = key, count = 1, error = 0 }
        end
        analyzer.run(ctx, merged, now, nil)
        local shares = 0
        for _ in pairs(ctx.shares) do
            shares = shares + 1
        end
        assert(shares == 40)
        analyzer.run(ctx, empty(), now + 21, nil)
        shares = 0
        for _ in pairs(ctx.shares) do
            shares = shares + 1
        end
        assert(shares == 0, "shares left " .. shares)
        local states = 0
        for _ in pairs(ctx.states) do
            states = states + 1
        end
        assert(states == 0)

        local live = analyzer.new(params())
        local snap
        snap, now = reach_block(live, now)
        assert(find(snap.list, attacker, "block"))
        analyzer.run(live, absent(), now + 21, snap.list)
        local kept = false
        for _, st in pairs(live.states) do
            if st.stage == "block" then
                kept = true
            end
        end
        assert(kept, "an unexpired block was discarded")
    end)

    it("can block a fingerprint and skip challenge on an api path", function()
        local p = params()
        p.api_prefixes = { "/api/" }
        local ctx = analyzer.new(p)
        local fp = "2GET20au00000000en1"
        local function window(heavy)
            local n = heavy and 900 or 1
            local other = heavy and 10 or 99
            return {
                i4 = { [nat] = { key = nat, count = 20, error = 0 } },
                i6 = {}, s4 = {}, s6 = {},
                f = {
                    [fp] = { key = fp, count = n, error = 0 },
                    ["2GET20x"] = { key = "2GET20x", count = other, error = 0 },
                },
                u = { ["/api/login"] = { key = "/api/login", count = n, error = 0 } },
                _totals = {
                    i4 = 100, i6 = 0, s4 = 0, s6 = 0,
                    f = n + other, u = n,
                },
            }
        end
        local now = 0
        for _ = 1, 6 do
            now = now + 0.25
            analyzer.run(ctx, window(false), now, nil)
        end
        local saw_block = false
        for _ = 1, 8 do
            now = now + 0.25
            local snap = analyzer.run(ctx, window(true), now, nil)
            for i = 1, #snap.list do
                local rec = snap.list[i]
                assert(rec.key ~= "/api/login")
                if rec.key == fp and rec.family == "fp" then
                    assert(rec.action ~= "challenge")
                    if rec.action == "block" then
                        saw_block = true
                    end
                end
            end
        end
        assert(saw_block, "fingerprint was not blocked")
    end)

    it("learns fingerprint entropy from elevated traffic and can leave attack", function()
        local p = params()
        p.min_rps = 0
        p.cooldown = 1
        p.entropy_drop = 0.2
        p.entropy_rise = 0.2
        local ctx = analyzer.new(p)
        -- sigma = 100, so 400 rps is normal, 800 is elevated, 900 is attack.
        baseline.restore(ctx.baseline, {
            mean = 400, var = 10000, mode = "normal", seeded = true,
            started_at = 0, updated_at = 0,
        }, 0)
        local chrome = "1GET11chrome"
        local function rates(ip_n, fps)
            local f, ftotal = {}, 0
            for k, n in pairs(fps) do
                f[k] = { key = k, count = n, error = 0 }
                ftotal = ftotal + n
            end
            return {
                i4 = { [nat] = { key = nat, count = ip_n, error = 0 } },
                i6 = {}, s4 = {}, s6 = {},
                f = f,
                u = { ["/"] = { key = "/", count = ip_n, error = 0 } },
                _totals = {
                    i4 = ip_n, i6 = 0, s4 = 0, s6 = 0, f = ftotal, u = ip_n,
                },
            }
        end
        local function mixed()
            return rates(200, {
                [chrome] = 40, otherb = 40, otherc = 40, otherd = 40, othere = 40,
            })
        end
        local now = 10
        for _ = 1, 4 do
            now = now + 0.25
            local snap = analyzer.run(ctx, rates(100, {}), now, nil)
            assert(snap.mode == "normal", snap.mode)
        end
        assert(ctx.entropy.f:mean() == nil)

        for _ = 1, 6 do
            now = now + 0.25
            local snap = analyzer.run(ctx, mixed(), now, nil)
            assert(snap.mode ~= "attack", snap.mode)
            assert(find(snap.list, chrome, "limit") == nil)
            assert(find(snap.list, chrome, "block") == nil)
            assert(find(snap.list, chrome, "challenge") == nil)
        end
        assert(ctx.entropy.f:mean() > 0.5, tostring(ctx.entropy.f:mean()))

        local entered = false
        for _ = 1, 6 do
            now = now + 0.25
            local snap = analyzer.run(ctx, rates(200, {
                [chrome] = 20, botkit = 180,
            }), now, nil)
            if snap.mode == "attack" then
                entered = true
            end
        end
        assert(entered, "fingerprint collapse did not enter attack")
        assert(ctx.entropy.f:mean() > 0.5)

        local left = false
        for _ = 1, 8 do
            now = now + 0.25
            local snap = analyzer.run(ctx, mixed(), now, nil)
            if snap.mode ~= "attack" then
                left = true
                break
            end
        end
        assert(left, "stuck in attack above min_rps")
    end)

    it("remembers a minority fingerprint first seen during attack", function()
        local p = params()
        p.min_rps = 0
        local ctx = analyzer.new(p)
        baseline.restore(ctx.baseline, {
            mean = 400, var = 10000, mode = "attack", seeded = true,
            started_at = 0, updated_at = 0,
        }, 0)
        local chrome = "1GET11chrome"
        local bot = "1GET11botkit"
        local function window()
            return {
                i4 = { [nat] = { key = nat, count = 10000, error = 0 } },
                i6 = {}, s4 = {}, s6 = {},
                f = {
                    [chrome] = { key = chrome, count = 20, error = 0 },
                    [bot] = { key = bot, count = 80, error = 0 },
                },
                u = { ["/"] = { key = "/", count = 10000, error = 0 } },
                _totals = { i4 = 10000, i6 = 0, s4 = 0, s6 = 0, f = 100, u = 10000 },
            }
        end
        local now = 100
        local bot_hit = false
        for _ = 1, 4 do
            now = now + 0.25
            local snap = analyzer.run(ctx, window(), now, nil)
            assert(snap.mode == "attack", snap.mode)
            assert(find(snap.list, chrome, "limit") == nil)
            assert(find(snap.list, chrome, "challenge") == nil)
            assert(find(snap.list, chrome, "block") == nil)
            local rec = find(snap.list, bot)
            if rec and rec.action ~= "observe" then
                bot_hit = true
            end
        end
        assert(bot_hit, "majority fingerprint was not escalated")
    end)

    it("judges an attack at warmup end against the shares warmup learned", function()
        local p = params()
        p.warmup = 5
        local ctx = analyzer.new(p)
        local now = 0
        for _ = 1, 20 do
            now = now + 0.25
            analyzer.run(ctx, sites(10), now, nil)
        end
        assert(ctx.baseline.warming)
        -- Every site twenty times busier: the rate says attack, no share moved.
        local big = sites(10)
        for _, dim in ipairs({ "i4", "u", "h" }) do
            for _, e in pairs(big[dim]) do
                e.count = e.count * 20
            end
            big._totals[dim] = big._totals[dim] * 20
        end
        local snap
        for _ = 1, 12 do
            now = now + 0.25
            snap = analyzer.run(ctx, big, now, snap and snap.list)
        end
        assert(snap.mode == "attack", snap.mode)
        assert(#snap.list == 0, "steady keys judged against 0: " .. #snap.list)
    end)

    it("ends a site decision when the surge ends, not a ttl later", function()
        local p = params()
        p.ttl_base = 600
        p.ttl_max = 600
        p.cooldown = 5
        local ctx = analyzer.new(p)
        local now = 0
        local snap
        for _ = 1, 80 do
            now = now + 0.25
            snap = analyzer.run(ctx, sites(10), now, snap and snap.list)
        end
        for _ = 1, 12 do
            now = now + 0.25
            snap = analyzer.run(ctx, sites(8000), now, snap and snap.list)
        end
        assert(find(snap.list, "victim.io"), "no site decision")
        -- A little under the baseline, so the rate is plainly normal again.
        for _ = 1, 120 do
            now = now + 0.25
            snap = analyzer.run(ctx, sites(5), now, snap and snap.list)
            if snap.mode == "normal" then
                break
            end
        end
        assert(snap.mode == "normal", snap.mode)
        now = now + 0.25
        snap = analyzer.run(ctx, sites(5), now, snap.list)
        assert(find(snap.list, "victim.io") == nil, "site decision outlived the surge")
    end)

    it("ends a site decision when the surge ends even if the site goes completely idle", function()
        local p = params()
        p.ttl_base = 600
        p.ttl_max = 600
        p.cooldown = 5
        local ctx = analyzer.new(p)
        local now = 0
        local snap
        for _ = 1, 80 do
            now = now + 0.25
            snap = analyzer.run(ctx, sites(10), now, snap and snap.list)
        end
        for _ = 1, 12 do
            now = now + 0.25
            snap = analyzer.run(ctx, sites(8000), now, snap and snap.list)
        end
        assert(find(snap.list, "victim.io", "challenge"), "no site challenge")
        -- Traffic stops completely (empty window): victim.io is absent from merged.h.
        for _ = 1, 120 do
            now = now + 0.25
            snap = analyzer.run(ctx, empty(), now, snap and snap.list)
            if snap.mode == "normal" then
                break
            end
        end
        assert(snap.mode == "normal", snap.mode)
        assert(find(snap.list, "victim.io") == nil, "idle site decision outlived the surge")
    end)

    it("does not judge a key on one sampled request", function()
        local ctx = analyzer.new(params())
        local one, three = "\10\9\9\1", "\10\9\9\3"
        local function window(total, samples, a, b)
            local w = empty()
            w.i4[one] = { key = one, count = a, error = 0 }
            w.i4[three] = { key = three, count = b, error = 0 }
            w._totals.i4 = total
            w._samples = { i4 = samples }
            return w
        end
        local now = 1
        analyzer.run(ctx, window(3000, 3000, 16, 16), now, nil)
        local snap
        for _ = 1, 8 do
            now = now + 0.25
            -- 600 rps at 1/16: nine samples, one key holds one, the other three.
            snap = analyzer.run(ctx, window(150, 9, 16, 48), now, snap and snap.list)
            assert(find(snap.list, one) == nil, "one sample was judged")
        end
        local rec = find(snap.list, three)
        assert(rec and rec.action ~= "observe", "three samples were not judged")
    end)

    it("caps one address whose flood is already in its own baseline", function()
        local p = params()
        p.hard_ip_rps = 1000
        local ctx = analyzer.new(p)
        local function window()
            local w = empty()
            w.i4[attacker] = { key = attacker, count = 400, error = 0 }
            w.i4[nat] = { key = nat, count = 100, error = 0 }
            w._totals.i4 = 1000
            return w
        end
        local snap
        for i = 1, 8 do
            snap = analyzer.run(ctx, window(), i * 0.25, snap and snap.list)
        end
        assert(snap.mode == "normal", snap.mode)
        local rec = find(snap.list, attacker, "limit")
        assert(rec and rec.reason == "hard_ip", "learned flood was not capped")
        assert(find(snap.list, nat) == nil)
    end)

    it("does not let a steady offender learn itself out of its decision", function()
        local ctx = analyzer.new(params())
        local function window(a)
            local w = empty()
            w.i4[attacker] = { key = attacker, count = a, error = 0 }
            w.i4[nat] = { key = nat, count = 30, error = 0 }
            w._totals.i4 = 1000
            return w
        end
        local now = 1
        local snap = analyzer.run(ctx, window(5), now, nil)
        -- Same total, so the rate stays normal and shares keep learning.
        for _ = 1, 400 do
            now = now + 0.25
            snap = analyzer.run(ctx, window(300), now, snap.list)
        end
        assert(snap.mode == "normal", snap.mode)
        local rec = find(snap.list, attacker)
        assert(rec and rec.action == "block", "offender learned its own share")
        assert(find(snap.list, nat) == nil)
    end)

    it("does not scope a decision to the root path", function()
        local ctx = analyzer.new(params())
        local now = 0
        for _ = 1, 40 do
            now = now + 0.25
            analyzer.run(ctx, quiet(), now, nil)
        end
        local window = flood()
        window.u = { ["/"] = { key = "/", count = 8030, error = 0 } }
        local snap
        for _ = 1, 4 do
            now = now + 0.25
            snap = analyzer.run(ctx, window, now, snap and snap.list)
        end
        local rec = find(snap.list, attacker)
        assert(rec, "no decision")
        assert(rec.uri == nil, "scoped to " .. tostring(rec.uri))
    end)

    it("caps share history under a botnet that rotates addresses", function()
        local ctx = analyzer.new(params())
        local now = 1
        for t = 1, 100 do
            local w = empty()
            for i = 1, 200 do
                local ip = string.char(10, 3, t, i)
                w.i4[ip] = { key = ip, count = 1, error = 0 }
            end
            w.i4[nat] = { key = nat, count = 100, error = 0 }
            w._totals.i4 = 300
            now = now + 0.25
            analyzer.run(ctx, w, now, nil)
        end
        local n = 0
        for _ in pairs(ctx.shares) do
            n = n + 1
        end
        assert(n <= 8192, n .. " share entries")
        assert(ctx.shares["i4\0" .. nat], "the steady key was evicted")
    end)

    it("keeps confidence when a block is adopted from the snapshot", function()
        local ctx = analyzer.new(params())
        local now = 50
        local prev = {
            {
                family = "v4", bits = 32, key = attacker,
                action = "block", reason = "heavy_hitter",
                message = "held", ttl = 60, until_ts = now + 30,
                confidence = 0.95, incident = "srg-keep",
            },
        }
        local snap = analyzer.run(ctx, absent(), now, prev)
        local rec = find(snap.list, attacker, "block")
        assert(rec, "adopted block missing")
        assert(math.abs((rec.confidence or 0) - 0.95) < 0.0001)
        snap = analyzer.run(ctx, flood(), now + 1, snap.list)
        rec = find(snap.list, attacker, "block")
        assert(rec, "block missing on the next tick")
        assert((rec.confidence or 0) > 0.5, tostring(rec.confidence))
    end)

    it("does not let a post-warmup flood self-seed permanent immunity below elev_line", function()
        local p = require("resty.surge.presets").copy("balanced")
        local ctx = analyzer.new(p)
        baseline.restore(ctx.baseline, {
            mean = 1000, var = 400 * 400, mode = "normal", seeded = true,
            started_at = 0, updated_at = 1000, decay = 0,
        }, 1000)
        analyzer.run(ctx, {
            i4 = { [nat] = { key = nat, count = 25, error = 0 } },
            _totals = { i4 = 250 },
        }, 1000.25, nil)
        local snap
        for i = 2, 16 do
            snap = analyzer.run(ctx, {
                i4 = {
                    [nat] = { key = nat, count = 25, error = 0 },
                    [attacker] = { key = attacker, count = 225, error = 0 },
                },
                _totals = { i4 = 475 },
            }, 1000 + i * 0.25, snap and snap.list)
        end
        assert(find(snap.list, attacker, "block"),
            "post-warmup heavy IP self-seeded immunity")
    end)

    it("does not block a small IPv6 client on a busy IPv4 node", function()
        local p = params()
        local ctx = analyzer.new(p)
        local v6_a = "\32\1\13\184\0\0\0\1"
        local v6_b = "\32\1\13\184\0\0\0\2"
        analyzer.run(ctx, {
            i4 = { [nat] = { key = nat, count = 50, error = 0 } },
            s6 = {
                [v6_a] = { key = v6_a, count = 1, error = 0 },
                [v6_b] = { key = v6_b, count = 19, error = 0 },
            },
            _totals = { i4 = 2500, i6 = 20, s4 = 2500, s6 = 20 },
        }, 1, nil)
        local snap
        for i = 2, 10 do
            snap = analyzer.run(ctx, {
                i4 = { [nat] = { key = nat, count = 50, error = 0 } },
                s6 = { [v6_a] = { key = v6_a, count = 6, error = 0 } },
                _totals = { i4 = 2500, i6 = 6, s4 = 2500, s6 = 6 },
            }, 1 + i * 0.25, snap and snap.list)
        end
        assert(find(snap.list, v6_a) == nil,
            "0.24% IPv6 user was flagged against family-only total")
    end)

    it("isolates a single-IP flood without blocking its browser fingerprint or site", function()
        local p = params()
        local ctx = analyzer.new(p)
        local now = 0
        for _ = 1, 20 do
            now = now + 0.25
            analyzer.run(ctx, {
                i4 = { [nat] = { key = nat, count = 20, error = 0 } },
                s4 = { [nat:sub(1, 3)] = { key = nat:sub(1, 3), count = 20, error = 0 } },
                f = {
                    ["chrome"] = { key = "chrome", count = 95, error = 0 },
                    ["firefox"] = { key = "firefox", count = 5, error = 0 },
                },
                h = {
                    ["main.io"] = { key = "main.io", count = 99, error = 0 },
                    ["victim.io"] = { key = "victim.io", count = 1, error = 0 },
                },
                _totals = { i4 = 100, s4 = 100, f = 100, h = 100 },
            }, now, nil)
        end
        local snap
        for _ = 1, 12 do
            now = now + 0.25
            snap = analyzer.run(ctx, {
                i4 = {
                    [nat] = { key = nat, count = 20, error = 0 },
                    [attacker] = { key = attacker, count = 1000, error = 0 },
                },
                s4 = {
                    [nat:sub(1, 3)] = { key = nat:sub(1, 3), count = 20, error = 0 },
                    [attacker:sub(1, 3)] = { key = attacker:sub(1, 3), count = 1002, error = 0 },
                },
                f = {
                    ["chrome"] = { key = "chrome", count = 95, error = 0 },
                    ["firefox"] = { key = "firefox", count = 1005, error = 0 },
                },
                h = {
                    ["main.io"] = { key = "main.io", count = 99, error = 0 },
                    ["victim.io"] = { key = "victim.io", count = 1001, error = 0 },
                },
                _totals = { i4 = 1100, s4 = 1100, f = 1100, h = 1100 },
            }, now, snap and snap.list)
        end
        assert(find(snap.list, attacker, "block"), "single-IP attacker not blocked")
        assert(find(snap.list, "firefox") == nil, "single IP blocked Firefox globally")
        assert(find(snap.list, "victim.io") == nil, "single IP triggered site challenge")
        assert(find(snap.list, attacker:sub(1, 3)) == nil, "single IP blocked whole /24")
    end)

    it("deduplicates a 4-byte manual /24 block against 3-byte s4 keys", function()
        local clientip = require "resty.surge.clientip"
        local p = params()
        local ctx = analyzer.new(p)
        local rule = clientip.parse_cidr("10.0.0.0/24")
        local manual = {
            family = "v4", key = rule.bin, bits = 24, action = "block",
            reason = "manual", manual = true, until_ts = 5000, incident = "srg-m24",
        }
        analyzer.run(ctx, {
            s4 = { [nat:sub(1, 3)] = { key = nat:sub(1, 3), count = 20, error = 0 } },
            _totals = { i4 = 100, s4 = 100 },
        }, 1, { manual })
        local snap = { list = { manual } }
        for i = 2, 10 do
            snap = analyzer.run(ctx, {
                s4 = { [attacker:sub(1, 3)] = { key = attacker:sub(1, 3), count = 1000, error = 0 } },
                _totals = { i4 = 1000, s4 = 1000 },
            }, 1 + i * 0.25, snap.list)
        end
        assert(#snap.list == 1 and snap.list[1].incident == "srg-m24",
            "manual /24 did not suppress duplicate auto /24 decision")
    end)

    it("caps a hot IPv6 /64 during warmup and preserves shorter manual overrides when idle", function()
        local p = params()
        p.warmup = 500
        p.hard_ip_rps = 1000
        local ctx = analyzer.new(p)
        local v6_sub = "\32\1\13\184\0\0\0\9"
        local snap = analyzer.run(ctx, {
            s6 = { [v6_sub] = { key = v6_sub, count = 400, error = 0 } },
            _totals = { s6 = 400 },
        }, 10, nil)
        local rec = find(snap.list, v6_sub, "limit")
        assert(rec and rec.reason == "hard_ip", "IPv6 /64 missed warmup hard_ip cap")

        -- Shorter manual block over an older longer-TTL auto block must survive idle ticks.
        local ctx2 = analyzer.new(params())
        local auto_long = {
            family = "v4", bits = 32, key = attacker, action = "block",
            reason = "heavy_hitter", ttl = 1200, until_ts = 2200, incident = "srg-auto",
        }
        local manual_short = {
            family = "v4", bits = 32, key = attacker, action = "block",
            reason = "manual", manual = true, ttl = 60, until_ts = 1060, incident = "srg-man",
        }
        local idle = analyzer.run(ctx2, absent(), 1000, { auto_long, manual_short })
        local kept = find(idle.list, attacker, "block")
        assert(kept and kept.manual and kept.incident == "srg-man",
            "idle hold overwrote shorter manual block with older auto state")
    end)

    it("does not let a post-warmup botnet fingerprint self-seed on an elevated or partial tick", function()
        local p = require("resty.surge.presets").copy("balanced")
        local ctx = analyzer.new(p)
        -- Baseline mean 400 rps, sigma 40: 576 rps is elevated (>520, <600), 1400 is attack.
        baseline.restore(ctx.baseline, {
            mean = 400, var = 40 * 40, mode = "normal", seeded = true,
            started_at = 0, updated_at = 1000, decay = 0,
        }, 1000)
        -- Normal traffic seeds legitimate browser fingerprints.
        local legit_fps = {}
        for i = 1, 10 do
            local k = "1GET11browser" .. i
            legit_fps[k] = { key = k, count = 10, error = 0 }
        end
        analyzer.run(ctx, {
            i4 = { [nat] = { key = nat, count = 10, error = 0 } },
            f = legit_fps,
            u = { ["/"] = { key = "/", count = 100, error = 0 } },
            _totals = { i4 = 100, f = 100, u = 100 },
        }, 1000.25, nil)

        local bot = "1GET11botnet99"
        -- Tick 1: botnet ramps up mid-tick -> elevated mode (576 rps), 30.5% share.
        local f1 = { [bot] = { key = bot, count = 44, error = 0 } }
        for k, v in pairs(legit_fps) do f1[k] = v end
        local snap = analyzer.run(ctx, {
            i4 = { [nat] = { key = nat, count = 10, error = 0 } },
            f = f1,
            u = { ["/login"] = { key = "/login", count = 44, error = 0 }, ["/"] = { key = "/", count = 100, error = 0 } },
            _totals = { i4 = 144, f = 144, u = 144 },
        }, 1000.50, nil)
        assert(snap.mode == "elevated", "expected elevated mode, got " .. tostring(snap.mode))
        assert(ctx.shares["f\0" .. bot] == nil, "botnet fingerprint self-seeded during elevated tick")

        -- Subsequent ticks: full-speed /login flood (1000 rps bot + 400 rps legit).
        local f2 = { [bot] = { key = bot, count = 250, error = 0 } }
        for k, v in pairs(legit_fps) do f2[k] = v end
        for i = 3, 18 do
            snap = analyzer.run(ctx, {
                i4 = { [nat] = { key = nat, count = 10, error = 0 } },
                f = f2,
                u = { ["/login"] = { key = "/login", count = 250, error = 0 }, ["/"] = { key = "/", count = 100, error = 0 } },
                _totals = { i4 = 350, f = 350, u = 350 },
            }, 1000 + i * 0.25, snap and snap.list)
        end
        local rec = find(snap.list, bot, "block")
        assert(rec, "botnet fingerprint was not blocked after elevated first tick")
        assert(rec.uri == "/login", "expected /login scope, got " .. tostring(rec.uri))
        for k in pairs(legit_fps) do
            assert(find(snap.list, k) == nil, "legit browser " .. k .. " was falsely flagged")
        end
    end)

    it("does not grant attack_fp immunity to an unseen sub-50% botnet once normal fingerprints are seeded", function()
        local p = require("resty.surge.presets").copy("balanced")
        local ctx = analyzer.new(p)
        baseline.restore(ctx.baseline, {
            mean = 400, var = 40 * 40, mode = "normal", seeded = true,
            started_at = 0, updated_at = 1000, decay = 0,
        }, 1000)
        local legit_fps = {}
        for i = 1, 10 do
            local k = "1GET11browser" .. i
            legit_fps[k] = { key = k, count = 10, error = 0 }
        end
        analyzer.run(ctx, {
            i4 = { [nat] = { key = nat, count = 10, error = 0 } },
            f = legit_fps,
            u = { ["/"] = { key = "/", count = 100, error = 0 } },
            _totals = { i4 = 100, f = 100, u = 100 },
        }, 1000.25, nil)

        -- Botnet enters straight into attack at 44% share (80/180 = 720 rps total).
        local bot = "1GET11sub50bot"
        local f = { [bot] = { key = bot, count = 80, error = 0 } }
        for k, v in pairs(legit_fps) do f[k] = v end
        local snap
        for i = 2, 20 do
            snap = analyzer.run(ctx, {
                i4 = { [nat] = { key = nat, count = 10, error = 0 } },
                f = f,
                u = { ["/login"] = { key = "/login", count = 80, error = 0 }, ["/"] = { key = "/", count = 100, error = 0 } },
                _totals = { i4 = 180, f = 180, u = 180 },
            }, 1000 + i * 0.25, snap and snap.list)
        end
        assert(snap.mode == "attack")
        assert(find(snap.list, bot, "block"), "44% botnet fingerprint escaped via attack_fp")
        for k in pairs(legit_fps) do
            assert(find(snap.list, k) == nil, "legit browser " .. k .. " was falsely flagged")
        end
    end)

    it("does not let a new host jump-seed 1.0 on a partial normal tick before host_surge", function()
        local p = require("resty.surge.presets").copy("balanced")
        local ctx = analyzer.new(p)
        -- Baseline mean 300 rps, sigma 180 -> elev_line = 840 rps.
        baseline.restore(ctx.baseline, {
            mean = 300, var = 180 * 180, mode = "normal", seeded = true,
            started_at = 0, updated_at = 1000, decay = 0,
        }, 1000)
        -- Prior normal traffic seeded existing hosts.
        analyzer.run(ctx, {
            i4 = { [nat] = { key = nat, count = 10, error = 0 } },
            h = { ["site1.test"] = { key = "site1.test", count = 50, error = 0 },
                  ["site2.test"] = { key = "site2.test", count = 50, error = 0 } },
            _totals = { i4 = 100, h = 100 },
        }, 1000.25, nil)

        -- Tick 1: partial flood hits brand-new victim.test at 800 rps (below elev_line, mode stays normal).
        local snap = analyzer.run(ctx, {
            i4 = {},
            h = { ["victim.test"] = { key = "victim.test", count = 200, error = 0 } },
            _totals = { i4 = 200, h = 200 },
        }, 1000.50, nil)
        assert(snap.mode == "normal")
        assert((ctx.shares["h\0victim.test"] or 0) < 0.05,
            "new host jump-seeded share=" .. tostring(ctx.shares["h\0victim.test"]))

        -- Subsequent ticks: full flood at 1600 rps triggers attack + host_surge challenge.
        for i = 3, 8 do
            snap = analyzer.run(ctx, {
                i4 = {},
                h = { ["victim.test"] = { key = "victim.test", count = 400, error = 0 } },
                _totals = { i4 = 400, h = 400 },
            }, 1000 + i * 0.25, snap and snap.list)
        end
        assert(snap.mode == "attack")
        assert(find(snap.list, "victim.test", "challenge"),
            "victim.test escaped host_surge after partial normal tick")
    end)
end)
