-- Leader-only. Turns a merged top-K into a decision list.
--
-- A key offends when its share beats both the absolute floor and its own
-- baseline share times the multiplier, and its rate beats min_key_rps.
-- Share baselines freeze outside normal mode so a flood cannot become "normal".
-- The first time a key is seen, its share is recorded and it is not judged;
-- a one-tick spike of a brand new key does not escalate.
-- URIs are never decisions. When one URI is most of the window, IP and
-- subnet decisions are scoped to that path.
-- A host (site) offends when the mode is up and its share rose by
-- host_share_rise over its baseline. Host decisions stop at challenge.

local exp = math.exp
local baseline = require "resty.surge.baseline"
local entropy = require "resty.surge.entropy"
local escalation = require "resty.surge.escalation"
local fingerprint = require "resty.surge.fingerprint"
local messages = require "resty.surge.messages"

local _M = {}

local BLOCK_DIMS = {
    i4 = { family = "v4", bits = 32 },
    s4 = { family = "v4", bits = 24 },
    s6 = { family = "v6", bits = 64 },
    f = { family = "fp" },
    h = { family = "host" },
}

local function tracker(params)
    return entropy.new_tracker(params.half_life, params.tick)
end

-- Sampled requests one entropy reading needs. At 128 the reading of a
-- steady mix moves by about 0.06, well inside a 0.15-0.25 threshold.
local ENTROPY_SAMPLES = 128
local MIN_KEY_SAMPLES = 2
-- Share history entries kept, about 1 MB of saved JSON.
local MAX_SHARES = 8192

local function ent_acc()
    local out = {}
    for _, dim in ipairs({ "s4", "s6", "u", "f" }) do
        out[dim] = { map = {}, total = 0, samples = 0, ticks = 0 }
    end
    return out
end

function _M.new(params, incident_prefix)
    return {
        params = params,
        baseline = baseline.new({
            tick = params.tick,
            half_life = params.half_life,
            k_elev = params.k_elev,
            k_attack = params.k_attack,
            min_rps = params.min_rps,
            cooldown = params.cooldown,
            warmup = params.warmup,
            max_growth_per_hour = params.max_growth_per_hour,
        }),
        entropy = {
            s4 = tracker(params),
            s6 = tracker(params),
            u = tracker(params),
            f = tracker(params),
        },
        ent_acc = ent_acc(),
        shares = {},
        share_at = {},
        attack_fp = {},
        states = {},
        seq = 0,
        incident_prefix = incident_prefix or "",
    }
end

function _M.snapshot(ctx)
    return {
        baseline = baseline.snapshot(ctx.baseline),
        shares = ctx.shares,
        share_at = ctx.share_at,
    }
end

function _M.restore(ctx, snap, now)
    baseline.restore(ctx.baseline, snap.baseline, now)
    if type(snap.shares) == "table" and type(snap.share_at) == "table" then
        ctx.shares = snap.shares
        ctx.share_at = snap.share_at
    else
        -- An older rate-only snapshot has no safe share reference yet.
        ctx.baseline.started_at = now
        ctx.baseline.mode = "normal"
        ctx.baseline.below_since = nil
    end
end

local function dim_of(rec)
    if rec.family == "fp" then
        return "f"
    end
    if rec.family == "host" then
        return "h"
    end
    if rec.bits == 24 then
        return "s4"
    end
    if rec.bits == 64 or rec.family == "v6" then
        return "s6"
    end
    return "i4"
end

local function state_id(rec)
    local d = dim_of(rec)
    local k = rec.key or ""
    if d == "s4" and #k > 3 then
        k = k:sub(1, 3)
    elseif d == "s6" and #k > 8 then
        k = k:sub(1, 8)
    end
    return d .. "\0" .. k
end

-- An operator removed this decision. Its key's escalation starts over.
function _M.forget(ctx, rec)
    if ctx and rec and rec.key then
        ctx.states[state_id(rec)] = nil
    end
end

local function incident(ctx)
    ctx.seq = ctx.seq + 1
    return string.format("srg-%s%x", ctx.incident_prefix, ctx.seq)
end

local function histogram(map, total)
    local counts = {}
    local sum = 0
    for _, e in pairs(map or {}) do
        if e.count > 0 then
            counts[#counts + 1] = e.count
            sum = sum + e.count
        end
    end
    local other = (total or sum) - sum
    if other > 0 then
        counts[#counts + 1] = other
    end
    if #counts == 0 then
        counts[1] = 0
    end
    return counts
end

local function top_key(map)
    local best_k, best_c = nil, 0
    for k, e in pairs(map or {}) do
        if e.count > best_c then
            best_c = e.count
            best_k = k
        end
    end
    return best_k, best_c
end

local function confidence_of(share, threshold, streak)
    if threshold <= 0 then
        threshold = 0.000001
    end
    local ratio = share / threshold
    local c = ratio / (ratio + 1)
    if streak and streak > 1 then
        c = c + 0.05 * (streak - 1)
    end
    if c > 1 then
        c = 1
    end
    return c
end

function _M.run(ctx, merged, now, previous)
    local p = ctx.params
    local totals = merged._totals or {}
    local seeded_before = ctx.baseline.seeded
    local requests = (totals.i4 or 0) + math.max(totals.s6 or 0, totals.i6 or 0)
    if requests <= 0 then
        requests = (totals.s4 or 0) + (totals.s6 or 0)
    end
    local rps = 0
    if p.tick > 0 then
        rps = requests / p.tick
    end

    local frozen_before = ctx.baseline.mode ~= "normal"
    -- Trackers are not saved across reloads. Their signal counts only after a
    -- warmup's worth of windows, so one odd first window is not the reference.
    local entropy_ready = 1 - exp(-p.warmup / p.half_life)
    local entropy_info = {}
    local entropy_bad = false
    local samples = merged._samples or totals
    for _, dim in ipairs({ "s4", "s6", "u", "f" }) do
        -- Windows are pooled until they hold ENTROPY_SAMPLES sampled
        -- requests. Nine samples (600 rps at 1/16) read 0.96 on a mix
        -- whose entropy is 0.85, and swing past any drop threshold.
        local acc = ctx.ent_acc[dim]
        if (totals[dim] or 0) > 0 then
            for k, e in pairs(merged[dim] or {}) do
                acc.map[k] = (acc.map[k] or 0) + e.count
            end
            acc.total = acc.total + totals[dim]
            acc.samples = acc.samples + (samples[dim] or 0)
            acc.ticks = acc.ticks + 1
        end
        -- An empty window is "no data", not entropy 0.
        -- Learning 0 makes the next real mix look
        -- like an attack, and attack then freezes that 0 forever.
        if acc.samples < ENTROPY_SAMPLES then
            entropy_info[dim] = {
                h = nil, base = ctx.entropy[dim]:mean(), delta = 0,
            }
        else
            local counts = {}
            for k, c in pairs(acc.map) do
                counts[k] = { count = c }
            end
            local pool_total, pool_ticks = acc.total, acc.ticks
            local h = entropy.normalized(histogram(counts, pool_total))
            entropy_info[dim] = { ticks = pool_ticks }
            acc.map, acc.total, acc.samples, acc.ticks = {}, 0, 0, 0
            local base = ctx.entropy[dim]:mean()
            local delta = 0
            if base and ctx.entropy[dim]:weight() >= entropy_ready then
                delta = h - base
                local drop = delta <= -p.entropy_drop
                -- A rise in fingerprint entropy is more kinds of clients.
                -- Only a drop (one toolkit) is an attack signal.
                local rise = dim ~= "f" and delta >= p.entropy_rise
                -- Trickle v6 traffic on a busy v4 node (or vice versa) must
                -- clear min_rps in its own family before flipping the node.
                local dim_ok = true
                if (dim == "s4" or dim == "s6") and p.min_rps > 0
                    and p.tick > 0 and pool_ticks > 0
                then
                    dim_ok = (pool_total / (pool_ticks * p.tick)) >= p.min_rps
                end
                if dim_ok and (drop or rise) then
                    entropy_bad = true
                end
            end
            local info = entropy_info[dim]
            info.h, info.base, info.delta = h, base or h, delta
        end
    end

    local mode, lines = baseline.update(ctx.baseline, rps, now, entropy_bad)
    -- Warmup has no frozen mode, so a tick over the elevated line teaches no
    -- shares. A flood's first partial tick, under the attack line the rate
    -- hold uses, would otherwise seed its key a floor it never reaches.
    local elev_hold = ctx.baseline.var > 0 and lines.elev
        or math.max(lines.elev, ctx.baseline.mean * 1.5)
    local loud = ctx.baseline.held
        or (ctx.baseline.warming
            and ctx.baseline.decay <= (1 - ctx.baseline.alpha) ^ 1.5
            and rps > elev_hold)
    local warming = ctx.baseline.warming
    local frozen = mode ~= "normal"
    for _, dim in ipairs({ "s4", "s6", "u", "f" }) do
        local h = entropy_info[dim].h
        if h ~= nil then
            -- Warmup learns entropy too, except on a tick the rate held.
            local freeze = frozen or ctx.baseline.held
            -- Elevated mode keeps learning the fingerprint mix, which is
            -- the reference. Freeze it only once the mode is attack.
            if dim == "f" and mode == "elevated" then
                freeze = false
            end
            ctx.entropy[dim]:update(h, freeze, entropy_info[dim].ticks)
        end
    end

    local alpha = 1 - exp(-p.tick / p.half_life)
    local _, _, sigma = baseline.lines(ctx.baseline)

    local uri_scope = nil
    local uri_total = totals.u or 0
    local uri_key, uri_count = top_key(merged.u)
    -- Scope is a path prefix, and "/" prefixes every path: scoping to it
    -- only kept the decision out of the export and early().
    if uri_key and uri_key ~= "/" and uri_total > 0 and (uri_count / uri_total) >= 0.4 then
        local drop = entropy_info.u and entropy_info.u.delta or 0
        if drop <= -p.entropy_drop or (uri_count / uri_total) >= 0.5 then
            uri_scope = uri_key
        end
    end

    local api_only = false
    local prefs = p.api_prefixes
    if uri_scope and prefs then
        for i = 1, #prefs do
            local pre = prefs[i]
            if string.sub(uri_scope, 1, #pre) == pre then
                api_only = true
                break
            end
        end
    end

    local emitted = {}
    local manual_ids = {}
    local from_prev = {}

    local function adopt(rec)
        local id = state_id(rec)
        local st = ctx.states[id]
        local rec_until = rec.until_ts or 0
        if not st then
            st = escalation.new(rec.incident)
            ctx.states[id] = st
            st.stage = rec.action or st.stage
            st.ttl = rec.ttl or st.ttl
            st.until_ts = rec_until
            st.confidence = rec.confidence or 0
            st.last = rec
        elseif rec_until > (st.until_ts or 0) then
            -- A snapshot must not shorten a TTL this process already extended.
            st.until_ts = rec_until
            st.ttl = rec.ttl or st.ttl
            st.last = rec
            if rec.action and rec.action ~= "observe" then
                st.stage = rec.action
            end
        end
        if rec.confidence and rec.confidence > (st.confidence or 0) then
            st.confidence = rec.confidence
        end
        st.last_seen = st.last_seen or now
        return id, st
    end

    if previous then
        for i = 1, #previous do
            local rec = previous[i]
            local alive = not rec.until_ts or now < rec.until_ts
            if alive and (rec.manual or (rec.action and rec.action ~= "observe")) then
                -- Kept only while the published snapshot still carries it.
                -- An unblock removes the record; leader memory must not put it back.
                local id = adopt(rec)
                from_prev[id] = true
                if rec.manual then
                    manual_ids[id] = true
                    emitted[id] = rec
                end
            end
        end
    end

    local function emit(id, st, key, meta, share, base, rate, reason)
        local action = st.stage
        if action == "observe" and (st.streak or 0) == 0 then
            return
        end
        local is_host = meta.family == "host"
        local label = key
        if meta.family == "fp" then
            label = fingerprint.short(key)
        elseif not is_host then
            label = messages.label(key, meta.bits, meta.family == "v6")
        end
        -- The limit stage caps a site at about twice its normal traffic,
        -- not at the per-client limit_rps.
        local limit = p.limit_rps
        if is_host then
            limit = math.max(p.min_rps, (base or 0) * (ctx.baseline.mean or 0) * 2)
        end
        local rec = {
            family = meta.family,
            key = key,
            bits = meta.bits,
            action = action,
            reason = reason,
            message = messages.line(action, label, share, base or 0, rate, p.tick),
            uri = not is_host and uri_scope or nil,
            close = false,
            status = (action == "limit" or action == "challenge") and 429 or 403,
            ttl = st.ttl > 0 and st.ttl or p.ttl_base,
            until_ts = st.until_ts,
            incident = st.incident,
            rate = limit,
            share = share,
            confidence = st.confidence,
        }
        st.last = rec
        emitted[id] = rec
    end

    local function hold(id, st)
        if st.stage ~= "observe" and st.last
            and (not st.until_ts or now < st.until_ts)
        then
            emitted[id] = st.last
        else
            emitted[id] = nil
            st.last = nil
        end
    end

    local touched = {}
    local shares_seeded = next(ctx.shares) ~= nil
    local fp_shares_seeded = false
    local host_shares_seeded = false
    for id in pairs(ctx.shares) do
        local pfx = id:sub(1, 2)
        if pfx == "f\0" then
            fp_shares_seeded = true
        elseif pfx == "h\0" then
            host_shares_seeded = true
        end
        if fp_shares_seeded and host_shares_seeded then
            break
        end
    end
    local caught_ip_share = 0
    local caught_by_s4 = {}
    local caught_fp_share = 0

    local function consider(dim, meta, hard_only)
        local map = merged[dim] or {}
        local raw_total = totals[dim] or 0
        if raw_total <= 0 then
            return
        end
        -- Sampled requests per counted request in this dimension.
        local per = (samples[dim] or raw_total) / raw_total
        -- IPv4 and IPv6 share the node, so a handful of v6 requests on a
        -- busy v4 node must be measured against global requests, not v6 alone.
        local total = (dim == "i4" or dim == "s4" or dim == "s6")
            and math.max(requests, raw_total) or raw_total
        for key, e in pairs(map) do
            local id = dim .. "\0" .. key
            touched[id] = true
            local base = ctx.shares[id]
            local prior = 0
            if dim == "s4" then
                prior = caught_by_s4[key] or 0
            elseif dim == "f" and base ~= nil and not ctx.attack_fp[id] then
                prior = caught_ip_share * total
            elseif dim == "h" then
                prior = math.min(1, caught_ip_share + caught_fp_share) * total
            end
            local raw_share = e.count / total
            local eff_count = e.count - prior
            if eff_count < 0 then
                eff_count = 0
            end
            local share = eff_count / total
            local rate = 0
            local raw_rate = 0
            if p.tick > 0 then
                rate = eff_count / p.tick
                raw_rate = e.count / p.tick
            end
            -- One sampled request at 1/16 reads as 64 rps and a tenth of a
            -- small window. A key is judged only on two or more.
            local sampled = eff_count * per >= MIN_KEY_SAMPLES
            ctx.share_at[id] = now
            local st = ctx.states[id]
            if st then
                st.last_seen = now
            end

            -- Judge against the baseline from before this tick. Fingerprints
            -- also learn in elevated mode. Attack must not teach a bot's share
            -- as normal, and post-warmup new keys above abs_share (IPs/subnets
            -- once shares are seeded, or fingerprints once fingerprint shares
            -- are seeded) must not self-seed a floor > 1.0 that grants immunity.
            local seeded_now = false
            local floor = math.max(p.abs_share, (base or 0) * p.multiplier)
            if ctx.attack_fp[id] then
                floor = math.max(p.abs_share, 0.5, (base or 0) * 1.5)
            end
            local learn = not loud and prior == 0
            -- A host is judged on its rise, not on this floor.
            local over = dim ~= "h" and raw_share > floor
            local post_warmup_key = not warming and seeded_before and (
                (shares_seeded and (dim == "i4" or dim == "s4" or dim == "s6"))
                or (fp_shares_seeded and dim == "f")
            )
            if (base ~= nil or post_warmup_key)
                and (over or (st and st.stage ~= "observe"))
            then
                learn = false
            end
            if dim == "f" then
                if mode == "attack" then
                    learn = false
                    -- First sight during the attack when normal mode had no
                    -- fingerprint baseline yet. Under half the window is a
                    -- browser, not one toolkit: remember the share with a
                    -- tight cap so a partial first bot tick cannot buy 200%
                    -- immunity on the next tick.
                    if base == nil and not fp_shares_seeded and raw_share <= 0.5 then
                        ctx.shares[id] = raw_share
                        ctx.attack_fp[id] = true
                        seeded_now = true
                    end
                end
            elseif frozen then
                learn = false
            end
            if learn then
                if base == nil then
                    if dim == "h" and not warming and seeded_before
                        and host_shares_seeded
                        and raw_share >= (p.host_share_rise or 0.25)
                    then
                        -- A new/idle host jumping past host_share_rise on a
                        -- partial normal tick must not jump-seed 1.0 and hide
                        -- the next tick's host_surge; ease it in from 0.
                        ctx.shares[id] = alpha * raw_share
                    else
                        ctx.shares[id] = raw_share
                        seeded_now = true
                    end
                else
                    ctx.shares[id] = base + alpha * (raw_share - base)
                end
                ctx.attack_fp[id] = nil
            end

            local caught_here = false
            if manual_ids[id] then
                -- operator block wins over a fresh automatic one
                caught_here = true
            elseif dim == "h" then
                -- Absolute rise, not a multiple: 1% -> 30% and 40% -> 70% both
                -- count. A host first seen during a surge is judged against 0.
                local rise = p.host_share_rise or 0.25
                if not warming and mode ~= "normal" and rate > p.min_key_rps
                    and sampled and share - (base or 0) >= rise
                then
                    if not st then
                        st = escalation.new(incident(ctx))
                        ctx.states[id] = st
                    end
                    if st.stage ~= "observe" and st.until_ts and now >= st.until_ts then
                        st.stage = "observe"
                        st.streak = 0
                        st.ttl = 0
                    end
                    -- Confidence is how much of the node this one site just
                    -- took over. Past confidence_skip each stage takes a tick.
                    local conf = math.min(1, share - (base or 0))
                    escalation.step(st, true, conf, p, now, "challenge")
                    emit(id, st, key, meta, share, base, rate, "host_surge")
                elseif st then
                    -- The surge is over: the site decision ends with it,
                    -- not ttl_base later.
                    if mode == "normal" then
                        st.until_ts = now
                    end
                    escalation.step(st, false, 0, p, now, nil)
                    hold(id, st)
                end
            elseif (dim == "i4" or dim == "s6") and p.hard_ip_rps and raw_rate > p.hard_ip_rps
                and (hard_only or share <= floor)
            then
                -- Warmup has no share baseline. After it, a flood that was
                -- already running is in its own baseline. Either way cap one
                -- IPv4 /32 or IPv6 /64, not a /24 NAT.
                if not st then
                    st = escalation.new(incident(ctx))
                    ctx.states[id] = st
                end
                if st.stage == "observe" then
                    st.stage = "limit"
                    st.ttl = p.ttl_base
                    st.until_ts = now + st.ttl
                    st.streak = 0
                end
                st.last_seen = now
                emit(id, st, key, meta, raw_share, base, raw_rate, "hard_ip")
                caught_here = true
            elseif not hard_only and not seeded_now and not warming
                and rate > p.min_key_rps and sampled
            then
                if share > floor then
                    if not st then
                        st = escalation.new(incident(ctx))
                        ctx.states[id] = st
                    end
                    -- A decision that already expired must climb again.
                    if st.stage ~= "observe" and st.until_ts and now >= st.until_ts then
                        st.stage = "observe"
                        st.streak = 0
                        st.ttl = 0
                    end
                    local conf = confidence_of(share, floor, st.streak)
                    escalation.step(st, true, conf, p, now, nil, api_only)
                    emit(id, st, key, meta, share, base, rate, "heavy_hitter")
                    caught_here = st.stage ~= "observe"
                elseif st then
                    escalation.step(st, false, 0, p, now, nil)
                    hold(id, st)
                    caught_here = st.stage ~= "observe"
                end
            elseif st then
                escalation.step(st, false, 0, p, now, nil)
                hold(id, st)
                caught_here = st.stage ~= "observe"
            end

            if caught_here and eff_count > 0 then
                if dim == "i4" then
                    caught_ip_share = caught_ip_share + share
                    local pfx = key:sub(1, 3)
                    caught_by_s4[pfx] = (caught_by_s4[pfx] or 0) + eff_count
                elseif dim == "s4" or dim == "s6" then
                    caught_ip_share = caught_ip_share + share
                elseif dim == "f" then
                    caught_fp_share = caught_fp_share + share
                end
            end
        end
    end

    consider("i4", BLOCK_DIMS.i4, warming)
    consider("s4", BLOCK_DIMS.s4, warming)
    consider("s6", BLOCK_DIMS.s6, warming)
    consider("f", BLOCK_DIMS.f, warming)
    consider("h", BLOCK_DIMS.h, warming)

    -- Keys we blocked are absent from the top-K. Step them anyway so the
    -- TTL can expire them back to observe, and keep publishing until then.
    local idle_after = p.half_life or 600
    for id, st in pairs(ctx.states) do
        if not touched[id] and not manual_ids[id] then
            if from_prev[id] then
                if mode == "normal" and id:sub(1, 2) == "h\0" then
                    st.until_ts = now
                end
                escalation.step(st, false, 0, p, now, nil)
                hold(id, st)
            else
                ctx.states[id] = nil
                st = nil
            end
        end
        if st and st.stage == "observe"
            and st.last_seen and now - st.last_seen > idle_after
        then
            ctx.states[id] = nil
        end
    end
    local kept = 0
    for id, seen_at in pairs(ctx.share_at) do
        if now - seen_at > idle_after and not ctx.states[id] then
            ctx.shares[id] = nil
            ctx.share_at[id] = nil
            ctx.attack_fp[id] = nil
        else
            kept = kept + 1
        end
    end
    -- A botnet that rotates addresses leaves a share behind per address,
    -- and the whole table is saved every second. Past the cap, the keys
    -- seen longest ago go first; a live decision keeps its key.
    if kept > MAX_SHARES then
        local old = {}
        for id, seen_at in pairs(ctx.share_at) do
            if not ctx.states[id] then
                old[#old + 1] = { id, seen_at }
            end
        end
        table.sort(old, function(a, b) return a[2] < b[2] end)
        for i = 1, math.min(#old, kept - math.floor(MAX_SHARES * 0.9)) do
            local k = old[i][1]
            ctx.shares[k] = nil
            ctx.share_at[k] = nil
            ctx.attack_fp[k] = nil
        end
    end

    local list = {}
    for _, rec in pairs(emitted) do
        if rec then
            list[#list + 1] = rec
        end
    end
    table.sort(list, function(a, b)
        return (a.incident or "") < (b.incident or "")
    end)

    return {
        mode = mode,
        list = list,
        rps = rps,
        mean = ctx.baseline.mean,
        sigma = sigma,
        entropy = entropy_info,
        warming = warming,
        frozen = frozen_before,
    }
end

return _M
