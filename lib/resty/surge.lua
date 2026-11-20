-- Public API: init(), start(), protect(), early(), status().
--
-- protect() never raises. ngx.exit is called outside the xpcall: OpenResty
-- implements it as a yield, and a yield inside xpcall does not deny the
-- request. Anything else that throws is logged once per tick and the
-- request is allowed.

local byte = string.byte
local find = string.find
local sub = string.sub
local config = require "resty.surge.config"
local clientip = require "resty.surge.clientip"
local decisions = require "resty.surge.decisions"
local respond = require "resty.surge.respond"
local log = require "resty.surge.log"
local sketch = require "resty.surge.sketch"
local hash_pair, add_hashed = sketch.hash_pair, sketch.add_hashed
local topk = require "resty.surge.topk"
local sync = require "resty.surge.sync"
local analyzer = require "resty.surge.analyzer"
local baseline = require "resty.surge.baseline"
local gcra = require "resty.surge.gcra"
local feeds = require "resty.surge.feeds"
local ipdb = require "resty.surge.ipdb"
local fingerprint = require "resty.surge.fingerprint"
local challenge = require "resty.surge.challenge"
local ja4 = require "resty.surge.ja4"
local sha = require "resty.surge.sha256"
local export = require "resty.surge.export"
local metrics = require "resty.surge.metrics"
local messages = require "resty.surge.messages"
local cjson = require "cjson.safe"

local _M = { _VERSION = "0.1.1" }

local agent_on = false
local an
local on_merged
local started = false
-- Why start() refused to run. nginx keeps serving after an init_worker
-- error, unprotected, so status() reports it instead of "not started".
local start_err
local bench_mode
local cfg
local state
local box
local allow4, allow6, allow_paths
local trusted4, trusted6
local sample_n = 0
local seen_n = 0
local sig = ""
local published_until = {}
local analyzer_saved = ""
-- "analyzer_v" in the dict when this worker last saved or restored it, and
-- when it last saved. The snapshot can be hundreds of KB: it is encoded at
-- most once a second, and a tick copies it out only when the version moved.
local analyzer_ver, analyzer_saved_at = nil, 0
local SAVE_EVERY = 1
local incident_prefix
local shared
local feed_rt = {
    loaded = false,
    sig = "",
    next_check = 0,
    next_fetch = {},
    etag = {},
    cache = {},
}
local err_n = 0
local err_at = 0
local err_last
local seq = 0
local secret_cur, secret_prev
local secret_ver, secret_prev_ver = 0, 0
local stats_allowed, stats_limited, stats_challenged, stats_blocked = 0, 0, 0, 0
local stats_reasons = {}
local stats_degraded = {}
local flush_reported = 0
local stats_log_at = 0
local name_retry = {}
local reason_safe, reason_safe_n = {}, 0
local known_reasons = {}
local ja4_ok, ngx_ssl

local function has_prefix(s, p)
    local n = #p
    if #s < n then
        return false
    end
    for i = 1, n do
        if byte(s, i) ~= byte(p, i) then
            return false
        end
    end
    return true
end

-- Samples per worker per tick the analyzer needs. Above that, counting
-- more requests costs CPU without changing a share, so the sampling
-- interval grows with load: a 10x bigger flood is not a 10x bigger bill.
local SAMPLE_TARGET = 512
local load_sample = 1

local function sample_of(mode)
    local floor = cfg.params.sample
    if mode == "attack" then
        floor = 1
    elseif mode == "elevated" then
        floor = 4
    end
    return load_sample > floor and load_sample or floor
end

local function note_error(err)
    err_n = err_n + 1
    err_last = err
    -- The timer emits one line. This counter is what status() shows.
    err_at = err_at + 1
end

local function empty_box()
    return {
        trie4 = decisions.new_trie(),
        trie6 = decisions.new_trie(),
        mode = "normal",
        sample = 16,
        ver = 0,
        count = 0,
        fp = {},
        fp_n = 0,
        hosts = {},
        host_n = 0,
        chal_n = 0,
        chal_until = 0,
    }
end

local function install(snap)
    local fp, fp_n, hosts, host_n, chal_n = {}, 0, {}, 0, 0
    local skippable_n = 0
    for i = 1, #snap.list do
        local r = snap.list[i]
        respond.build(r, cfg.expose)
        if r.family == "fp" then
            fp[r.key] = r
            fp_n = fp_n + 1
        elseif r.family == "host" then
            hosts[r.key] = r
            host_n = host_n + 1
        end
        if r.action == "challenge" then
            chal_n = chal_n + 1
        end
        if not r.manual and r.reason == "heavy_hitter"
            and (r.family == "fp" or (r.bits or 0) < (r.family == "v6" and 64 or 32))
        then
            skippable_n = skippable_n + 1
        end
    end
    local t4, t6 = decisions.build(snap.list)
    box.trie4 = t4
    box.trie6 = t6
    box.mode = snap.mode or "normal"
    box.sample = sample_of(box.mode)
    box.count = #snap.list
    box.list = snap.list
    box.rps = snap.rps
    box.mean = snap.mean
    box.sigma = snap.sigma
    box.entropy = snap.entropy
    box.fp, box.fp_n = fp, fp_n
    box.hosts, box.host_n = hosts, host_n
    box.chal_n = chal_n
    if chal_n > 0 or skippable_n > 0 then
        box.chal_until = (ngx and ngx.now() or 0) + 60
    end
end

local function dim(slot, suffix, sk, tk)
    return {
        slot = slot,
        suffix = suffix,
        topk = tk,
        sketch = sk,
        topk_reset = topk.reset,
        sketch_rotate = sketch.rotate,
        sketch_total = sketch.total,
    }
end

local function make_state(dict, id)
    local p = cfg.params
    local w = p.sketch_width
    local prefix = "w" .. id .. ":"
    local sk_ip4 = sketch.new(w, 4)
    local sk_sub4 = sketch.new(w, 4)
    local sk_sub6 = sketch.new(w, 4)
    local sk_uri = sketch.new(w, 4)
    local sk_fp = sketch.new(w, 4)
    local sk_host = sketch.new(w, 4)
    local k = p.topk
    state = {
        dict = dict,
        id = id,
        pid = ngx.worker.pid(),
        nworkers = ngx.worker.count() or 1,
        tick = p.tick,
        box = box,
        install = install,
        merged = {},
        dims = {
            dim(prefix .. "i4", "i4", sk_ip4, topk.new(k)),
            dim(prefix .. "s4", "s4", sk_sub4, topk.new(k)),
            dim(prefix .. "s6", "s6", sk_sub6, topk.new(k)),
            dim(prefix .. "u", "u", sk_uri, topk.new(k)),
            dim(prefix .. "f", "f", sk_fp, topk.new(k)),
            dim(prefix .. "h", "h", sk_host, topk.new(k)),
        },
    }
    -- Named handles for the request path. The dims array is what the timer walks.
    state.ip4 = state.dims[1]
    state.sub4, state.sub6 = state.dims[2], state.dims[3]
    state.uri = state.dims[4]
    state.fp = state.dims[5]
    state.host = state.dims[6]
    state.analyze = on_merged
end

local function signature(snap, now)
    local parts = { snap.mode or "" }
    local list = snap.list or {}
    now = now or (ngx and ngx.now() or 0)
    local default_ttl = cfg and cfg.params and cfg.params.ttl_base or 60
    for i = 1, #list do
        local r = list[i]
        local inc = r.incident or ""
        local u = math.floor(r.until_ts or 0)
        if not r.manual then
            local pub = published_until[inc]
            local ttl = r.ttl or default_ttl
            if pub and u >= pub and (pub - now) >= ttl * 0.5 then
                u = pub
            end
        end
        parts[#parts + 1] = inc
            .. (r.action or "")
            .. (r.key or "")
            .. (r.uri or "")
            .. (r.manual and "m" or "")
            .. tostring(u)
    end
    return table.concat(parts, "\0")
end

local function safe_reason(reason)
    local safe = reason_safe[reason]
    if not safe then
        safe = reason:gsub("[^%w_:]", "_")
        if reason_safe_n < 256 then
            reason_safe[reason] = safe
            reason_safe_n = reason_safe_n + 1
        end
    end
    return safe
end

local function tally(kind, reason)
    if kind == "allowed" then
        stats_allowed = stats_allowed + 1
    elseif kind == "limited" then
        stats_limited = stats_limited + 1
    elseif kind == "challenged" then
        stats_challenged = stats_challenged + 1
    elseif kind == "blocked" then
        stats_blocked = stats_blocked + 1
        if type(reason) == "string" and reason ~= "" then
            stats_reasons[reason] = (stats_reasons[reason] or 0) + 1
        end
    end
end

local remember_reasons
local log_window

local function flush_stats()
    if not shared then
        return
    end
    local reasons = stats_reasons
    stats_reasons = {}
    if stats_allowed > 0 then
        shared:incr("m:allowed", stats_allowed, 0)
        stats_allowed = 0
    end
    if stats_limited > 0 then
        shared:incr("m:limited", stats_limited, 0)
        stats_limited = 0
    end
    if stats_challenged > 0 then
        shared:incr("m:challenged", stats_challenged, 0)
        stats_challenged = 0
    end
    if stats_blocked > 0 then
        shared:incr("m:blocked", stats_blocked, 0)
        stats_blocked = 0
    end
    if next(reasons) then
        local pending = {}
        for reason, n in pairs(reasons) do
            local safe = safe_reason(reason)
            shared:incr("m:r:" .. safe, n, 0)
            if not known_reasons[safe] then
                pending[#pending + 1] = safe
            end
        end
        if #pending > 0 or next(name_retry) then
            remember_reasons(pending)
        end
    elseif next(name_retry) then
        remember_reasons({})
    end
    if next(stats_degraded) then
        for op, n in pairs(stats_degraded) do
            shared:incr("m:degraded:" .. op, n, 0)
        end
        stats_degraded = {}
        log.limited("gcra-degraded", ngx.ERR,
            "surge: rate-limit dict unwritable; limits are failing open")
    end
    -- sync.tick runs after this, so a failed flush is reported one tick late.
    local failed = state and state.flush_failed or 0
    if failed > flush_reported then
        shared:incr("m:degraded:flush", failed - flush_reported, 0)
        flush_reported = failed
        log.limited("flush-degraded", ngx.ERR,
            "surge: worker flush failed: " .. (state.flush_err or "?")
            .. "; window retained")
    end
    log_window()
end

-- The name list is one shared string. add() is the lock so two workers
-- cannot each write a copy that drops the other's new reason.
function remember_reasons(pending)
    for i = 1, #pending do
        local r = pending[i]
        if not known_reasons[r] then
            name_retry[r] = true
        end
    end
    if not shared or not next(name_retry) then
        return
    end
    local existing = shared:get("m:reason-names") or ""
    local need = false
    for reason in pairs(name_retry) do
        if metrics.has_line(existing, reason) then
            name_retry[reason] = nil
            known_reasons[reason] = true
        else
            need = true
        end
    end
    if not need then
        return
    end
    local deadline = ngx.now() + 0.05
    while not shared:add("m:reason-lock", 1, 0.5) do
        if ngx.now() >= deadline then
            return
        end
        ngx.sleep(0.001)
    end
    local known = shared:get("m:reason-names") or ""
    local grew = false
    for reason in pairs(name_retry) do
        if not metrics.has_line(known, reason) then
            if known ~= "" and known:sub(-1) ~= "\n" then
                known = known .. "\n"
            end
            known = known .. reason .. "\n"
            grew = true
        end
        known_reasons[reason] = true
    end
    if grew then
        shared:set("m:reason-names", known)
    end
    name_retry = {}
    shared:delete("m:reason-lock")
end

-- One line per 10s from the shared counters, not from this tick's locals.
-- Worker 0 logs it. Every worker has already incr'd the same keys.
function log_window()
    if not state or state.id ~= 0 then
        return
    end
    local now = ngx.now()
    if stats_log_at == 0 then
        stats_log_at = now
        shared:set("m:log:blocked", shared:get("m:blocked") or 0)
        shared:set("m:log:limited", shared:get("m:limited") or 0)
        shared:set("m:log:challenged", shared:get("m:challenged") or 0)
        return
    end
    if now - stats_log_at < 10 then
        return
    end
    stats_log_at = now
    local function delta(name)
        local cur = shared:get("m:" .. name) or 0
        local prev = shared:get("m:log:" .. name) or 0
        shared:set("m:log:" .. name, cur)
        local d = cur - prev
        if d < 0 then
            d = cur
        end
        return d
    end
    local blocked_n = delta("blocked")
    local limited_n = delta("limited")
    local challenged_n = delta("challenged")
    if blocked_n > 0 then
        ngx.log(ngx.NOTICE, "surge: blocked ", blocked_n, " requests in the last 10s")
    end
    if limited_n > 0 then
        ngx.log(ngx.NOTICE, "surge: limited ", limited_n, " requests in the last 10s")
    end
    if challenged_n > 0 then
        ngx.log(ngx.NOTICE, "surge: challenged ", challenged_n,
            " requests in the last 10s")
    end
end

-- What status() shows for one decision, and what on_decision receives.
local function view_of(r, now)
    return {
        dry_run = cfg.dry_run,
        incident = r.incident,
        action = r.action,
        reason = r.reason,
        target = (r.family == "fp" and fingerprint.short(r.key))
            or (r.family == "host" and r.key)
            or messages.label(r.key or "", r.bits, r.family == "v6"),
        uri = r.uri,
        message = r.message,
        ttl = r.ttl,
        expires_in = r.until_ts and math.max(0, math.floor(r.until_ts - now)) or nil,
    }
end

local function actions_of(list)
    local out = {}
    for i = 1, #(list or {}) do
        local r = list[i]
        out[r.incident or ""] = r.action
    end
    return out
end

-- on_decision may yield (HTTP, sleep). It runs in its own timer so a slow
-- hook cannot hold on_merged open while a later tick publishes, then
-- resume and publish its older snapshot over the newer one.
-- one drain timer, hooks run one at a time, queue capped at
-- NOTIFY_MAX; excess is dropped. A hook per timer if one slow hook must not
-- delay the rest.
local NOTIFY_MAX = 256
local notify_q = {}
local notify_busy = false

local function drain_notify(premature)
    if premature or notify_busy or #notify_q == 0 then
        return
    end
    notify_busy = true
    while #notify_q > 0 do
        local q = notify_q
        notify_q = {}
        for i = 1, #q do
            -- On reload the new leader takes over. Do not hold this worker open.
            if ngx.worker.exiting() then
                notify_busy = false
                return
            end
            -- expires_in as of delivery, not as of queueing.
            local ok, err = pcall(cfg.on_decision, view_of(q[i], ngx.now()))
            if not ok then
                ngx.log(ngx.ERR, "surge: on_decision failed: ", err)
            end
        end
    end
    notify_busy = false
end

local function notify(r)
    if #notify_q >= NOTIFY_MAX then
        log.limited("notify_full", ngx.WARN, "surge: on_decision queue full, dropped")
        return
    end
    notify_q[#notify_q + 1] = r
end

-- `old` is actions_of() the list before this tick. A new or changed
-- decision gets one log line and one on_decision call, on the leader.
-- Called after publish(), so a hook never sees a decision that failed to publish.
local function log_decisions(old, list)
    for i = 1, #list do
        local r = list[i]
        if r.action ~= "observe" and old[r.incident or ""] ~= r.action then
            ngx.log(ngx.NOTICE, "surge: ",
                cfg.dry_run and ("dry-run would " .. r.action .. ": ") or "",
                r.message or r.action or "")
            if cfg.on_decision then
                notify(r)
            end
        end
    end
end

local function sync_published_until(list)
    local next_pub = {}
    for i = 1, #(list or {}) do
        local r = list[i]
        if r.incident and not r.manual then
            next_pub[r.incident] = math.floor(r.until_ts or 0)
        end
    end
    published_until = next_pub
end

local function publish(snap, now)
    now = now or ngx.now()
    local list = snap.list or {}
    for i = 1, #list do
        if not list[i].body_html then
            respond.build(list[i], cfg.expose)
        end
    end
    local blob = decisions.encode(snap)
    local ok, err = state.dict:safe_set("dec", blob)
    if not ok then
        ngx.log(ngx.ERR, "surge: publish failed: ", err or "")
        return nil, err
    end
    local ver, verr = state.dict:incr("v:dec", 1, 0)
    if not ver then
        return nil, verr
    end
    install(snap)
    box.ver = ver
    sync_published_until(list)
    sig = signature(snap, now)
    -- Dry run must not install kernel blocks. The HTTP request is still allowed.
    if cfg.export_path and not cfg.dry_run then
        local wrote, werr = export.write(
            cfg.export_path, snap.list, now, 0.9, cfg.trusted)
        if not wrote then
            ngx.log(ngx.ERR, "surge: export failed: ", werr or "")
        end
    end
    return true
end

-- A guessable key is worse than no key: anyone who can reconstruct it can
-- mint a cookie for any subnet. Never fall back to the clock and pid.
local function new_secret()
    local ok, random = pcall(require, "resty.random")
    if ok and random.bytes then
        local raw = random.bytes(32, true)
        if raw then
            return sha.hex(raw)
        end
    end
    local f = io.open("/dev/urandom", "rb")
    if f then
        local raw = f:read(32)
        f:close()
        if raw and #raw == 32 then
            return sha.hex(raw)
        end
    end
    return nil
end

local function load_secrets()
    if not shared then
        return
    end
    local ver = shared:get("pow:ver") or 0
    if ver == secret_ver and secret_cur then
        return
    end
    secret_cur = shared:get("pow:cur")
    secret_prev = shared:get("pow:prev")
    secret_ver = ver
    secret_prev_ver = shared:get("pow:prev_ver") or 0
end

local function ensure_secret()
    if shared:get("pow:cur") then
        load_secrets()
        return
    end
    local secret = new_secret()
    if not secret then
        log.limited("pow_secret", ngx.ERR,
            "surge: no secure randomness available; proof-of-work cookies are disabled")
        return
    end
    if shared:add("pow:cur", secret) then
        shared:set("pow:at", ngx.now())
        shared:set("pow:ver", 1)
        shared:set("pow:prev_ver", 0)
    end
    load_secrets()
end

local function maybe_rotate_secret(now)
    local at = shared:get("pow:at") or 0
    local every = cfg.params.secret_rotate or 86400
    if now - at < every then
        return
    end
    -- Generate before moving the current key to prev, so a failed read
    -- cannot leave prev pointing at a key that is no longer current.
    local fresh = new_secret()
    if not fresh then
        log.limited("pow_secret", ngx.ERR,
            "surge: secret rotation skipped, no secure randomness available")
        return
    end
    local cur = shared:get("pow:cur")
    local ver = shared:get("pow:ver") or 1
    if cur then
        shared:set("pow:prev", cur)
        shared:set("pow:prev_ver", ver)
    end
    shared:set("pow:cur", fresh)
    shared:set("pow:at", now)
    shared:incr("pow:ver", 1, 0)
    load_secrets()
end

-- A manual decision from a parsed CIDR. Kept across analyzer ticks.
local function manual_record(it, rule, now)
    seq = seq + 1
    local ttl = it.ttl or cfg.params.ttl_base
    return {
        family = rule.v6 and "v6" or "v4",
        key = rule.bin,
        bits = rule.bits,
        action = it.action or "block",
        reason = it.reason or "manual",
        message = it.message or it.reason or "manual block",
        uri = it.uri,
        close = it.close and true or false,
        status = it.status or 403,
        ttl = ttl,
        until_ts = now + ttl,
        manual = it.manual ~= false,
        incident = it.incident or string.format("srg-%smanual-%x", incident_prefix, seq),
    }
end

-- True when decision `r` is exactly the network `rule` names. Auto /24 and
-- /64 keys are stored as the prefix bytes only, so pad before comparing.
local function same_net(r, rule)
    if r.family ~= (rule.v6 and "v6" or "v4") or r.bits ~= rule.bits then
        return false
    end
    local key = r.key or ""
    if #key < #rule.bin then
        key = key .. string.rep("\0", #rule.bin - #key)
    end
    return clientip.matches(rule, key)
end

-- A worker reports an address that keeps getting the challenge page
-- without solving it. The op carries it as hex because the op format is
-- split on NUL. IPv6 is blocked as its /64.
local function ignored_rule(hex)
    if not hex or (#hex ~= 8 and #hex ~= 32) or hex:find("[^%x]") then
        return nil
    end
    local bin = hex:gsub("%x%x", function(h)
        return string.char(tonumber(h, 16))
    end)
    if #bin == 16 then
        -- Prefix bytes only, like an auto /64 key, so the dedup below sees
        -- an existing auto block of the same net.
        return { bin = bin:sub(1, 8), bits = 64, v6 = true }
    end
    return { bin = bin, bits = 32, v6 = false }
end

-- status() queues block/unblock here instead of publishing from whatever
-- worker served it. A worker's list can be a tick stale, and publishing it
-- would drop a live block the leader then forgets. The leader is the only
-- writer of the snapshot.
local MAX_IGNORED = 16384

local function apply_ops(now)
    local dict = state.dict
    local list = box.list or {}
    local changed = false
    local blocked
    -- every challenge_ignored block rides in the one decision blob
    -- (~150 B each), so they stop at MAX_IGNORED. Past that an address just
    -- keeps getting the page. Give them their own blob if that bites.
    local room
    for _ = 1, 4096 do
        local op = dict:lpop("ops")
        if not op then
            break
        end
        local kind, arg, ttl_s = op:match("^(%a)%z(.-)%z(.*)$")
        local ttl = tonumber(ttl_s) or cfg.params.ttl_base
        local rule
        if kind == "c" then
            rule = ignored_rule(arg)
        else
            rule = arg and clientip.parse_cidr(arg)
        end
        if kind == "c" and rule then
            -- Several workers can report the same address in one window.
            if not blocked then
                blocked = {}
                for i = 1, #list do
                    local r = list[i]
                    if (r.action == "block" or r.close) and not r.uri
                        and (r.manual or r.close) and r.key
                    then
                        local k = (r.family == "v6" and r.bits == 64)
                            and r.key:sub(1, 8) or r.key
                        blocked[k .. "/" .. (r.bits or 0)] = true
                    end
                end
            end
            if not room then
                room = MAX_IGNORED
                for i = 1, #list do
                    if list[i].reason == "challenge_ignored" then
                        room = room - 1
                    end
                end
            end
            local id = rule.bin .. "/" .. rule.bits
            if not blocked[id] and room > 0 then
                room = room - 1
                blocked[id] = true
                -- close: a bot gets no body and no headers, just a closed socket.
                list[#list + 1] = manual_record({
                    ttl = ttl,
                    close = true,
                    reason = "challenge_ignored",
                    message = "Blocked " .. messages.label(rule.bin, rule.bits, rule.v6)
                        .. ": ignored the challenge page",
                }, rule, now)
                changed = true
            end
        elseif kind == "b" and rule then
            -- A second block of the same network replaces the first: its
            -- ttl is the one the operator just asked for.
            local keep = {}
            for i = 1, #list do
                local r = list[i]
                if not (r.manual and r.reason == "manual" and same_net(r, rule)) then
                    keep[#keep + 1] = r
                end
            end
            list = keep
            list[#list + 1] = manual_record({ ttl = ttl }, rule, now)
            changed = true
        elseif kind == "u" then
            local keep = {}
            for i = 1, #list do
                local r = list[i]
                if r.incident == arg or (rule and r.family ~= "fp" and same_net(r, rule)) then
                    -- The key starts over at observe. No immunity: a key
                    -- still flooding is limited again after `consecutive`
                    -- ticks. An exemption is what `allow` is for.
                    analyzer.forget(an, r)
                else
                    keep[#keep + 1] = r
                end
            end
            list = keep
            changed = true
        end
    end
    if changed then
        box.list = list
    end
end

-- Actions before a publish that failed. apply_ops already put its blocks in
-- box.list, so the next tick compares against this instead and still reports them.
local unpublished_old
local merging = false

local function restore_analyzer()
    local ver = state.dict:get("analyzer_v")
    if ver ~= nil and ver == analyzer_ver then
        return
    end
    local saved = state.dict:get("analyzer")
    if type(saved) == "string" then
        if saved ~= analyzer_saved then
            local prior = cjson.decode(saved)
            if type(prior) == "table" and type(prior.baseline) == "table" then
                analyzer.restore(an, prior, ngx.now())
                analyzer_saved = saved
            end
        end
        analyzer_ver = ver
    elseif analyzer_saved == "" then
        local prior = baseline.import(state.dict:get("baseline"))
        if prior then
            analyzer.restore(an, { baseline = prior }, ngx.now())
        end
    end
end

local function merge(merged)
    local now = ngx.now()
    maybe_rotate_secret(now)
    -- Before apply_ops: it appends queued blocks to box.list in place, and
    -- they must still count as new below.
    local old = unpublished_old or actions_of(box.list)
    apply_ops(now)
    -- Another leader may have saved a newer clock while this worker waited
    -- on the lease. Continue from that snapshot instead of overwriting it.
    restore_analyzer()
    local snap = analyzer.run(an, merged, now, box.list)
    if not bench_mode and snap.mode ~= box.mode then
        ngx.log(ngx.NOTICE, string.format(
            "surge: mode %s, rps %.0f, baseline %.0f",
            snap.mode or "", snap.rps or 0, snap.mean or 0))
    end
    local snap_sig = signature(snap, now)
    if bench_mode then
        -- Keep the decisions published for the benchmark. The analyzer
        -- would otherwise block the single load-generator address.
        box.mode = bench_mode
        box.sample = sample_of(bench_mode)
    elseif snap_sig ~= sig then
        if publish(snap, now) then
            unpublished_old = nil
            log_decisions(old, snap.list)
        else
            unpublished_old = old
        end
    end
    box.rps = snap.rps
    box.mean = snap.mean
    box.sigma = snap.sigma
    box.entropy = snap.entropy
    box.warming = snap.warming
    -- Only the leader computes these. status() on any worker reads this copy.
    state.dict:set("stat", cjson.encode({
        rps = snap.rps,
        mean = snap.mean,
        sigma = snap.sigma,
        entropy = snap.entropy,
        warming = snap.warming and true or false,
    }), state.tick * 8)
    -- The next start() continues this clock. Otherwise every reload spends
    -- the whole warmup with no automatic decisions.
    -- Rate and share history must survive together, including binary IP keys.
    if now - analyzer_saved_at < SAVE_EVERY then
        return
    end
    analyzer_saved_at = now
    local text, encode_err = cjson.encode(analyzer.snapshot(an))
    if not text then
        ngx.log(ngx.ERR, "surge: baseline encode failed: ", encode_err or "")
        return
    end
    if text and text ~= analyzer_saved then
        local ok, berr = state.dict:safe_set("analyzer", text)
        if ok then
            analyzer_saved = text
            analyzer_ver = state.dict:incr("analyzer_v", 1, 0)
        else
            ngx.log(ngx.ERR, "surge: baseline save failed: ", berr or "")
        end
    end
end

-- timer.every starts a tick even while the last one runs. If merge ever
-- yields, an older tick could resume and publish over a newer one; skip instead.
on_merged = function(merged)
    if merging then
        return
    end
    merging = true
    local ok, err = xpcall(merge, debug.traceback, merged)
    merging = false
    if not ok then
        error(err, 0)
    end
end

local function rule_trie(rules)
    if #rules == 0 then
        return nil
    end
    local t = decisions.new_trie()
    for i = 1, #rules do
        decisions.insert(t, rules[i].bin, rules[i].bits, true)
    end
    return t
end

local function allowed_ip(family, bin)
    return ipdb.hit(family == "v6" and allow6 or allow4, bin) ~= nil
end

local function trusted_ip(family, bin)
    return ipdb.hit(family == "v6" and trusted6 or trusted4, bin) ~= nil
end

local function allowed_path()
    local n = #allow_paths
    if n == 0 then
        return false
    end
    local uri = ngx.var.uri
    if not uri then
        return false
    end
    for i = 1, n do
        if has_prefix(uri, allow_paths[i]) then
            return true
        end
    end
    return false
end

local function accept_dec(dec)
    local p = dec.uri
    if not p then
        return true
    end
    local uri = ngx.var.uri
    return uri ~= nil and has_prefix(uri, p)
end

local function accept_manual_dec(dec)
    return dec.manual == true and accept_dec(dec)
end

-- One hash per key. The estimate after the add is the top-K gate: a new
-- key enters only at admit_share of this window.
local function tally_key(d, key, nbytes)
    local sk = d.sketch
    local h1, h2 = hash_pair(key, nbytes)
    local admit = add_hashed(sk, h1, h2, 1) >= cfg.params.admit_share * sk.total
    if nbytes then
        topk.add_prefix(d.topk, key, nbytes, h1, 1, admit)
    else
        topk.add(d.topk, key, 1, admit, h1)
    end
end

-- The key observe() tallies and protect() looks up. A long Host header is
-- cut to 128 bytes on both sides, or its decision could never match.
local function host_key()
    local host = ngx.var.host
    if host and #host > 128 then
        return host:sub(1, 128)
    end
    return host
end

local function observe(family, bin, fp_key, blocked_only, skip_ip)
    -- Every request that reaches the sketches, whatever its outcome. A
    -- site-challenged flood is counted here, not in stats_allowed.
    seen_n = seen_n + 1
    sample_n = sample_n + 1
    local mod = box.sample
    if mod > 1 and sample_n < mod then
        return
    end
    sample_n = 0

    if skip_ip then
        -- A trusted proxy with no untrusted XFF hop still counts toward
        -- global rps, without putting the proxy's own IP in top-K.
        local sk = (family == "v4" and state.ip4 or state.sub6).sketch
        sk.total = sk.total + 1
    elseif family == "v4" then
        tally_key(state.ip4, bin)
        if not blocked_only then
            tally_key(state.sub4, bin, 3)
        end
    else
        if blocked_only then
            state.sub6.sketch.total = state.sub6.sketch.total + 1
        else
            tally_key(state.sub6, bin, 8)
        end
    end
    -- A request already rejected by a terminal block keeps the rate honest,
    -- without letting its headers trigger host or fingerprint decisions.
    if blocked_only then
        return
    end

    local uri = ngx.var.uri
    if not uri or uri == "" then
        return
    end
    tally_key(state.uri, uri, #uri >= 128 and 128 or nil)
    if fp_key and state.fp then
        tally_key(state.fp, fp_key)
    end
    local host = host_key()
    if host and host ~= "" then
        tally_key(state.host, host)
    end
end

local function due_sample()
    local mod = box.sample or 1
    if mod <= 1 then
        return true
    end
    return sample_n + 1 >= mod
end

local function api_request()
    local uri = ngx.var.uri or ""
    local prefs = cfg.api or {}
    for i = 1, #prefs do
        if has_prefix(uri, prefs[i]) then
            return true
        end
    end
    local accept = ngx.var.http_accept
    if accept and string.find(accept, "json", 1, true) then
        local cookie = ngx.var.http_cookie
        if not cookie or cookie == "" then
            return true
        end
    end
    return false
end

local cookie_checked, cookie_pass, script_req

-- Verified cookie value -> { address, secret version } it was last
-- verified with. A viewer sends the same cookie on every request; one HMAC
-- per worker per 30s instead of one per request. A different address
-- re-verifies, because the cookie is bound to a /24 or /64. A new secret
-- version re-verifies, and an entry never outlives the cookie.
local pass_cache = require("resty.lrucache").new(20000)
local PASS_TTL = 30

-- Decisions a solved challenge cookie lets a browser through. A site-wide
-- challenge, manual or not, exists to be solved. On a /24 or a fingerprint
-- the solver is one of many behind the key, so every stage is skipped. On
-- the client's own address (/32, or the /64) only the challenge is: that
-- address is the flood itself, and one solve must not buy it an unlimited
-- rate through its own limit or block.
local function skippable(dec)
    if dec.family == "host" then
        return true
    end
    if dec.manual or dec.reason ~= "heavy_hitter" then
        return false
    end
    if dec.action == "challenge" or dec.family == "fp" then
        return true
    end
    return (dec.bits or 0) < (dec.family == "v6" and 64 or 32)
end

-- Count unsolved challenge pages per address across workers. At
-- chal_ignore pages in 10s the address is queued for a block, which
-- early() and the nftables export then pick up. Only navigations count:
-- a browser's fetch, image or script (Sec-Fetch-Dest set, not "document")
-- cannot run the page, so it is not ignoring it. A solve takes one back,
-- so a NAT of real users solving does not add up to a block. An address
-- that solved at all is not counted for pow_ttl: a feed reader or curl
-- behind the same NAT ignoring the page must not block its browsers.
-- a bot that sends Sec-Fetch-Dest: empty is never counted. It
-- still only ever gets the page; the block just saves the bytes.
local function note_page(bin)
    local limit = cfg.params.chal_ignore
    if not shared or not limit or limit <= 0 then
        return
    end
    local dest = ngx.var.http_sec_fetch_dest
    if dest and dest ~= "document" then
        return
    end
    if shared:get("cs:" .. bin) then
        return
    end
    local n = shared:incr("cf:" .. bin, 1, 0, 10)
    if n == limit then
        shared:rpush("ops", "c\0" .. sha.hex(bin) .. "\0" .. cfg.params.ttl_base)
    end
end

local function note_solved(bin)
    if not shared then
        return
    end
    shared:set("cs:" .. bin, true, cfg.params.pow_ttl or 1200)
    local key = "cf:" .. bin
    local n = shared:get(key)
    if n and n > 0 then
        shared:incr(key, -1)
    end
end

local function net_prefix(bin)
    return sub(bin, 1, #bin >= 16 and 8 or 3)
end

local function same_net_prefix(pfx, bin)
    local n = #bin >= 16 and 8 or 3
    if #pfx ~= n or #bin < n then
        return false
    end
    for i = 1, n do
        if byte(pfx, i) ~= byte(bin, i) then
            return false
        end
    end
    return true
end

local function verified(bin)
    if cookie_checked then
        return cookie_pass
    end
    cookie_checked = true
    cookie_pass = false
    local value = challenge.find(ngx.var.http_cookie)
    if not value then
        return false
    end
    local hit = pass_cache:get(value)
    if hit and hit[2] == secret_ver and same_net_prefix(hit[1], bin) then
        cookie_pass = true
        return true
    end
    local now = ngx.now()
    cookie_pass = challenge.valid_value(value, bin, now,
        secret_cur, secret_prev, secret_ver, secret_prev_ver)
    if cookie_pass then
        local dot = find(value, ".", 4, true)
        local exp = dot and tonumber(sub(value, 4, dot - 1)) or 0
        local left = exp - now
        if left > 0 then
            pass_cache:set(value, { net_prefix(bin), secret_ver }, left < PASS_TTL and left or PASS_TTL)
        end
    end
    return cookie_pass
end

local function wants_cookie(dec)
    return dec and skippable(dec)
        and (dec.action == "block" or dec.action == "challenge"
            or dec.action == "limit" or dec.close)
end

-- One GCRA per decision in the shared dict, so the rate and the burst are
-- the node's. Per worker, a client on every worker got workers x burst,
-- and one pinned to a single worker got rate / workers.
-- one hot shm key per decision. No measurable cost at 2 workers
-- (make bench-cost, site limit row). Per-worker GCRA with burst / workers
-- if many workers contend on it.
local function limit_denied(dec)
    local rate = dec.rate or cfg.params.limit_rps
    if rate < 0.001 then
        rate = 0.001
    end
    local interval, tau = gcra.params(rate, cfg.params.gcra_burst)
    local allow, failed = gcra.shared(shared, "rl:" .. (dec.incident or ""),
        ngx.now(), interval, tau, cfg.params.ttl_base)
    if failed then
        stats_degraded[failed] = (stats_degraded[failed] or 0) + 1
    end
    if allow then
        return nil
    end
    return dec, 429
end

local function try_pow(bin)
    local nonce = ngx.var.arg_srg_pow
    local token = ngx.var.arg_srg_ch
    if not nonce or nonce == "" or not token or token == "" then
        return nil
    end
    local bits = cfg.params.pow_bits or 16
    local ttl = cfg.params.pow_ttl or 1200
    if not challenge.proof_ok(token, nonce, bits, ngx.now(), bin, ttl) then
        return nil
    end
    if not secret_cur then
        return nil
    end
    local value = challenge.issue(bin, ngx.now(), ttl, bits, secret_ver, secret_cur)
    if not value then
        return nil
    end
    return challenge.cookie_header(value, ttl, ngx.var.scheme == "https")
end

local function return_target()
    -- request_uri is the raw path and query, percent-encoding included.
    local uri = ngx.var.request_uri
    return challenge.safe_target(uri)
end

-- Returns a decision, "page", "solved", or nil. No ngx.exit in here.
local function apply_dec(dec, bin, pass, proxy_self)
    if not dec then
        return nil
    end
    if cfg.dry_run then
        if dec.action == "block" or dec.close then
            if cfg.on_block then
                pcall(cfg.on_block, dec)
            end
        end
        if dec.action and dec.action ~= "observe" then
            log.limited("dry:" .. (dec.incident or ""), ngx.NOTICE,
                "surge: dry-run would " .. dec.action .. " "
                .. (dec.incident or "") .. " " .. (dec.reason or ""))
        end
        return nil
    end
    if skippable(dec) then
        if pass or script_req then
            return nil
        end
        -- Accept a solved proof even after a /24 or fp decision advanced to
        -- block while the browser was still hashing.
        local baked = try_pow(bin)
        if baked then
            note_solved(bin)
            return "solved", baked
        end
    end
    if dec.action == "block" or dec.close then
        return dec
    end
    if dec.action == "challenge" then
        -- The page's own script must load for the challenge to be solved.
        if script_req then
            return nil
        end
        if api_request() then
            -- A whole site cannot 403 its API. Hold it to the site rate.
            if dec.family == "host" then
                return limit_denied(dec)
            end
            return dec, 403
        end
        local bits = cfg.params.pow_bits or 16
        local ttl = cfg.params.pow_ttl or 1200
        local token = challenge.token(bin, ngx.now(), ttl, bits)
        local html = token and challenge.page(token, bits, return_target(),
            ngx.req.get_method())
        if not html then
            return nil
        end
        if not proxy_self then
            note_page(bin)
        end
        return "page", html
    end
    if dec.action == "limit" then
        return limit_denied(dec)
    end
    return nil
end

-- Returns a decision to deny, or nil to continue. No ngx.exit in here.
local function protect_inner()
    cookie_checked = false
    cookie_pass = false
    if cfg.test_hooks and ngx.var.arg_surge_fail == "1" then
        error("injected")
    end

    local raw = ngx.var.binary_remote_addr
    if not raw then
        return nil
    end
    -- Header read only for a trusted peer that real_ip has not already
    -- rewritten. Everyone else stays on the one binary address.
    local xff, rewritten
    if cfg.trusted[1] then
        local fam0, bin0 = clientip.identity(raw)
        if fam0 and clientip.peer_trusted(bin0, cfg.trusted) then
            local orig = ngx.var.realip_remote_addr
            local cur = ngx.var.remote_addr
            rewritten = orig and orig ~= "" and cur and orig ~= cur or false
            if not rewritten then
                xff = ngx.var[cfg.client_var]
            end
        end
    end
    local family, bin = clientip.identity(raw)
    if not family then
        return nil
    end
    -- No options table on this path. client_addr() allocates one and is
    -- only used when the peer is a trusted proxy.
    if xff then
        local fam2, bin2 = clientip.client_from_xff(xff, cfg.trusted, 8)
        if fam2 and not rewritten then
            family, bin = fam2, bin2
        end
    end
    local proxy_self = cfg.trusted[1] ~= nil and not rewritten
        and trusted_ip(family, bin)
    if proxy_self then
        log.limited("trusted_xff", ngx.WARN,
            "surge: trusted proxy peer had no untrusted client in " .. cfg.client_header)
    end

    local chal_live = box.chal_n > 0
        or ((box.chal_until or 0) > 0 and ngx.now() < box.chal_until)
    local good = family == "v6" and box.good6 or box.good4
    if allowed_ip(family, bin) or allowed_path() or ipdb.hit(good, bin) then
        if chal_live and ngx.var.uri == challenge.SCRIPT_PATH then
            return "script"
        end
        return nil
    end
    -- The uri is read only while a challenge is live or recently served.
    script_req = chal_live and ngx.var.uri == challenge.SCRIPT_PATH

    local trie = family == "v6" and box.trie6 or box.trie4
    local dec = decisions.lookup(trie, bin,
        proxy_self and accept_manual_dec or accept_dec)

    if not proxy_self then
        local rep = family == "v6" and box.rep6 or box.rep4
        local listed = ipdb.hit(rep, bin)
        if listed and not cfg.dry_run then
            return listed
        end
        if listed then
            log.limited("dry:" .. listed.incident, ngx.NOTICE,
                "surge: dry-run would block " .. listed.incident
                .. " " .. (listed.reason or ""))
        end
    end

    local hard_block = not cfg.dry_run and dec and not skippable(dec)
        and (dec.action == "block" or dec.close)

    -- A live fingerprint decision needs the key on every request. Otherwise
    -- only the sampled requests are counted, so only those are built. Normal
    -- mode samples them too: a spike that goes straight to attack would
    -- otherwise meet its own browsers' fingerprints for the first time.
    local want_fp = false
    if not hard_block then
        if cfg.test_hooks and ngx.var.arg_surge_fp == "1" then
            want_fp = true
        elseif (box.fp_n or 0) > 0 or due_sample() then
            want_fp = true
        end
    end
    local fp_key
    if want_fp then
        fp_key = fingerprint.capture()
    end
    local fpdec
    if fp_key and box.fp then
        fpdec = box.fp[fp_key]
        if fpdec and not accept_dec(fpdec) then
            fpdec = nil
        end
    end

    -- Host is read only while some site has a decision.
    local hostdec
    if box.host_n > 0 then
        hostdec = box.hosts[host_key() or ""]
    end

    -- No decision means nothing for the cookie to skip. Attack mode would
    -- otherwise read and parse Cookie on every request.
    local pass = false
    if (dec or fpdec or hostdec)
        and (wants_cookie(dec) or wants_cookie(fpdec) or wants_cookie(hostdec))
    then
        pass = verified(bin)
    end
    -- A heavy-hitter block is enforced here, not in early(), so this cookie
    -- can still let a solved browser through.
    local out, extra = apply_dec(dec, bin, pass, proxy_self)
    if not out then
        out, extra = apply_dec(fpdec, bin, pass, proxy_self)
    end
    if not out then
        out, extra = apply_dec(hostdec, bin, pass, proxy_self)
    end
    if out then
        -- A denied request is counted like any other. A capped or
        -- challenged key that vanished from the sketches would look like
        -- it stopped: its challenge could never become a block, and the
        -- rate would read normal in the middle of the flood.
        if out ~= "solved" then
            local is_block = type(out) == "table"
                and (out.action == "block" or out.close)
            observe(family, bin, fp_key, is_block, proxy_self)
        end
        return out, extra
    end
    if chal_live and not cfg.dry_run then
        local baked = try_pow(bin)
        if baked then
            note_solved(bin)
            return "solved", baked
        end
    end

    if cfg.test_hooks and ngx.var.arg_surge_fp == "1" and fp_key then
        ngx.header["X-Surge-Fp"] = fp_key
        if ngx.ctx and type(ngx.ctx.ja4) == "string" then
            ngx.header["X-Surge-Ja4"] = ngx.ctx.ja4
        end
    end

    observe(family, bin, fp_key, false, proxy_self)
    if script_req then
        return "script"
    end
    return nil
end

local function deny(dec, status_override)
    if cfg.on_block then
        pcall(cfg.on_block, dec)
    end
    if dec.close and not status_override then
        return ngx.exit(444)
    end
    local status = status_override or dec.status or 403
    ngx.status = status
    ngx.header["X-Surge-Incident"] = dec.incident
    if dec.reason_hdr and dec.reason_hdr ~= "" then
        ngx.header["X-Surge-Reason"] = dec.reason_hdr
    end
    local accept = ngx.var.http_accept
    local body, kind
    if accept and string.find(accept, "json", 1, true) then
        body = dec.body_json
        kind = "application/json"
    else
        body = dec.body_html
        kind = "text/html; charset=utf-8"
    end
    ngx.header["Content-Type"] = kind
    ngx.header["Content-Length"] = #body
    ngx.print(body)
    return ngx.exit(status)
end

local function feed_groups()
    local groups, parts = {}, {}
    local cache = feed_rt.cache
    for i = 1, #cfg.feeds do
        local d = feeds.describe(cfg.feeds[i])
        local path = d.kind == "file" and d.path or feeds.list_path(cfg.feed_dir, d.name)
        local fmt = d.kind == "file" and d.format or "cidr"
        local sum, body = feeds.hash_file(path)
        local err = feeds.read_note(cfg.feed_dir, d.name)
        local cidrs
        if sum then
            local hit = cache[d.name]
            if hit and hit.path == path and hit.fmt == fmt and hit.sum == sum then
                cidrs = hit.cidrs
            else
                -- A saved remote list is always plain CIDR lines; d.format only
                -- describes the source document.
                cidrs = feeds.read_list(path, fmt, body) or {}
                cache[d.name] = { path = path, fmt = fmt, sum = sum, cidrs = cidrs }
            end
        else
            cache[d.name] = nil
            cidrs = {}
        end
        groups[#groups + 1] = {
            name = d.name,
            allow = d.allow,
            cidrs = cidrs,
            error = err,
        }
        parts[#parts + 1] = d.name .. ":" .. tostring(sum or 0) .. ":" .. (err or "")
    end
    return groups, table.concat(parts, "|")
end

local function apply_feeds()
    if not cfg or #cfg.feeds == 0 or not box then
        return
    end
    local groups, stamp = feed_groups()
    if feed_rt.loaded and stamp == feed_rt.sig then
        return
    end
    local db = ipdb.compile(groups, cfg.expose)
    box.rep4, box.rep6 = db.block4, db.block6
    box.good4, box.good6 = db.allow4, db.allow6
    box.feed_report = db.report
    feed_rt.sig = stamp
    feed_rt.loaded = true
end

local function maybe_reload_feeds()
    if not cfg or #cfg.feeds == 0 or not shared then
        return
    end
    local ver = shared:get("feeds:version") or 0
    local now = ngx.now()
    if feed_rt.loaded and ver == box.feed_ver and now < feed_rt.next_check then
        return
    end
    apply_feeds()
    box.feed_ver = ver
    feed_rt.next_check = now + (cfg.params.feed_poll or 30)
end

local function refresh_remote()
    local changed = false
    local now = ngx.now()
    for i = 1, #cfg.feeds do
        local d = feeds.describe(cfg.feeds[i])
        if d.kind == "remote" and d.url then
            local due = feed_rt.next_fetch[d.name]
            if not due or now >= due then
                local path = feeds.list_path(cfg.feed_dir, d.name)
                local old = feeds.read_list(path, "cidr")
                local old_n = old and #old or 0
                local body, ferr, res = feeds.fetch(d.url, { etag = feed_rt.etag[d.name] })
                feed_rt.next_fetch[d.name] = now + d.interval
                if ferr == "not modified" then
                    -- The copy on disk stays the active list.
                elseif not body then
                    feeds.write_note(cfg.feed_dir, d.name, ferr or "fetch failed")
                    ngx.log(ngx.ERR, "surge: feed ", d.name, " fetch failed: ", ferr or "")
                else
                    local status, why = feeds.apply_body(
                        cfg.feed_dir, d.name, body, d.format, old_n)
                    local stored = status == "updated"
                    -- ETag is recorded only after the list is on disk. A 304
                    -- on the next fetch would otherwise freeze a missing file.
                    feeds.remember_etag(feed_rt.etag, d.name, res, stored)
                    if not stored then
                        ngx.log(ngx.ERR, "surge: feed ", d.name, " rejected: ", why or "")
                    else
                        changed = true
                        ngx.log(ngx.NOTICE, "surge: feed ", d.name, " updated, ",
                            why, " networks")
                    end
                end
            end
        end
    end
    if changed then
        shared:incr("feeds:version", 1, 0)
    end
end

local function on_feed_timer(premature)
    if premature then
        return
    end
    local ok, err = xpcall(refresh_remote, debug.traceback)
    if not ok then
        ngx.log(ngx.ERR, "surge: feed refresh failed: ", err)
    end
end

local function on_tick(premature)
    if premature then
        return
    end
    maybe_reload_feeds()
    load_secrets()
    local seen = seen_n
    seen_n = 0
    flush_stats()
    local ok, err = xpcall(sync.tick, debug.traceback, state)
    if not ok then
        ngx.log(ngx.ERR, "surge: tick failed: ", err)
    end
    -- An accepted timer can be skipped at the running cap; retry each tick.
    if not notify_busy and #notify_q > 0 then
        local scheduled, notify_err = ngx.timer.at(0, drain_notify)
        if not scheduled then
            log.limited("notify_timer", ngx.ERR,
                "surge: on_decision timer failed: " .. (notify_err or ""))
        end
    end
    load_sample = math.floor(seen / SAMPLE_TARGET)
    if box then
        box.sample = sample_of(box.mode)
    end
    if err_n > 0 then
        ngx.log(ngx.ERR, "surge: ", err_n, " internal error(s) this tick: ",
            err_last or "")
        err_n = 0
        err_last = nil
    end
end

function _M.init()
    local process = require "ngx.process"
    local ok, err = process.enable_privileged_agent()
    if not ok then
        error("surge: enable_privileged_agent failed: " .. (err or "unknown"))
    end
    agent_on = true
end

function _M.start(opts)
    local phase = ngx.get_phase()
    if phase ~= "init_worker" then
        error("surge: start() must be called from init_worker_by_lua (called in "
            .. phase .. ")")
    end

    local ok_cfg, parsed = pcall(config.parse, opts)
    if not ok_cfg then
        start_err = tostring(parsed)
        error(parsed, 0)
    end
    cfg = parsed
    cfg.params.api_prefixes = cfg.api
    if config.needs_agent(cfg.feeds) and not agent_on then
        error("surge: url feeds need the privileged agent. Add this in the http {} block:\n"
            .. "    init_by_lua_block { require(\"resty.surge\").init() }")
    end
    if config.needs_agent(cfg.feeds) and not pcall(require, "resty.http") then
        error("surge: url feeds need lua-resty-http. Install it with: "
            .. "opm get pintsized/lua-resty-http")
    end

    local dict = config.open_dict(cfg.dict)
    shared = dict
    published_until = {}
    feed_rt.cache = {}
    ja4_ok = nil
    ngx_ssl = nil
    reason_safe = {}
    reason_safe_n = 0
    known_reasons = {}
    box = empty_box()
    box.sample = cfg.params.sample
    allow4 = rule_trie(cfg.allow4)
    allow6 = rule_trie(cfg.allow6)
    allow_paths = cfg.paths
    local t4, t6 = {}, {}
    for i = 1, #cfg.trusted do
        if cfg.trusted[i].v6 then
            t6[#t6 + 1] = cfg.trusted[i]
        else
            t4[#t4 + 1] = cfg.trusted[i]
        end
    end
    trusted4 = rule_trie(t4)
    trusted6 = rule_trie(t6)
    local id = ngx.worker.id()
    if id == nil then
        -- Privileged agent. Downloads run here because workers may be
        -- unprivileged and must not all hit the feed URLs. Only this
        -- process writes to feed_dir, so workers never create or own it.
        local ptype = require("ngx.process").type()
        if ptype == "privileged agent" and config.needs_agent(cfg.feeds) then
            feeds.ensure_dir(cfg.feed_dir)
            local ok, err = ngx.timer.at(0, on_feed_timer)
            if not ok then
                error("surge: feed timer failed: " .. (err or ""))
            end
            ok, err = ngx.timer.every(60, on_feed_timer)
            if not ok then
                error("surge: feed timer failed: " .. (err or ""))
            end
        end
        started = true
        return
    end

    if #cfg.feeds > 0 then
        apply_feeds()
    end

    make_state(dict, id)
    incident_prefix = string.format("%x-%x-", state.pid, math.floor(ngx.now() * 1000))
    if id == 0 then
        an = analyzer.new(cfg.params, incident_prefix)
        restore_analyzer()
    end
    started = true

    ensure_secret()
    if id == 0 and #cfg.trusted == 0 then
        ngx.log(ngx.NOTICE,
            "surge: no trusted_proxies set; the TCP peer is treated as the client. "
            .. "Behind a CDN or load balancer, set trusted_proxies or use nginx real_ip, "
            .. "or a block can take the proxy down with the attacker.")
    end
    if id == 0 and #cfg.trusted > 0 then
        ngx.log(ngx.NOTICE,
            "surge: trusted_proxies is set; early() will not close the handshake, "
            .. "because the TCP peer is the proxy.")
    end

    local ok, err = ngx.timer.at(0, on_tick)
    if not ok then
        error("surge: timer.at failed: " .. (err or ""))
    end
    ok, err = ngx.timer.every(cfg.params.tick, on_tick)
    if not ok then
        error("surge: timer.every failed: " .. (err or ""))
    end
end

function _M.protect()
    if not started or not state then
        return
    end
    local ok, dec, status = xpcall(protect_inner, debug.traceback)
    if not ok then
        note_error(dec)
        tally("allowed")
        return
    end
    if dec == "page" then
        tally("challenged")
        ngx.status = 403
        ngx.header["Content-Type"] = "text/html; charset=utf-8"
        ngx.header["Cache-Control"] = "no-store"
        -- The inline bootstrap and the same-origin proof script only. No
        -- external load, no framing, no form post to another origin.
        ngx.header["Content-Security-Policy"] =
            "default-src 'none'; script-src 'self' 'unsafe-inline'; "
            .. "connect-src 'self'; base-uri 'none'; form-action 'self'; "
            .. "frame-ancestors 'none'"
        ngx.print(status or "")
        return ngx.exit(403)
    end
    if dec == "script" then
        tally("allowed")
        ngx.header["Content-Type"] = "application/javascript"
        ngx.header["Cache-Control"] = "public, max-age=86400"
        ngx.header["Content-Length"] = #challenge.SCRIPT
        ngx.print(challenge.SCRIPT)
        return ngx.exit(200)
    end
    if dec == "solved" then
        tally("allowed")
        ngx.status = 204
        ngx.header["Set-Cookie"] = status
        ngx.header["Cache-Control"] = "no-store"
        ngx.header["Content-Length"] = 0
        return ngx.exit(204)
    end
    if dec then
        local reason = dec.reason
        if status == 429 or dec.action == "limit" then
            tally("limited", reason)
        elseif dec.action == "challenge" then
            tally("challenged", reason)
        else
            tally("blocked", reason)
        end
        deny(dec, status)
        return
    end
    tally("allowed")
end

local function early_accept(d)
    if d.uri or d.reason == "heavy_hitter" then
        return false
    end
    return d.action == "block" or d.close
end

local function early_hit(bin, family)
    -- Same allow rules as protect(), minus paths: ClientHello has no URI,
    -- so a path allow is applied on the HTTP request instead.
    if allowed_ip(family, bin) then
        return nil
    end
    local good = family == "v6" and box.good6 or box.good4
    if ipdb.hit(good, bin) then
        return nil
    end
    local trie = family == "v6" and box.trie6 or box.trie4
    local dec = decisions.lookup(trie, bin, early_accept)
    if dec then
        return dec
    end
    local rep = family == "v6" and box.rep6 or box.rep4
    return ipdb.hit(rep, bin)
end

local function early_peer()
    local ssl = ngx_ssl
    if not ssl then
        ssl = require "ngx.ssl"
        ngx_ssl = ssl
    end
    local addr, typ = ssl.raw_client_addr()
    if typ ~= "inet" and typ ~= "inet6" then
        return nil
    end
    local family, bin = clientip.identity(addr)
    if not family then
        return nil
    end
    return early_hit(bin, family)
end

function _M.early()
    if not started or not state or not box then
        return
    end
    -- The TCP peer is the proxy. Closing it would blackhole the CDN.
    if cfg.trusted[1] then
        return
    end
    local ok, dec = xpcall(early_peer, debug.traceback)
    if not ok then
        note_error(dec)
        return
    end
    if dec then
        if not cfg.dry_run then
            return ngx.exit(ngx.ERROR)
        end
        log.limited("dry-early:" .. (dec.incident or ""), ngx.NOTICE,
            "surge: dry-run would close the handshake for " .. (dec.incident or ""))
    end
    if ja4_ok == nil then
        ja4_ok = ja4.available()
    end
    if ja4_ok then
        local jok, val = pcall(ja4.capture)
        if jok and type(val) == "string" then
            ngx.ctx.ja4 = val
        end
    end
end

local function norm_authority(scheme, auth)
    auth = auth:lower()
    if scheme == "http" then
        return (auth:gsub(":80$", ""))
    elseif scheme == "https" then
        return (auth:gsub(":443$", ""))
    end
    return auth
end

-- Any page the operator visits can make their browser POST here, and this
-- location is usually guarded by network only. A browser names the
-- request's origin on a POST, so refuse one from another site. curl and
-- scripts send neither header.
local function same_origin()
    local site = ngx.var.http_sec_fetch_site
    if site and site ~= "same-origin" and site ~= "none" then
        return false
    end
    local origin = ngx.var.http_origin
    if not origin then
        return true
    end
    local oscheme, host = origin:match("^(%a[%w+.-]*)://([^/]+)$")
    if not host then
        return false
    end
    oscheme = oscheme:lower()
    local rscheme = (ngx.var.scheme or "http"):lower()
    if rscheme == "https" and oscheme == "http" then
        return false
    end
    return norm_authority(oscheme, host)
        == norm_authority(rscheme, ngx.var.http_host or "")
end

local function decode_arg(v)
    if type(v) ~= "string" or v == "" then
        return nil
    end
    if v:find("%", 1, true) then
        if ngx.unescape_uri then
            v = ngx.unescape_uri(v)
        else
            v = v:gsub("%%(%x%x)", function(h)
                return string.char(tonumber(h, 16))
            end)
        end
    end
    if v == "" or v:find("%z") then
        return nil, "invalid parameter"
    end
    return v
end

-- A block wider than this takes a whole region of the internet off the
-- node, kernel included once exported.
local MIN_BLOCK_BITS = { v4 = 8, v6 = 16 }

function _M.status()
    if ngx.var.arg_format == "html" then
        local dashboard = require "resty.surge.dashboard"
        ngx.header["Content-Type"] = "text/html; charset=utf-8"
        ngx.header["Content-Security-Policy"] = dashboard.CSP
        ngx.print(dashboard.HTML)
        return
    end
    ngx.header["Content-Type"] = "application/json"
    if not started or not box then
        ngx.status = 500
        ngx.print(cjson.encode({ error = start_err
            and ("surge config rejected, requests are not protected: " .. start_err)
            or "surge not started" }))
        return
    end
    if state then
        sync.pull(state)
    end

    if ngx.req.get_method() == "POST" and state then
        if not same_origin() then
            ngx.status = 403
            ngx.print('{"ok":false,"error":"cross-site request"}')
            return
        end
        local raw_unblock = ngx.var.arg_unblock
        local raw_block = ngx.var.arg_block
        local unblock, uerr = decode_arg(raw_unblock)
        local blockip, berr = decode_arg(raw_block)
        if uerr or berr then
            ngx.status = 400
            ngx.print(cjson.encode({ ok = false, error = uerr or berr }))
            return
        end
        local ttl = tonumber(ngx.var.arg_ttl)
        if not ttl or ttl <= 0 then
            ttl = cfg.params.ttl_base
        elseif ttl > 31536000 then
            ttl = 31536000
        end
        local op, name
        if unblock and unblock ~= "" then
            -- An incident id, or the exact address/CIDR of a decision. This
            -- worker's copy of the list is at most a tick old.
            local rule = clientip.parse_cidr(unblock)
            local found = false
            local list = box.list or {}
            for i = 1, #list do
                local r = list[i]
                if r.incident == unblock or (rule and r.family ~= "fp" and same_net(r, rule)) then
                    found = true
                    break
                end
            end
            if not found then
                ngx.status = 404
                ngx.print('{"ok":false,"error":"no such decision"}')
                return
            end
            op, name = "u\0" .. unblock .. "\0" .. ttl, "unblock"
        elseif blockip and blockip ~= "" then
            local rule, err = clientip.parse_cidr(blockip)
            if rule and rule.bits < MIN_BLOCK_BITS[rule.v6 and "v6" or "v4"] then
                rule, err = nil, "prefix wider than /" .. MIN_BLOCK_BITS[rule.v6 and "v6" or "v4"]
            end
            if not rule then
                ngx.status = 400
                ngx.print(cjson.encode({ ok = false, error = err }))
                return
            end
            op, name = "b\0" .. blockip .. "\0" .. ttl, "block"
        end
        if op then
            local ok, err = state.dict:rpush("ops", op)
            if not ok then
                ngx.status = 500
                ngx.print(cjson.encode({ ok = false, error = err }))
                return
            end
            -- The leader applies it on its next tick.
            ngx.print(cjson.encode({ ok = true, op = name, applies_within = cfg.params.tick }))
            return
        end
    end

    local dict = state and state.dict
    local degraded
    if dict then
        degraded = {
            lock = dict:get("m:degraded:lock") or 0,
            write = dict:get("m:degraded:write") or 0,
            flush = dict:get("m:degraded:flush") or 0,
        }
    end
    if ngx.var.arg_format == "prometheus" then
        local reasons = {}
        if dict then
            local names = dict:get("m:reason-names") or ""
            for reason in names:gmatch("[^\n]+") do
                reasons[reason] = dict:get("m:r:" .. reason) or 0
            end
        end
        ngx.header["Content-Type"] = "text/plain; version=0.0.4"
        ngx.print(metrics.prometheus({
            mode = box.mode,
            decisions = box.list and #box.list or 0,
            feeds = box.feed_report,
            totals = {
                allowed = dict and dict:get("m:allowed") or 0,
                limited = dict and dict:get("m:limited") or 0,
                challenged = dict and dict:get("m:challenged") or 0,
                blocked = dict and dict:get("m:blocked") or 0,
            },
            reasons = reasons,
            degraded = degraded,
        }))
        return
    end

    local now = ngx.now()
    -- array_mt: no decisions is [], not {}. Clients iterate it.
    local view = setmetatable({}, cjson.array_mt)
    local list = box.list or {}
    for i = 1, #list do
        view[i] = view_of(list[i], now)
    end
    local st = dict and cjson.decode(dict:get("stat") or "null")
    if type(st) ~= "table" then
        st = {}
    end
    local body = {
        mode = box.mode,
        dry_run = cfg.dry_run,
        warming = st.warming and true or false,
        rps = st.rps,
        baseline_mean = st.mean,
        baseline_sigma = st.sigma,
        entropy = st.entropy,
        version = box.ver,
        decisions = view,
        errors = err_at,
        worker = state and state.id or nil,
        shared_free = dict and dict:free_space() or nil,
        shared_capacity = dict and dict:capacity() or nil,
        degraded = degraded,
        feeds = box.feed_report,
    }
    ngx.print(cjson.encode(body))
end

-- Pin the mode for a benchmark. Refuses to run unless test_hooks is on,
-- so a production config cannot stick the process in attack mode.
function _M._bench_mode(mode)
    if not cfg or not cfg.test_hooks then
        return nil, "surge: test hooks are off"
    end
    if mode ~= "normal" and mode ~= "elevated" and mode ~= "attack" then
        return nil, "surge: bad bench mode"
    end
    bench_mode = mode
    box.mode = mode
    box.sample = sample_of(mode)
    return true
end

-- Add manual decisions and publish. Kept across analyzer ticks because
-- they are marked manual. This worker applies them now; the others on
-- the next tick.
function _M._publish(items, mode)
    if not started or not state then
        return nil, "surge not started"
    end
    local list = {}
    local prev = box.list or {}
    for i = 1, #prev do
        list[#list + 1] = prev[i]
    end
    local now = ngx.now()
    for i = 1, #items do
        local it = items[i]
        if it.host then
            -- ngx.var.host is always lowercase.
            -- Cut like host_key() cuts the request's Host, or it never matches.
            local rec = manual_record(it, { bin = it.host:lower():sub(1, 128), bits = 0 }, now)
            rec.family = "host"
            list[#list + 1] = rec
        else
            local rule, err = clientip.parse_cidr(it.cidr)
            if not rule then
                return nil, err
            end
            list[#list + 1] = manual_record(it, rule, now)
        end
    end
    return publish({
        mode = mode or box.mode,
        list = list,
        rps = box.rps,
        mean = box.mean,
        sigma = box.sigma,
        entropy = box.entropy,
    })
end

return _M
