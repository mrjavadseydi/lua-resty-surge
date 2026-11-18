-- Per-worker flush and the leader's merge.
-- Runs from a timer, never from a request. The hot path does not touch
-- the shared dict; this is the only place that does, once per tick.
--
-- Worker 0 takes a shared-dict lease (pid, TTL of a few ticks). During a
-- reload two processes both have id 0; add() keeps a single owner, and the
-- new worker 0 picks the lease up on the tick after the old pid expires.

local bit = require "bit"
local band, rshift = bit.band, bit.rshift
local byte = string.byte
local char = string.char
local sub = string.sub
local decisions = require "resty.surge.decisions"

local _M = {}

local LEASE = "leader"

local function u16(n)
    n = math.floor(n)
    if n < 0 then n = 0 elseif n > 65535 then n = 65535 end
    return char(band(n, 0xff), band(rshift(n, 8), 0xff))
end

local function u32(n)
    if n < 0 then
        n = 0
    elseif n > 4294967295 then
        n = 4294967295
    end
    n = math.floor(n)
    return char(
        band(n, 0xff),
        band(rshift(n, 8), 0xff),
        band(rshift(n, 16), 0xff),
        band(rshift(n, 24), 0xff)
    )
end

local function r16(s, i)
    local a, b = byte(s, i, i + 1)
    if not b then
        return nil, i
    end
    return a + b * 256, i + 2
end

local function r32(s, i)
    local a, b, c, d = byte(s, i, i + 3)
    if not d then
        return nil, i
    end
    return a + b * 256 + c * 65536 + d * 16777216, i + 4
end

function _M.encode_topk(tk, scale, total, seq, ticks)
    scale = scale or 1
    total = total or 0
    -- total is the raw sketch count for the window. The leader multiplies
    -- both the entries and this total by `scale`, so shares stay honest.
    local parts = { u16(scale), u32(total), u16(tk.used) }
    local slots = tk.slots
    for i = 1, tk.used do
        local e = slots[i]
        local key = e.key or ""
        parts[#parts + 1] = u16(#key)
        parts[#parts + 1] = key
        parts[#parts + 1] = u32(e.count)
        parts[#parts + 1] = u32(e.error)
    end
    -- Trailing, so a leader running the previous version still reads the
    -- entries: it stops after the last one and ignores what follows.
    parts[#parts + 1] = u32(seq or 0)
    parts[#parts + 1] = u32(ticks or 1)
    return table.concat(parts)
end

function _M.decode_topk(blob)
    if type(blob) ~= "string" or #blob < 8 then
        return nil
    end
    local scale, i = r16(blob, 1)
    local total
    total, i = r32(blob, i)
    local n
    n, i = r16(blob, i)
    if not n or not total then
        return nil
    end
    local items = {}
    for k = 1, n do
        local klen
        klen, i = r16(blob, i)
        if not klen or i + klen - 1 > #blob then
            return nil
        end
        local key = sub(blob, i, i + klen - 1)
        i = i + klen
        local count, errn
        count, i = r32(blob, i)
        errn, i = r32(blob, i)
        if not errn then
            return nil
        end
        items[k] = { key = key, count = count * scale, error = errn * scale }
    end
    local seq, ticks
    if i + 7 <= #blob then
        seq = r32(blob, i)
        ticks = r32(blob, i + 4)
    end
    return items, scale, total * scale, seq, ticks
end

local function flush_one(dict, key, tk, scale, total, ttl, seq, ticks)
    local blob = _M.encode_topk(tk, scale, total, seq, ticks)
    -- safe_set does not evict someone else's decision to make room. The TTL
    -- drops a stuck worker's last window instead of merging it every tick.
    local ok, err = dict:safe_set(key, blob, ttl)
    if not ok then
        return err
    end
    return nil
end

local function pull(state)
    local dict = state.dict
    local ver = dict:get("v:dec") or 0
    if ver == state.box.ver then
        return
    end
    local blob = dict:get("dec")
    if not blob then
        state.box.ver = ver
        return
    end
    local snap, err = decisions.decode(blob)
    if not snap then
        -- "format" is expected once after an upgrade; the leader republishes.
        ngx.log(err == "format" and ngx.NOTICE or ngx.ERR,
            "surge: bad decision snapshot: ", err or "")
        state.box.ver = ver
        return
    end
    state.install(snap)
    state.box.ver = ver
end
_M.pull = pull

local function lead(dict, pid, ttl)
    local cur = dict:get(LEASE)
    if cur == pid then
        dict:set(LEASE, pid, ttl)
        return true
    end
    if cur == nil then
        local ok = dict:add(LEASE, pid, ttl)
        if ok then
            return true
        end
        return dict:get(LEASE) == pid
    end
    return false
end

local function merge_dim(dict, nworkers, suffix, into, totals, samples, seen)
    local total, raw = 0, 0
    for id = 0, nworkers - 1 do
        local slot = "w" .. id .. ":" .. suffix
        local blob = dict:get(slot)
        if blob then
            local items, scale, dim_total, seq, ticks = _M.decode_topk(blob)
            -- A worker that missed a tick leaves its last blob in place for
            -- up to four ticks. Merging it again counts the same requests
            -- twice and reads as traffic that never stopped.
            local stale = seq ~= nil and seen[slot] == seq
            if not stale then
                seen[slot] = seq
                -- A retained window covers several ticks; the analyzer
                -- divides by one, so normalize back to a per-tick count.
                local per = (ticks and ticks > 0) and (1 / ticks) or 1
                if dim_total then
                    total = total + dim_total * per
                    raw = raw + (dim_total / scale) * per
                end
                if items then
                    for i = 1, #items do
                        local it = items[i]
                        local count, errn = it.count * per, it.error * per
                        local prev = into[it.key]
                        if prev then
                            prev.count = prev.count + count
                            if errn > prev.error then
                                prev.error = errn
                            end
                        else
                            into[it.key] = {
                                key = it.key,
                                count = count,
                                error = errn,
                            }
                        end
                    end
                end
            end
        end
    end
    totals[suffix] = total
    -- Requests actually sampled, before the scale. Entropy needs the count.
    samples[suffix] = raw
end

function _M.tick(state)
    local dict = state.dict
    local scale = state.box.sample or 1
    local dims = state.dims
    for i = 1, #dims do
        local d = dims[i]
        local total = 0
        if d.sketch_total then
            total = d.sketch_total(d.sketch) or 0
        end
        d.seq = (d.seq or 0) + 1
        d.pending = (d.pending or 0) + 1
        local err = flush_one(dict, d.slot, d.topk, scale, total,
            state.tick * 4, d.seq, d.pending)
        if err then
            -- Keep the window. Resetting here would publish nothing, the
            -- leader would merge zeros, and a flood would read as no traffic.
            -- The caller reports the counter; logging here would need ngx on
            -- a path the unit runner exercises without it.
            state.flush_failed = (state.flush_failed or 0) + 1
            state.flush_err = err
        else
            d.pending = 0
            d.topk_reset(d.topk)
            if d.sketch then
                d.sketch_rotate(d.sketch)
            end
        end
    end

    pull(state)

    if state.id ~= 0 then
        return
    end
    local ttl = state.tick * 3
    if ttl < 0.05 then
        ttl = 0.05
    end
    if not lead(dict, state.pid, ttl) then
        return
    end

    local merged = {}
    local totals, samples = {}, {}
    state.seen = state.seen or {}
    for i = 1, #dims do
        local d = dims[i]
        local acc = {}
        merge_dim(dict, state.nworkers, d.suffix, acc, totals, samples, state.seen)
        merged[d.suffix] = acc
    end
    merged._totals = totals
    merged._samples = samples
    state.merged = merged
    if state.analyze then
        state.analyze(merged)
    end
end

return _M
