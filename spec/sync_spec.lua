local sync = require "resty.surge.sync"
local topk = require "resty.surge.topk"
local sketch = require "resty.surge.sketch"

describe("worker flush codec", function()
    it("round-trips keys and scales sampled counts", function()
        local tk = topk.new(4)
        topk.add(tk, "\10\0\0\1", 3)
        topk.add(tk, "\10\1\2", 1)
        local items = sync.decode_topk(sync.encode_topk(tk, 16))
        assert(#items == 2)
        local by = {}
        for i = 1, #items do
            by[items[i].key] = items[i].count
        end
        assert(by["\10\0\0\1"] == 48)
        assert(by["\10\1\2"] == 16)
    end)
end)

describe("prefix top-k", function()
    it("admits a /24 without a string until the gate opens", function()
        local sk = sketch.new(64, 4)
        local tk = topk.new(4)
        local full = "\10\1\2\9"
        local hashed = sketch.hash_pair(full, 3)
        sketch.add(sk, full, 1, 3)
        -- One hit is 100% of a tiny window, so the gate opens and the key is stored.
        local allow = sketch.query(sk, full, 3) >= 0.5 * sketch.total(sk)
        assert(allow)
        assert(topk.add_prefix(tk, full, 3, hashed, 1, allow))
        assert(topk.get(tk, "\10\1\2") == 1)

        -- A second address in the same /24 increments without needing a new key.
        local other = "\10\1\2\8"
        sketch.add(sk, other, 1, 3)
        local h2 = sketch.hash_pair(other, 3)
        assert(h2 == hashed)
        assert(topk.add_prefix(tk, other, 3, h2, 4, false))
        assert(topk.get(tk, "\10\1\2") == 5)
    end)

    it("hashes a prefix the same as the prefix string", function()
        local full = "\10\1\2\9"
        local a, b = sketch.hash_pair(full, 3)
        local c, d = sketch.hash_pair("\10\1\2")
        assert(a == c and b == d)
        local sk = sketch.new(32, 4)
        sketch.add(sk, full, 7, 3)
        assert(sketch.query(sk, "\10\1\2") == 7)
    end)
end)

local function dict()
    local d = { v = {}, full = false }
    function d:get(k) return self.v[k] end
    function d:set(k, value) self.v[k] = value; return true end
    function d:add(k, value)
        if self.v[k] ~= nil then return nil, "exists" end
        self.v[k] = value
        return true
    end
    function d:safe_set(k, value)
        if self.full then return nil, "no memory" end
        self.v[k] = value
        return true
    end
    return d
end

-- One dimension, worker 1 by default so a leader test can plant a peer's
-- blob in w0 without its own flush overwriting it.
local function worker(d, id, nworkers)
    local tk, sk = topk.new(4), sketch.new(64, 4)
    id = id or 1
    local st = {
        dict = d,
        id = id,
        pid = 1000 + id,
        nworkers = nworkers or 1,
        tick = 1,
        box = { sample = 1, ver = 0 },
        install = function() end,
        analyze = function() end,
        dims = { {
            slot = "w" .. id .. ":i4",
            suffix = "i4",
            topk = tk,
            sketch = sk,
            topk_reset = topk.reset,
            sketch_rotate = sketch.rotate,
            sketch_total = sketch.total,
        } },
    }
    return st, tk, sk
end

describe("flush under dict pressure", function()
    it("keeps the window and counts the ticks it covers", function()
        local d = dict()
        local st, tk, sk = worker(d)
        local key = "\10\0\0\1"
        topk.add(tk, key, 5)
        sketch.add(sk, key, 5)

        d.full = true
        sync.tick(st)
        assert(st.flush_failed == 1)
        assert(st.flush_err == "no memory")
        assert(st.dims[1].pending == 1)
        assert(d.v["w1:i4"] == nil)
        -- Nothing was published, so nothing may be discarded.
        assert(topk.get(tk, key) == 5)
        assert(sketch.total(sk) == 5)

        topk.add(tk, key, 2)
        sketch.add(sk, key, 2)
        sync.tick(st)
        assert(st.flush_failed == 2)
        assert(st.dims[1].pending == 2)
        assert(topk.get(tk, key) == 7)

        d.full = false
        sync.tick(st)
        assert(st.dims[1].pending == 0)
        assert(st.flush_failed == 2)
        local items, _, total, seq, ticks = sync.decode_topk(d.v["w1:i4"])
        assert(seq == 3 and ticks == 3)
        assert(total == 7)
        assert(#items == 1 and items[1].key == key and items[1].count == 7)
        assert(topk.get(tk, key) == nil)
        assert(sketch.total(sk) == 0)
    end)
end)

describe("leader merge", function()
    it("counts a retained window once and spreads it over its ticks", function()
        local d = dict()
        local st = worker(d, 0, 2)
        local key = "\10\0\0\1"
        local peer = topk.new(4)
        topk.add(peer, key, 30)
        d.v["w1:i4"] = sync.encode_topk(peer, 1, 30, 7, 3)

        sync.tick(st)
        assert(st.merged.i4[key].count == 10)
        assert(st.merged._totals.i4 == 10)
        assert(st.merged._samples.i4 == 10)

        -- Same seq still in the dict: the worker missed a tick. Counting it
        -- again would read as traffic that never stopped.
        sync.tick(st)
        assert(st.merged.i4[key] == nil)
        assert(st.merged._totals.i4 == 0)

        -- A new window from the same worker is fresh again.
        local fresh = topk.new(4)
        topk.add(fresh, key, 9)
        d.v["w1:i4"] = sync.encode_topk(fresh, 1, 9, 8, 1)
        sync.tick(st)
        assert(st.merged.i4[key].count == 9)
        assert(st.merged._totals.i4 == 9)
    end)

    it("still merges a blob from a worker running the previous codec", function()
        local d = dict()
        local st = worker(d, 0, 2)
        local key = "\10\0\0\1"
        local peer = topk.new(4)
        topk.add(peer, key, 4)
        local blob = sync.encode_topk(peer, 1, 4, 7, 3)
        d.v["w1:i4"] = blob:sub(1, #blob - 8)

        sync.tick(st)
        assert(st.merged.i4[key].count == 4)
        assert(st.merged._totals.i4 == 4)
        -- No seq to compare, so a repeat is merged rather than dropped.
        sync.tick(st)
        assert(st.merged.i4[key].count == 4)
    end)
end)
