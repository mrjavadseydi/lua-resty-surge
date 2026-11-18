local config = require "resty.surge.config"

describe("config", function()
    it("defaults to balanced and splits allow entries", function()
        local cfg = config.parse({
            allow = { "10.0.0.0/8", "2001:db8::/32", "/health" },
        })
        assert(cfg.mode == "balanced")
        assert(cfg.params.sample == 16)
        assert(#cfg.allow4 == 1)
        assert(#cfg.allow6 == 1)
        assert(cfg.paths[1] == "/health")
        assert(cfg.dry_run == false)
        assert(cfg.expose == "short")
    end)

    it("names the legal modes and feeds", function()
        local ok, err = pcall(config.parse, { mode = "loud" })
        assert(not ok)
        assert(err:find('unknown mode "loud"', 1, true))
        assert(err:find("relaxed, balanced, strict", 1, true))

        ok, err = pcall(config.parse, { feeds = { "firehol" } })
        assert(not ok)
        assert(err:find('unknown feed "firehol"', 1, true))
        assert(err:find("firehol_level1", 1, true))
        assert(err:find("spamhaus_drop", 1, true))
    end)

    it("rejects an unknown advanced knob and applies a known one", function()
        local ok, err = pcall(config.parse, { advanced = { nope = 1 } })
        assert(not ok)
        assert(err:find('unknown parameter "nope"', 1, true))

        local cfg = config.parse({ advanced = { sample = 4, test_hooks = true } })
        assert(cfg.params.sample == 4)
        assert(cfg.params.topk == 128)
        assert(cfg.test_hooks == true)
    end)

    it("requires the agent only for remote feeds", function()
        local file_cfg = config.parse({
            feeds = { { name = "office", path = "/tmp/office.txt" } },
        })
        assert(not config.needs_agent(file_cfg.feeds))
        local remote = config.parse({ feeds = { "tor_exits" } })
        assert(config.needs_agent(remote.feeds))
    end)

    it("rejects invalid advanced values before requests reach them", function()
        local invalid = {
            {sample=0}, {sample=1.5}, {sample=65536}, {gcra_burst=0},
            {pow_bits=0}, {pow_bits=257}, {tick=-1}, {tick=math.huge},
            {half_life=0/0}, {warmup=-1}, {topk="128"}, {topk=0},
            {sketch_width=3}, {sketch_width=1000}, {sketch_depth=3},
            {challenge_ready=1}, {test_hooks="true"}, {abs_share=2},
            {ttl_max=1}, {k_attack=1},
            {pow_bits=64}, {chal_ignore=1}, {tick=0.001}, {half_life=0.0001},
            {abs_share=0}, {entropy_drop=0}, {host_share_rise=0},
        }
        for _, advanced in ipairs(invalid) do
            assert(not pcall(config.parse, {advanced=advanced}))
        end
        assert(config.parse({advanced={warmup=0, cooldown=0, chal_ignore=0}}))
        for _, mode in ipairs({"relaxed", "balanced", "strict"}) do
            assert(config.parse({mode=mode}))
        end
    end)

    it("rejects duplicate feed names", function()
        local ok, err = pcall(config.parse, {
            feeds = {
                { url = "https://a.example/list" },
                { url = "https://b.example/list" },
            },
        })
        assert(not ok)
        assert(err:find('duplicate feed name "custom"', 1, true))

        ok, err = pcall(config.parse, {
            feeds = {
                { name = "office", path = "/tmp/a.txt" },
                { name = "office", path = "/tmp/b.txt" },
            },
        })
        assert(not ok)
        assert(err:find('duplicate feed name "office"', 1, true))

        ok, err = pcall(config.parse, { feeds = { "tor_exits", "tor_exits" } })
        assert(not ok)
        assert(err:find('duplicate feed name "tor_exits"', 1, true))

        local cfg = config.parse({
            feeds = {
                { name = "a", url = "https://a.example/list" },
                { name = "b", url = "https://b.example/list" },
            },
        })
        assert(#cfg.feeds == 2)
    end)

    it("parses trusted proxies and the client header name", function()
        local cfg = config.parse({
            trusted_proxies = { "10.0.0.0/8" },
            client_header = "CF-Connecting-IP",
        })
        assert(#cfg.trusted == 1)
        assert(cfg.client_header == "CF-Connecting-IP")
        assert(cfg.client_var == "http_cf_connecting_ip")
        local defaults = config.parse({})
        assert(#defaults.trusted == 0)
        assert(defaults.client_var == "http_x_forwarded_for")
        local api = config.parse({ api = { "/api/", "/v1/" } })
        assert(api.api[1] == "/api/")
        assert(api.api[2] == "/v1/")
        ok, err = pcall(config.parse, { api = { "10.0.0.0/8" } })
        assert(not ok)
        assert(err:find("path prefix", 1, true))
        local ok, err = pcall(config.parse, { client_header = "Bad Header" })
        assert(not ok)
        assert(err:find("client_header", 1, true))
    end)

    it("rejects unsafe custom feed names", function()
        for _, bad in ipairs({ "../escape", "a/b", "bad space", 123, "" }) do
            local ok = pcall(config.parse, {
                feeds = { { name = bad, path = "/tmp/list.txt" } },
            })
            assert(not ok, "accepted unsafe feed name: " .. tostring(bad))
        end
    end)
end)
