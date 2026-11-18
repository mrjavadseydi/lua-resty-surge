local ip = require "resty.surge.clientip"

local function v4(a, b, c, d)
    return string.char(a, b, c, d)
end

describe("client address", function()
    it("matches a byte-aligned CIDR and rejects the neighbour", function()
        local rule = ip.parse_cidr("10.0.0.0/8")
        assert(ip.matches(rule, v4(10, 1, 2, 3)))
        assert(not ip.matches(rule, v4(11, 0, 0, 1)))
    end)

    it("matches a /20 using the partial byte", function()
        local rule = ip.parse_cidr("10.1.16.0/20")
        assert(ip.matches(rule, v4(10, 1, 20, 5)))
        assert(ip.matches(rule, v4(10, 1, 31, 255)))
        assert(not ip.matches(rule, v4(10, 1, 32, 1)))
        assert(not ip.matches(rule, v4(10, 2, 20, 1)))
    end)

    it("clears host bits so a network has one form", function()
        assert(ip.parse_cidr("10.1.2.3/24").bin == v4(10, 1, 2, 0))
        assert(ip.parse_cidr("10.1.31.9/20").bin == v4(10, 1, 16, 0))
        assert(ip.parse_cidr("10.1.2.3/32").bin == v4(10, 1, 2, 3))
        assert(ip.parse_cidr("2001:db8::1/64").bin == ip.parse_cidr("2001:db8::").bin)
    end)

    it("parses compressed ipv6 and a /32", function()
        local rule = ip.parse_cidr("2001:db8::/32")
        local inside = ip.parse_cidr("2001:db8:1::1")
        local outside = ip.parse_cidr("2001:db9::1")
        assert(ip.matches(rule, inside.bin))
        assert(not ip.matches(rule, outside.bin))
    end)

    it("folds an ipv4-mapped address to 4 bytes", function()
        local mapped = string.char(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 10, 1, 2, 3)
        local family, bin = ip.identity(mapped)
        assert(family == "v4")
        assert(bin == v4(10, 1, 2, 3))
        local v6 = ip.parse_cidr("2001:db8::1").bin
        assert(ip.identity(v6) == "v6")
    end)

    it("treats a leading slash as a path", function()
        local rule = ip.allow_rule("/health")
        assert(rule.path == "/health")
    end)

    it("takes the rightmost untrusted hop and drops a spoofed prefix", function()
        local trusted = { ip.parse_cidr("10.0.0.0/8") }
        local fam, bin = ip.client_from_xff(
            "9.9.9.9, 1.2.3.4, 10.1.2.3", trusted, 8)
        assert(fam == "v4")
        assert(bin == v4(1, 2, 3, 4))
        fam, bin = ip.client_from_xff("1.2.3.4:443, 10.0.0.9", trusted)
        assert(bin == v4(1, 2, 3, 4))
        local v6 = ip.parse_cidr("2001:db8::5")
        fam, bin = ip.client_from_xff("10.0.0.9, [2001:db8::5]:443", trusted)
        assert(fam == "v6")
        assert(bin == v6.bin)
    end)

    it("looks at only the last eight hops", function()
        local trusted = { ip.parse_cidr("10.0.0.0/8") }
        local parts = { "8.8.8.8" }
        for i = 1, 8 do
            parts[#parts + 1] = "10.0.0." .. i
        end
        local _, bin = ip.client_from_xff(table.concat(parts, ", "), trusted, 8)
        assert(bin == v4(10, 0, 0, 1))
    end)

    it("ignores the header unless the peer is a trusted proxy", function()
        local trusted = { ip.parse_cidr("10.0.0.0/8") }
        local peer = v4(1, 2, 3, 4)
        local _, bin = ip.client_addr(peer, {
            trusted = trusted,
            xff = "9.9.9.9",
        })
        assert(bin == peer)
        local proxy = v4(10, 9, 8, 7)
        _, bin = ip.client_addr(proxy, {
            trusted = trusted,
            xff = "9.9.9.9, 10.0.0.1",
            realip_rewritten = true,
        })
        assert(bin == proxy)
        _, bin = ip.client_addr(proxy, {
            trusted = trusted,
            xff = "8.8.8.8, 10.0.0.1",
        })
        assert(bin == v4(8, 8, 8, 8))
        _, bin = ip.client_addr(proxy, { trusted = trusted })
        assert(bin == proxy)
    end)

    it("folds IPv4-mapped IPv6 CIDRs to IPv4 so rules match identity()", function()
        local host = assert(ip.parse_cidr("::ffff:10.1.2.3"))
        assert(not host.v6 and host.bits == 32 and host.bin == v4(10, 1, 2, 3))
        local net = assert(ip.parse_cidr("::ffff:10.1.2.9/120"))
        assert(not net.v6 and net.bits == 24 and net.bin == v4(10, 1, 2, 0))
        local mapped_peer = string.char(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 10, 1, 2, 42)
        local _, peer_bin = ip.identity(mapped_peer)
        assert(ip.matches(net, peer_bin))
        local all4 = assert(ip.parse_cidr("::ffff:0.0.0.0/96"))
        assert(not all4.v6 and all4.bits == 0)
    end)

    it("rejects malformed IPv6 colons and trailing garbage after brackets", function()
        local bad_cidrs = {
            ":1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7:8:",
            ":2001:db8::1",
            "2001:db8::1:",
            "2001:::1",
        }
        for _, s in ipairs(bad_cidrs) do
            assert(ip.parse_cidr(s) == nil, "accepted malformed ipv6: " .. s)
        end
        assert(ip.parse_ip("[2001:db8::1]garbage") == nil)
        assert(ip.parse_ip("[2001:db8::1]:abc") == nil)
        assert(ip.parse_ip("[2001:db8::1]:70000") == nil)
        assert(ip.parse_ip("1.2.3.4:70000") == nil)
        assert(ip.parse_ip("[2001:db8::1]:443") == "v6")
    end)
end)
