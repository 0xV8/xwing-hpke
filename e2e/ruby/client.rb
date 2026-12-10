# frozen_string_literal: true

# XWingHPKE::HTTP::Client (impl ruby-http). H1-H7 per Contract 06 section 2.1.
# Run: ruby client.rb --base-url http://127.0.0.1:8080 --scenario H1 --public-key-file pk
require "json"
require "net/http"
require "optparse"
require "xwing_hpke"

IMPL = "ruby-http"
MARK = "e2e-secret-plaintext-7f3a"
BODY = JSON.generate("msg" => MARK, "n" => 1, "nested" => { "a" => [1, 2, 3] }, "uni" => "héllo 世界").b
JSON_CT = "application/json"

def check(cond, msg) = (raise msg unless cond)

def flip(bytes)
  b = bytes.b.dup
  i = (b.bytesize / 2) + [40, b.bytesize / 4].min
  b.setbyte(i, b.getbyte(i) ^ 1)
  b
end

def raw(base, method, path, headers, body = nil)
  uri = URI(base)
  req = Net::HTTPGenericRequest.new(method, !body.nil?, true, path, headers)
  req.body = body if body
  Net::HTTP.start(uri.host, uri.port) { |h| h.request(req) }
end

def rejected(res, label)
  check(res.code.to_i == 400 && res.body == "invalid encrypted request", "#{label}: #{res.code} #{res.body.inspect}")
end

def h1(base, pk)
  r = XWingHPKE::HTTP::Client.new(base, public_key: pk).post("/echo", BODY, content_type: JSON_CT)
  v = r.json
  check(r.status == 200, "status #{r.status}")
  check(v["echo"] == JSON.parse(BODY), "echo mismatch #{v}")
  check(v["len"] == BODY.bytesize, "len mismatch #{v}")
  "server=#{v['server']}"
end

def h2(base, pk)
  r = XWingHPKE::HTTP::Client.new(base, public_key: pk).get("/echo?name=alice&n=7")
  v = r.json
  check(r.status == 200 && v["query"] == { "name" => "alice", "n" => "7" }, "#{r.status} #{v}")
  "server=#{v['server']}"
end

def h3(base, pk)
  s = XWingHPKE::HTTP.seal_request(pk, "POST", "/echo", BODY, JSON_CT)
  rejected(raw(base, "POST", "/echo", s.headers, flip(s.body)), "POST")
  g = XWingHPKE::HTTP.seal_request(pk, "GET", "/echo?name=x")
  q = flip(XWingHPKE::HTTP.decode_header(g.headers["PQE-Request"]))
  rejected(raw(base, "GET", "/echo?name=x", { "PQE-Request" => XWingHPKE::HTTP.encode_header(q) }), "GET")
  "POST and GET tamper rejected"
end

def h4(base, pk)
  s = XWingHPKE::HTTP.seal_request(pk, "POST", "/echo", BODY, JSON_CT)
  r1 = raw(base, "POST", "/echo", s.headers, s.body)
  check(r1.code.to_i == 200, "first send #{r1.code}")
  s.open_response(200, r1.body.b)
  rejected(raw(base, "POST", "/echo", s.headers, s.body), "replay")
  "200 then 400"
end

def h5(base, _pk)
  r = raw(base, "POST", "/echo", { "Content-Type" => JSON_CT }, BODY)
  rejected(r, "plaintext")
  "plaintext refused with 400"
end

def h6(base, _pk)
  r = raw(base, "GET", "/.well-known/xwing-hpke-keys", {})
  check(r.code.to_i == 200, "well-known #{r.code}")
  doc = JSON.parse(r.body)
  entry = doc["keys"].find { |k| k["id"] == doc["primary"] }
  pk = XWingHPKE::PublicKey.from_text(entry["public_key"])
  check(pk.id == doc["primary"], "advertised id does not match key")
  h1(base, pk)
end

def h7(base, pk)
  XWingHPKE::HTTP::Client.new(base, public_key: pk).post("/echo", BODY, content_type: JSON_CT)
  raise "tampered response was accepted"
rescue XWingHPKE::XWingHPKEError => e
  "tampered response rejected: #{e.code}"
end

opts = {}
OptionParser.new do |o|
  o.on("--base-url URL") { |v| opts[:base] = v }
  o.on("--scenario S") { |v| opts[:scenario] = v }
  o.on("--public-key-file F") { |v| opts[:pk] = v }
end.parse!
ok = true
begin
  pk = opts[:pk] && opts[:scenario] != "H6" ? XWingHPKE::PublicKey.from_text(File.read(opts[:pk]).strip) : nil
  detail = send(opts[:scenario].downcase, opts[:base].chomp("/"), pk)
rescue StandardError => e
  ok = false
  detail = "#{e.class}: #{e.message}"
end
puts JSON.generate("client" => IMPL, "scenario" => opts[:scenario], "ok" => ok, "detail" => detail)
exit(ok ? 0 : 1)
