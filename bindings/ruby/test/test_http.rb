# frozen_string_literal: true

require_relative "test_helper"
require "puma"
require "puma/server"
require "rack"

class TestHTTP < Minitest::Test
  def setup
    @sk = XWingHPKE::SecretKey.generate
    @ring = XWingHPKE::Keyring.new([@sk])
    @pk = @sk.public_key
  end

  # A replay store written in Ruby, as a Redis-backed one would be.
  class ListStore
    attr_reader :calls

    def initialize(fresh: true)
      @calls = []
      @fresh = fresh
    end

    def check_and_store(request_id, ttl_seconds, now)
      @calls << [request_id, ttl_seconds, now]
      @fresh
    end
  end

  def test_post_round_trip
    sealed = XWingHPKE::HTTP.seal_request(@pk, "post", "/v1/items?x=1", '{"a":1}', "application/json")
    assert_equal({ "Content-Type" => "application/vnd.xwing-hpke" }, sealed.headers)
    assert_equal Encoding::BINARY, sealed.body.encoding
    opened = XWingHPKE::HTTP.open_request(@ring, "POST", "/v1/items?x=1", sealed.body)
    assert_equal "application/json", opened.content_type
    assert_equal '{"a":1}', opened.body
    assert_equal 16, opened.request_id.bytesize
    assert_in_delta Time.now.to_i, opened.timestamp, 5
    assert_match(%r{content_type="application/json" body_bytes=7}, opened.inspect)
    reply = opened.seal_response(201, "text/plain", "created")
    assert_equal ["text/plain", "created"], sealed.open_response(201, reply)
  end

  def test_get_uses_header_form
    sealed = XWingHPKE::HTTP.seal_request(@pk, "GET", "/v1/items")
    assert_equal ["PQE-Request"], sealed.headers.keys
    assert_equal "", sealed.body
    header = sealed.headers["PQE-Request"]
    opened = XWingHPKE::HTTP.open_request(@ring, "GET", "/v1/items", header)
    assert_equal "", opened.content_type
    assert_equal "", opened.body
    assert_equal XWingHPKE::HTTP.decode_header(header), XWingHPKE::HTTP.decode_header(XWingHPKE::HTTP.encode_header(XWingHPKE::HTTP.decode_header(header)))
  end

  def test_bodyless_methods_refuse_a_body
    %w[GET HEAD DELETE OPTIONS delete].each do |m|
      err = assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::HTTP.seal_request(@pk, m, "/x", "data") }
      assert_equal "invalid_argument", err.code
    end
  end

  def test_status_is_bound_into_the_response
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b")
    opened = XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body)
    reply = opened.seal_response(200, "text/plain", "ok")
    assert_raises(XWingHPKE::DecryptionError) { sealed.open_response(500, reply) }
  end

  def test_response_objects_are_single_use
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b")
    opened = XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body)
    reply = opened.seal_response(200, "text/plain", "ok")
    assert_raises(XWingHPKE::InvalidArgumentError) { opened.seal_response(200, "text/plain", "again") }
    sealed.open_response(200, reply)
    assert_raises(XWingHPKE::InvalidArgumentError) { sealed.open_response(200, reply) }
  end

  def test_invalid_content_types_are_refused
    assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b", "text/plain\r\nX: y") }
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b")
    opened = XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body)
    assert_raises(XWingHPKE::InvalidArgumentError) { opened.seal_response(200, "a\nb", "ok") }
  end

  def test_invalid_utf8_text_is_invalid_format
    assert_raises(XWingHPKE::InvalidFormatError) { XWingHPKE::HTTP.decode_header("\xFF".b) }
    assert_raises(XWingHPKE::InvalidFormatError) { XWingHPKE::HTTP.seal_request(@pk, "POST", "/\xFF".b, "b") }
  end

  def test_replay_store_is_called_only_after_authentication
    store = ListStore.new
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b", now: 1_700_000_000)
    assert_raises(XWingHPKE::DecryptionError) do
      XWingHPKE::HTTP.open_request(@ring, "POST", "/other", sealed.body, now: 1_700_000_000, replay_store: store)
    end
    assert_raises(XWingHPKE::InvalidFormatError) { XWingHPKE::HTTP.open_request(@ring, "POST", "/x", "junk", replay_store: store) }
    assert_empty store.calls
    opened = XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, now: 1_700_000_000, window: 5, replay_store: store)
    id, ttl, now = store.calls.fetch(0)
    assert_equal [opened.request_id, 11, 1_700_000_000], [id, ttl, now]
  end

  def test_custom_store_reporting_a_replay
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b")
    err = assert_raises(XWingHPKE::ReplayError) do
      XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, replay_store: ListStore.new(fresh: false))
    end
    assert_equal "replay_detected", err.code
  end

  def test_default_and_explicit_memory_stores
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b")
    XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body)
    err = assert_raises(XWingHPKE::ReplayError) { XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body) }
    assert_equal "replay_detected", err.code
    own = XWingHPKE::MemoryReplayStore.new
    assert XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, replay_store: own)
  end

  def test_memory_store_semantics
    store = XWingHPKE::MemoryReplayStore.new(2)
    ids = Array.new(3) { |i| i.to_s * 16 }
    assert store.check_and_store(ids[0], 10, 100)
    refute store.check_and_store(ids[0], 10, 105)
    assert store.check_and_store(ids[0], 10, 110) # expired at 110
    assert store.check_and_store(ids[1], 10, 110)
    err = assert_raises(XWingHPKE::ReplayError) { store.check_and_store(ids[2], 10, 111) }
    assert_equal "replay_store_full", err.code
    assert store.check_and_store(ids[2], 10, 125)
    err = assert_raises(XWingHPKE::InvalidArgumentError) { store.check_and_store("short", 10, 1) }
    assert_equal "invalid_argument", err.code
  end

  def test_window_edges
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b", now: 1_000)
    assert XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, now: 1_300, window: 300)
    other = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b", now: 1_000)
    assert_raises(XWingHPKE::ReplayError) { XWingHPKE::HTTP.open_request(@ring, "POST", "/x", other.body, now: 1_301, window: 300) }
  end

  # ---------------------------------------------------------------- live server

  class LiveApp
    def call(env)
      case env["PATH_INFO"]
      when "/plain" then [200, { "content-type" => "text/plain" }, ["not encrypted"]]
      when "/empty" then [204, {}, []]
      when "/missing" then [404, { "content-type" => "application/json" }, ['{"error":"nope"}']]
      else echo(env)
      end
    end

    def echo(env)
      body = env["rack.input"].read
      payload = { method: env["REQUEST_METHOD"], uri: env["REQUEST_URI"], body: body, type: env["CONTENT_TYPE"],
                  custom: env["HTTP_X_CUSTOM"] }
      [200, { "content-type" => "application/json", "x-reply" => "1" }, [JSON.generate(payload)]]
    end
  end

  def with_server(ring: @ring, wrap: nil, **, &)
    app = XWingHPKE::Rack::Middleware.new(LiveApp.new, keyring: ring, exempt_paths: ["/plain"], logger: logger, **)
    with_app(wrap ? wrap.call(app) : app, &)
  end

  # A real Puma server on a free localhost port.
  def with_app(app)
    server = Puma::Server.new(app, nil, { min_threads: 1, max_threads: 4, log_writer: Puma::LogWriter.strings })
    server.add_tcp_listener("127.0.0.1", 0)
    server.run
    yield "http://127.0.0.1:#{server.connected_ports.first}"
  ensure
    server&.stop(true)
  end

  def test_client_against_live_puma
    with_server do |url|
      client = XWingHPKE::HTTP::Client.new(url, public_key: @pk, headers: { "X-Custom" => "yes" })
      res = client.post("/v1/items?x=1", '{"hello":"world"}', content_type: "application/json")
      assert_equal 200, res.status
      assert res.encrypted?
      assert_equal "application/json", res.content_type
      assert_equal "1", res.headers["x-reply"]
      assert_equal({ "method" => "POST", "uri" => "/v1/items?x=1", "body" => '{"hello":"world"}',
                     "type" => "application/json", "custom" => "yes" }, res.json)
      assert_equal "GET", client.get("/v1/items?x=1").json["method"]
      assert_equal "DELETE", client.delete("/v1/items/7").json["method"]
      assert_equal "OPTIONS", client.options("/v1/items").json["method"]
      assert_equal "PUT", client.put("/v1/items/7", "data").json["method"]
      assert_equal "application/octet-stream", client.put("/v1/items/7", "data").json["type"]
      assert_equal "override", client.patch("/v1/items/7", "data", headers: { "X-Custom" => "override" }).json["custom"]
      head = client.head("/v1/items")
      assert_equal 200, head.status
      refute head.encrypted?
      assert_equal "", head.body
    end
  end

  def test_client_status_handling
    with_server do |url|
      client = XWingHPKE::HTTP::Client.new("#{url}/", public_key: @pk)
      empty = client.get("/empty")
      assert_equal 204, empty.status
      refute empty.encrypted?
      missing = client.get("/missing")
      assert_equal 404, missing.status
      assert_equal({ "error" => "nope" }, missing.json)
      assert missing.encrypted?
      # an exempt path is still answered encrypted when the request was encrypted
      plain = client.get("/plain")
      assert plain.encrypted?
      assert_equal "not encrypted", plain.body
    end
  end

  class PlainApp
    def call(env)
      status = env["PATH_INFO"].delete_prefix("/").to_i
      body = [204, 205, 304].include?(status) || env["REQUEST_METHOD"] == "HEAD" ? [] : ["plain #{status}"]
      [status, { "content-type" => "text/plain" }, body]
    end
  end

  # Contract 02 "Downgrade protection": a plaintext answer to an encrypted request is accepted
  # only for 204, 304, HEAD or status >= 400. Each boundary is pinned (mutants move it).
  def test_downgrade_refusal
    with_app(PlainApp.new) do |url|
      client = XWingHPKE::HTTP::Client.new(url, public_key: @pk)
      [200, 201, 202, 206, 301, 302, 399].each do |status|
        err = assert_raises(XWingHPKE::InvalidFormatError, "plaintext #{status} must be refused") { client.get("/#{status}") }
        assert_equal "invalid_format", err.code
      end
      [204, 205, 304, 400, 401, 404, 500, 503].each do |status|
        res = client.get("/#{status}")
        assert_equal [status, false], [res.status, res.encrypted?], status
      end
      head = client.head("/200")
      assert_equal [200, false, ""], [head.status, head.encrypted?, head.body]
      assert_raises(XWingHPKE::InvalidFormatError) { client.post("/200", "x") }
      assert_equal 404, client.post("/404", "x").status
    end
  end

  def test_media_type_parameters_and_case_are_ignored_in_responses
    retype = lambda do |inner|
      lambda do |env|
        status, headers, body = inner.call(env)
        headers["content-type"] = "Application/VND.XWING-HPKE ;\tcharset=binary" if headers["content-type"] == XWingHPKE::MEDIA_TYPE
        [status, headers, body]
      end
    end
    with_server(wrap: retype) do |url|
      client = XWingHPKE::HTTP::Client.new(url, public_key: @pk)
      assert client.post("/v1/items", "data").encrypted?
      missing = client.get("/missing")
      assert_equal [404, true, { "error" => "nope" }], [missing.status, missing.encrypted?, missing.json]
    end
  end

  def test_paths_must_start_with_a_slash
    client = XWingHPKE::HTTP::Client.new("http://127.0.0.1:1", public_key: @pk)
    ["big", "", nil, :sym].each do |path|
      err = assert_raises(XWingHPKE::InvalidArgumentError, path.inspect) { client.get(path) }
      assert_equal "invalid_argument", err.code
    end
  end

  # Net::HTTP.start options are forwarded unchanged (TLS verification, CA file, proxy, timeouts).
  def test_host_options_reach_net_http
    seen = []
    spy = Module.new do
      define_method(:start) do |*args, **opts, &block|
        seen << opts
        super(*args, **opts, &block)
      end
    end
    Net::HTTP.singleton_class.prepend(spy)
    with_server do |url|
      client = XWingHPKE::HTTP::Client.new(url, public_key: @pk, verify_mode: OpenSSL::SSL::VERIFY_NONE, read_timeout: 7,
                                                ca_file: "/nonexistent.pem")
      assert_equal 200, client.get("/x").status
    end
    opts = seen.fetch(0)
    assert_equal [OpenSSL::SSL::VERIFY_NONE, 7, "/nonexistent.pem", 10, false],
                 opts.values_at(:verify_mode, :read_timeout, :ca_file, :open_timeout, :use_ssl)
  ensure
    spy.send(:remove_method, :start)
  end

  # Redirects are never followed (Location is not authenticated); a 3xx is decrypted and returned.
  def test_an_encrypted_redirect_is_returned_decrypted_and_not_followed
    hits = []
    redirecting = lambda do |env|
      hits << env["PATH_INFO"]
      env["PATH_INFO"] == "/old" ? [302, { "location" => "/new", "content-type" => "text/plain" }, ["moved"]] : [200, {}, ["new"]]
    end
    app = XWingHPKE::Rack::Middleware.new(redirecting, keyring: @ring, logger: logger)
    with_app(app) do |url|
      res = XWingHPKE::HTTP::Client.new(url, public_key: @pk).get("/old")
      assert_equal [302, true, "moved", "/new"], [res.status, res.encrypted?, res.body, res.headers["location"]]
      assert_equal ["/old"], hits
    end
  end

  # Contract 02: a replay store that raises anything fails closed.
  def test_custom_store_failures_fail_closed_in_the_primitive
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b")
    {
      IOError => nil, RuntimeError => nil,
      XWingHPKE::InvalidArgumentError => ["invalid_argument", "from the store"]
    }.each do |klass, args|
      store = Object.new
      store.define_singleton_method(:check_and_store) { |*| args ? raise(XWingHPKE.build_error(args[0], args[1])) : raise(klass, "private detail") }
      err = assert_raises(XWingHPKE::ReplayError, klass.name) do
        XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, replay_store: store)
      end
      assert_equal ["replay_store_full", 503], [err.code, err.http_status], klass.name
      refute_includes err.message, "private detail"
    end
  end

  def test_rng_failure_from_a_store_keeps_its_code
    store = Object.new
    store.define_singleton_method(:check_and_store) { |*| raise XWingHPKE.build_error("rng_failure", "rng_failure: no randomness") }
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b")
    err = assert_raises(XWingHPKE::RandomnessError) { XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, replay_store: store) }
    assert_equal ["rng_failure", 500], [err.code, err.http_status]
  end

  # Contract 02 "Replay store results are strict": only `true` and `false` are answers, and a
  # store that cannot even answer (an abstract method, a raw Redis reply) fails closed.
  def test_replay_store_answers_must_be_booleans_and_any_failure_is_a_503
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b")
    [0, 1, nil, "OK", "", [], :ok].each do |answer|
      store = Object.new
      store.define_singleton_method(:check_and_store) { |*| answer }
      err = assert_raises(XWingHPKE::ReplayError, answer.inspect) do
        XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, replay_store: store)
      end
      assert_equal "replay_store_full", err.code, answer.inspect
    end
    [NotImplementedError, LoadError, ScriptError].each do |klass|
      store = Object.new
      store.define_singleton_method(:check_and_store) { |*| raise klass, "abstract" }
      err = assert_raises(XWingHPKE::ReplayError, klass.name) do
        XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, replay_store: store)
      end
      assert_equal "replay_store_full", err.code
      assert_includes err.message, klass.name
    end
    fresh = Object.new
    fresh.define_singleton_method(:check_and_store) { |*| true }
    assert XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, replay_store: fresh)
    seen = Object.new
    seen.define_singleton_method(:check_and_store) { |*| false }
    assert_raises(XWingHPKE::ReplayError) { XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, replay_store: seen) }
  end

  def test_signals_and_exits_are_not_swallowed_by_the_store_guard
    store = Object.new
    store.define_singleton_method(:check_and_store) { |*| raise SystemExit }
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b")
    assert_raises(SystemExit) { XWingHPKE::HTTP.open_request(@ring, "POST", "/x", sealed.body, replay_store: store) }
  end

  # The middleware answers 205 without a body (A11) and the client accepts exactly that.
  def test_client_accepts_the_unwrapped_205_of_the_middleware
    app = lambda { |env|
      status = env["PATH_INFO"].delete_prefix("/").to_i
      [status, { "content-type" => "text/plain" }, status == 200 ? ["fine"] : []]
    }
    wrapped = XWingHPKE::Rack::Middleware.new(app, keyring: @ring, logger: Logger.new(nil))
    with_app(wrapped) do |url|
      client = XWingHPKE::HTTP::Client.new(url, public_key: @pk)
      [204, 205, 304].each do |status|
        res = client.get("/#{status}")
        assert_equal [status, false, ""], [res.status, res.encrypted?, res.body], status
      end
      assert_equal "fine", client.get("/200").body
    end
  end

  # What the wire carries (Contract 02 "No escape hatches"): the app is handed a raw socket and an
  # early-hints callback by Puma and must not be able to use either.
  def test_puma_raw_socket_and_early_hints_never_reach_the_wire
    app = lambda { |env|
      env["puma.socket"]&.write("HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nPLAINTEXT")
      env["rack.early_hints"]&.call("link" => "</secret.css>; rel=preload")
      [200, { "content-type" => "text/plain" }, ["sealed"]]
    }
    wrapped = XWingHPKE::Rack::Middleware.new(app, keyring: @ring, logger: Logger.new(nil))
    server = Puma::Server.new(wrapped, nil, { min_threads: 1, max_threads: 2, early_hints: true, log_writer: Puma::LogWriter.strings })
    server.add_tcp_listener("127.0.0.1", 0)
    server.run
    sealed = XWingHPKE::HTTP.seal_request(@pk, "GET", "/x")
    socket = TCPSocket.new("127.0.0.1", server.connected_ports.first)
    socket.write("GET /x HTTP/1.1\r\nHost: x\r\nPQE-Request: #{sealed.headers['PQE-Request']}\r\nConnection: close\r\n\r\n")
    wire = socket.read.b
    socket.close
    refute_includes wire, "PLAINTEXT"
    refute_includes wire, "secret.css"
    refute_includes wire, "103 "
    assert_equal 1, wire.scan("HTTP/1.1 ").size, "exactly one response is on the wire"
    status_line, = wire.split("\r\n", 2)
    assert_equal "HTTP/1.1 200 OK", status_line
  ensure
    server&.stop(true)
  end

  def test_policy_helpers_come_from_the_core
    assert XWingHPKE::HTTP.media_type?("Application/VND.xwing-hpke ; charset=x")
    assert XWingHPKE::HTTP.media_type?("application/vnd.xwing-hpke")
    refute XWingHPKE::HTTP.media_type?("application/vnd.xwing-hpke2")
    refute XWingHPKE::HTTP.media_type?("text/plain; application/vnd.xwing-hpke")
    refute XWingHPKE::HTTP.media_type?("\xFF".b)
    assert XWingHPKE::HTTP.encrypted_request?("GET", nil, "abc")
    refute XWingHPKE::HTTP.encrypted_request?("GET", nil, "")
    refute XWingHPKE::HTTP.encrypted_request?("GET", XWingHPKE::MEDIA_TYPE, nil)
    assert XWingHPKE::HTTP.encrypted_request?("POST", "application/vnd.xwing-hpke; charset=binary", nil)
    refute XWingHPKE::HTTP.encrypted_request?("POST", "text/plain", "abc")
    refute XWingHPKE::HTTP.encrypted_request?("POST", nil, nil)
    assert XWingHPKE::HTTP.encrypted_request?("POST", XWingHPKE::MEDIA_TYPE, nil)
    assert XWingHPKE::HTTP.encrypted_request?("GET", nil, "\xFF".b) # a non-empty header, even if garbage
    [["GET", 200, true], ["HEAD", 200, false], ["GET", 204, false], ["GET", 205, false], ["GET", 304, false],
     ["GET", 100, false], ["GET", 199, false], ["GET", 201, true], ["POST", 500, true]].each do |method, status, wrapped|
      assert_equal wrapped, XWingHPKE::HTTP.wraps_response?(method, status), "#{method} #{status}"
    end
    assert_raises(RangeError) { XWingHPKE::HTTP.wraps_response?("GET", 70_000) }
    exempt = ["/public", "/ok/"]
    assert XWingHPKE::HTTP.exempt_path?("/public/x", exempt)
    assert XWingHPKE::HTTP.exempt_path?("/ok", exempt)
    refute XWingHPKE::HTTP.exempt_path?("/publicity", exempt)
    refute XWingHPKE::HTTP.exempt_path?("/\xFF".b, exempt)
    refute XWingHPKE::HTTP.exempt_path?("/public/../x", exempt)
    assert_raises(XWingHPKE::InvalidFormatError) { XWingHPKE::HTTP.exempt_path?("/public", ["/\xFF".b]) }
    assert_raises(TypeError) { XWingHPKE::HTTP.exempt_path?("/public", [5]) }
  end

  def test_client_sees_plain_errors_from_the_server
    with_server do |url|
      stranger = XWingHPKE::SecretKey.generate.public_key
      res = XWingHPKE::HTTP::Client.new(url, public_key: stranger).post("/x", "body")
      assert_equal 400, res.status
      refute res.encrypted?
      assert_equal "invalid encrypted request", res.body
      assert_equal "text/plain", res.content_type
    end
  end

  def test_client_with_base_path_prefix
    with_server do |url|
      assert_equal "/v1/items", XWingHPKE::HTTP::Client.new("#{url}/v1", public_key: @pk).get("/items").json["uri"]
    end
  end
end
