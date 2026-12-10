# frozen_string_literal: true

require_relative "test_helper"
require "rack"
require "rack/mock_request"
require "sinatra/base"
require "tmpdir"
require "zlib"

class TestRack < Minitest::Test
  # Records what the application saw, then answers with JSON.
  class Echo
    attr_reader :seen

    def call(env)
      @seen = env
      input = env["rack.input"]&.read.to_s
      case env["PATH_INFO"]
      when "/health" then [200, { "content-type" => "text/plain" }, ["ok #{input}"]]
      when "/empty" then [204, {}, []]
      when "/stream" then [200, { "content-type" => "text/plain" }, lambda { |stream|
        stream.write("a")
        stream << "b"
        stream.flush
        stream.close
      }]
      when "/legacy" then [200, { "Content-Type" => "text/plain", "Content-Length" => "999", "X-Keep" => "1" }, CountingBody.new(%w[x y])]
      when "/notype" then [200, {}, ["bare"]]
      when "/badtype" then [200, { "content-type" => "text/plain\nX: y" }, ["x"]]
      when "/array-type" then [200, { "content-type" => ["text/plain"] }, ["arr"]]
      when "/array-bad" then [200, { "content-type" => ["text/plain", 1] }, ["x"]]
      when "/int-type" then [200, { "content-type" => 5 }, ["x"]]
      when "/bad-status" then [70_000, { "content-type" => "text/plain" }, ["x"]]
      when "/str-status" then ["abc", {}, ["x"]]
      when "/205" then [205, { "content-type" => "text/plain" }, ["must not be sent"]]
      when "/101" then [101, { "upgrade" => "websocket" }, []]
      when "/partial-hijack" then [200, { "rack.hijack" => proc { |io| io.write("PLAINTEXT") } }, []]
      when "/gzip" then [200, { "content-type" => "text/plain", "content-encoding" => "gzip" }, ["zz"]]
      when "/identity" then [200, { "content-type" => "text/plain", "content-encoding" => "Identity" }, ["fine"]]
      when "/cached" then [200, { "content-type" => "text/plain", "cache-control" => "public, max-age=60", "x-keep" => "1" }, ["c"]]
      when "/hijack" then hijack(env)
      when "/failing-body" then [200, { "content-type" => "text/plain" }, FailingBody.new]
      when "/file" then [200, { "content-type" => "text/plain" }, FileBody.new(__FILE__)]
      when "/raise" then raise XWingHPKE::DecryptionError.new("app level failure", code: "decryption_failed")
      else
        [200, { "content-type" => "application/json" },
         [JSON.generate(body: input, type: env["CONTENT_TYPE"], length: env["CONTENT_LENGTH"], method: env["REQUEST_METHOD"],
                        pqe_header: env.key?("HTTP_PQE_REQUEST"), encrypted: env["xwing_hpke.encrypted"])]]
      end
    end

    # An app that takes over the connection when the server offers it.
    def hijack(env)
      env["rack.hijack"].call if env["rack.hijack?"]
      [200, { "content-type" => "text/plain" }, ["sealed, not hijacked"]]
    end
  end

  class FailingBody
    def each
      raise IOError, "app body failed"
    end
  end

  # A Rack file body: it answers `to_path` and still iterates (like Rack::Files).
  class FileBody
    def initialize(path)
      @path = path
    end

    def to_path
      @path
    end

    def each
      yield File.binread(@path, 12)
    end
  end

  class CountingBody
    attr_reader :closed

    def initialize(chunks)
      @chunks = chunks
    end

    def each(&)
      @chunks.each(&)
    end

    def close
      @closed = true
    end
  end

  def self.hijack_log
    @hijack_log ||= []
  end

  def setup
    @sk = XWingHPKE::SecretKey.generate
    @ring = XWingHPKE::Keyring.new([@sk])
    @pk = @sk.public_key
    @echo = Echo.new
  end

  def middleware(app = @echo, **)
    XWingHPKE::Rack::Middleware.new(app, keyring: @ring, logger: logger, **)
  end

  # Seals a request, sends it through Rack::MockRequest and opens the response.
  def exchange(app, method, target, body: "", content_type: "application/json", now: nil, env: {}, tamper: false)
    sealed = XWingHPKE::HTTP.seal_request(@pk, method, target, body, content_type, now: now)
    wire = sealed.body.dup
    wire.setbyte(wire.bytesize - 1, wire.getbyte(wire.bytesize - 1) ^ 1) if tamper
    opts = env.dup
    if XWingHPKE.bodyless?(method)
      opts["HTTP_PQE_REQUEST"] = sealed.headers["PQE-Request"]
    else
      opts[:input] = wire
      opts["CONTENT_TYPE"] = sealed.headers["Content-Type"]
    end
    res = ::Rack::MockRequest.new(app).request(method, target, opts)
    [res, sealed]
  end

  def decrypted(res, sealed)
    sealed.open_response(res.status, res.body.b)
  end

  # ------------------------------------------------ Contract 02 check 4

  def test_post_json_success
    res, sealed = exchange(middleware, "POST", "/v1/items?x=1", body: '{"a":1}')
    assert_equal 200, res.status
    assert_equal "application/vnd.xwing-hpke", res["content-type"]
    assert_equal res.body.bytesize.to_s, res["content-length"]
    type, body = decrypted(res, sealed)
    assert_equal "application/json", type
    seen = JSON.parse(body)
    assert_equal '{"a":1}', seen["body"]
    assert_equal "application/json", seen["type"]
    assert_equal "7", seen["length"]
    assert_equal "POST", seen["method"]
    assert_equal true, seen["encrypted"]
  end

  def test_get_header_form_success
    res, sealed = exchange(middleware, "GET", "/v1/items?x=1")
    assert_equal 200, res.status
    type, body = decrypted(res, sealed)
    assert_equal "application/json", type
    seen = JSON.parse(body)
    assert_equal [false, "", nil], [seen["pqe_header"], seen["body"], seen["type"]]
    assert_equal "0", seen["length"]
  end

  def test_tampered_body_is_400_and_reason_is_only_logged
    res, = exchange(middleware, "POST", "/x", body: "b", tamper: true)
    assert_equal 400, res.status
    assert_equal "invalid encrypted request", res.body
    assert_equal "text/plain", res["content-type"]
    assert_includes log_io.string, "WARN"
    assert_includes log_io.string, "DecryptionError decryption_failed"
    refute_includes res.body, "decryption"
    assert_nil @echo.seen
  end

  def test_replay_is_400
    app = middleware
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "b", "text/plain")
    send_it = -> { ::Rack::MockRequest.new(app).post("/x", :input => sealed.body, "CONTENT_TYPE" => "application/vnd.xwing-hpke") }
    assert_equal 200, send_it.call.status
    replay = send_it.call
    assert_equal 400, replay.status
    assert_includes log_io.string, "ReplayError replay_detected"
  end

  def test_expired_request_is_400
    res, = exchange(middleware, "POST", "/x", body: "b", now: Time.now.to_i - 1_000)
    assert_equal 400, res.status
    assert_includes log_io.string, "request_expired"
  end

  def test_plaintext_request_is_400_when_required
    res = ::Rack::MockRequest.new(middleware).post("/x", input: "plain", "CONTENT_TYPE" => "text/plain")
    assert_equal [400, XWingHPKE::REJECTION_BODY], [res.status, res.body]
    assert_equal 400, ::Rack::MockRequest.new(middleware).get("/x").status
    assert_includes log_io.string, "plaintext request refused"
  end

  def test_rack_logger_takes_precedence
    sink = StringIO.new
    ::Rack::MockRequest.new(middleware).get("/x", "rack.logger" => Logger.new(sink))
    assert_includes sink.string, "plaintext request refused"
    assert_empty log_io.string
  end

  def test_exempt_path_passes_plaintext
    app = middleware(exempt_paths: ["/health"])
    res = ::Rack::MockRequest.new(app).post("/health", input: "hi", "CONTENT_TYPE" => "text/plain")
    assert_equal [200, "ok hi"], [res.status, res.body]
    assert_equal 400, ::Rack::MockRequest.new(app).post("/other", input: "hi").status
  end

  # A plaintext POST whose raw target is exactly `path` (MockRequest would refuse some of them).
  def raw_post(app, path)
    env = ::Rack::MockRequest.env_for("/", method: "POST", input: "hi", "CONTENT_TYPE" => "text/plain")
    env["PATH_INFO"] = env["REQUEST_URI"] = path
    app.call(env)
  end

  # Exempt-path matching is the core's (A9): segment boundaries, never with dot-segments,
  # encoded slashes or backslashes. A mutant that matches raw prefixes fails the first loop.
  def test_exempt_matching_is_on_segment_boundaries_and_fails_closed
    app = middleware(exempt_paths: ["/health"])
    ["/healthcare/records", "/health-admin", "/health/../admin", "/health/%2e%2e/x", "/health/%2E%2E/x",
     "/health%2fx", "/health%2Fx", "/health\\x", "/health/./x", "/health/..;a=b/x"].each do |path|
      assert_equal 400, raw_post(app, path).first, "#{path} must not be exempt"
    end
    ["/health", "/health/x", "/health/x/y"].each do |path|
      assert_equal 200, raw_post(app, path).first, path
    end
    assert_equal 200, ::Rack::MockRequest.new(middleware(exempt_paths: ["/health/"])).get("/health/x").status
    assert_equal 400, ::Rack::MockRequest.new(middleware(exempt_paths: ["/health/"])).get("/healthy").status
  end

  # Exemption only allows plaintext: an encrypted request to an exempt path is decrypted and its
  # response encrypted (the app never sees ciphertext).
  def test_encrypted_request_to_an_exempt_path_is_still_decrypted_and_answered_encrypted
    app = middleware(exempt_paths: ["/health"])
    res, sealed = exchange(app, "POST", "/health", body: "secret", content_type: "text/plain")
    assert_equal "application/vnd.xwing-hpke", res["content-type"]
    assert_equal ["text/plain", "ok secret"], decrypted(res, sealed)
    assert_equal "text/plain", @echo.seen["CONTENT_TYPE"]
    res, sealed = exchange(app, "GET", "/health")
    assert_equal ["text/plain", "ok "], decrypted(res, sealed)
  end

  def test_dot_segments_cannot_reach_a_protected_sinatra_route_through_an_exempt_prefix
    app = middleware(SinatraApp, exempt_paths: ["/public/"])
    sinatra = ::Rack::MockRequest.new(SinatraApp)
    assert_equal 200, sinatra.post("/admin/transfer", input: "x").status, "the route exists and answers plaintext without the middleware"
    ran = ::Rack::MockRequest.new(app).post("/public/../admin/transfer", input: "x")
    assert_equal [400, XWingHPKE::REJECTION_BODY], [ran.status, ran.body]
    assert_equal 400, ::Rack::MockRequest.new(app).post("/admin/transfer", input: "x").status
    assert_equal 200, ::Rack::MockRequest.new(app).post("/public/ok", input: "x").status
  end

  def test_a_declared_oversized_body_is_not_read_at_all
    reads = []
    input = Object.new
    input.define_singleton_method(:read) { |*args| (reads << args) && "" }
    res = ::Rack::MockRequest.new(middleware(max_body_bytes: 10)).post(
      "/x", input: input, "CONTENT_TYPE" => "application/vnd.xwing-hpke", "CONTENT_LENGTH" => "11"
    )
    assert_equal 413, res.status
    assert_empty reads, "the declared length alone is enough to refuse"
  end

  def test_max_body_bytes_gives_413_for_declared_and_streamed_bodies
    app = middleware(max_body_bytes: 2_000)
    big = "x" * 2_000
    res, = exchange(app, "POST", "/x", body: big)
    assert_equal [413, XWingHPKE::REJECTION_BODY], [res.status, res.body]
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", big, "text/plain")
    streamed = ::Rack::MockRequest.new(app).post("/x", input: sealed.body, "CONTENT_TYPE" => "application/vnd.xwing-hpke", "CONTENT_LENGTH" => "5")
    assert_equal 413, streamed.status
    ok, = exchange(app, "POST", "/x", body: "x" * 10)
    assert_equal 200, ok.status
  end

  def test_missing_input_is_400
    env = ::Rack::MockRequest.env_for("/x", method: "POST", "CONTENT_TYPE" => "application/vnd.xwing-hpke")
    env.delete("rack.input")
    assert_equal 400, middleware.call(env).first
  end

  def test_serve_public_keys
    ring = XWingHPKE::Keyring.new([@sk, XWingHPKE::SecretKey.generate.public_key])
    app = XWingHPKE::Rack::Middleware.new(@echo, keyring: ring, serve_public_keys: true, logger: logger)
    res = ::Rack::MockRequest.new(app).get("/.well-known/xwing-hpke-keys")
    assert_equal [200, "application/json"], [res.status, res["content-type"]]
    doc = JSON.parse(res.body)
    assert_equal @sk.id, doc["primary"]
    assert_equal [{ "id" => @sk.id, "public_key" => @sk.public_key.to_text }], doc["keys"]
    assert_equal ring.public_keys_document, res.body
    # HEAD has no body; every other method is a 405 and never reaches the app
    head = ::Rack::MockRequest.new(app).request("HEAD", "/.well-known/xwing-hpke-keys")
    assert_equal [200, "", res["content-length"]], [head.status, head.body, head["content-length"]]
    @echo.instance_variable_set(:@seen, nil)
    %w[POST PUT DELETE].each do |verb|
      denied = ::Rack::MockRequest.new(app).request(verb, "/.well-known/xwing-hpke-keys", input: "x")
      assert_equal 405, denied.status
      assert_equal "GET, HEAD", denied["allow"]
    end
    assert_nil @echo.seen
    # off by default: the path is then a normal, protected path
    assert_equal 400, ::Rack::MockRequest.new(middleware).get("/.well-known/xwing-hpke-keys").status
    # only keys whose secret half is in the ring are advertised
    assert_equal [@sk.id], doc["keys"].map { |k| k["id"] }.first(1)
  end

  def test_public_keys_document_lists_only_keys_the_server_can_open
    ring = XWingHPKE::Keyring.new([@sk, XWingHPKE::SecretKey.generate.public_key])
    app = XWingHPKE::Rack::Middleware.new(@echo, keyring: ring, serve_public_keys: true, logger: logger)
    doc = JSON.parse(::Rack::MockRequest.new(app).get("/.well-known/xwing-hpke-keys").body)
    assert_equal([@sk.id], doc["keys"].map { |k| k["id"] })
  end

  def test_serve_public_keys_with_an_empty_keyring
    app = XWingHPKE::Rack::Middleware.new(@echo, keyring: XWingHPKE::Keyring.empty, serve_public_keys: true)
    doc = JSON.parse(::Rack::MockRequest.new(app).get("/.well-known/xwing-hpke-keys").body)
    assert_equal({ "primary" => nil, "keys" => [] }, doc)
  end

  def test_wrong_target_is_400_with_bind_target
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/a", "b")
    res = ::Rack::MockRequest.new(middleware).post("/b", input: sealed.body, "CONTENT_TYPE" => "application/vnd.xwing-hpke")
    assert_equal 400, res.status
    assert_includes log_io.string, "decryption_failed"
  end

  def test_bind_target_false_uses_the_empty_target
    app = middleware(bind_target: false)
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "", "b", "text/plain")
    res = ::Rack::MockRequest.new(app).post("/anywhere?q=1", input: sealed.body, "CONTENT_TYPE" => "application/vnd.xwing-hpke")
    assert_equal 200, res.status
  end

  # ------------------------------------------------ transport details

  def test_request_uri_is_the_target_when_present
    sealed = XWingHPKE::HTTP.seal_request(@pk, "GET", "/a%20b?x=1")
    res = ::Rack::MockRequest.new(middleware).get("/a%20b?x=1", "REQUEST_URI" => "/a%20b?x=1", "HTTP_PQE_REQUEST" => sealed.headers["PQE-Request"])
    assert_equal 200, res.status
  end

  def test_script_name_is_part_of_the_reconstructed_target
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/mount/x?y=2", "b")
    res = ::Rack::MockRequest.new(middleware).post("/x?y=2", input: sealed.body, "SCRIPT_NAME" => "/mount",
                                                             "CONTENT_TYPE" => "application/vnd.xwing-hpke; charset=binary")
    assert_equal 200, res.status
  end

  def test_content_type_and_length_are_replaced_and_header_removed
    res, sealed = exchange(middleware, "POST", "/x", body: "plain", content_type: "text/csv",
                                                     env: { "HTTP_TRANSFER_ENCODING" => "chunked" })
    seen = JSON.parse(decrypted(res, sealed).last)
    assert_equal ["text/csv", "5"], [seen["type"], seen["length"]]
    refute @echo.seen.key?("HTTP_TRANSFER_ENCODING")
  end

  def test_empty_inner_content_type_removes_content_type
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "", "")
    ::Rack::MockRequest.new(middleware).post("/x", input: sealed.body, "CONTENT_TYPE" => "application/vnd.xwing-hpke")
    refute @echo.seen.key?("CONTENT_TYPE")
  end

  def test_bodyless_statuses_are_not_wrapped
    res, = exchange(middleware, "GET", "/empty")
    assert_equal [204, ""], [res.status, res.body]
    head, = exchange(middleware, "HEAD", "/x")
    assert_equal ["application/json", 200], [head["content-type"], head.status]
    assert_equal "", head.body # HEAD has no body to wrap
  end

  def test_informational_statuses_pass_through
    app = ->(_env) { [103, { "link" => "</a>" }, []] }
    res, = exchange(middleware(app), "GET", "/x")
    assert_equal 103, res.status
  end

  def test_streaming_and_legacy_bodies_are_buffered
    res, sealed = exchange(middleware, "GET", "/stream")
    assert_equal ["text/plain", "ab"], decrypted(res, sealed)
    body = CountingBody.new(%w[x y])
    app = ->(_env) { [200, { "Content-Type" => "text/plain", "Content-Length" => "999", "X-Keep" => "1" }, body] }
    res, sealed = exchange(middleware(app), "GET", "/legacy")
    assert_equal ["text/plain", "xy"], decrypted(res, sealed)
    assert_equal "1", res["x-keep"]
    assert_equal res.body.bytesize.to_s, res["content-length"]
    assert body.closed
  end

  def test_response_without_content_type
    res, sealed = exchange(middleware, "GET", "/notype")
    assert_equal ["", "bare"], decrypted(res, sealed)
  end

  def test_unsealable_response_is_a_logged_500
    res, = exchange(middleware, "GET", "/badtype")
    assert_equal [500, "invalid encrypted request"], [res.status, res.body]
    assert_includes log_io.string, "InvalidArgumentError invalid_argument"
  end

  def test_application_errors_are_not_masked_as_400
    assert_raises(XWingHPKE::DecryptionError) { exchange(middleware, "GET", "/raise") }
  end

  def test_full_replay_store_is_503
    app = middleware(replay_store: XWingHPKE::MemoryReplayStore.new(1))
    assert_equal 200, exchange(app, "POST", "/x", body: "a").first.status
    res, = exchange(app, "POST", "/x", body: "b")
    assert_equal [503, "service unavailable"], [res.status, res.body]
  end

  def test_plaintext_allowed_when_encryption_not_required
    app = middleware(require_encryption: false)
    res = ::Rack::MockRequest.new(app).post("/health", input: "hi", "CONTENT_TYPE" => "text/plain")
    assert_equal "ok hi", res.body
    assert_equal 400, ::Rack::MockRequest.new(app).post("/x", input: "junk", "CONTENT_TYPE" => "application/vnd.xwing-hpke").status
  end

  def test_default_logger_writes_to_stderr
    _, err = capture_io do
      app = XWingHPKE::Rack::Middleware.new(@echo, keyring: @ring)
      ::Rack::MockRequest.new(app).get("/x")
    end
    assert_includes err, "plaintext request refused"
  end

  def test_stream_buffer
    buffer = XWingHPKE::Rack::StreamBuffer.new
    refute buffer.closed?
    assert_equal 2, buffer.write("ab")
    assert_same buffer, buffer << 1
    assert_same buffer, buffer.flush
    buffer.close
    assert buffer.closed?
    assert_equal "ab1", buffer.buffer
  end

  # ------------------------------------------------ replay: TTL and fail-closed

  # Records what the middleware asks of a custom replay store.
  class RecordingStore
    attr_reader :calls

    def initialize(&decision)
      @calls = []
      @decision = decision || -> { true }
    end

    def check_and_store(request_id, ttl, now)
      @calls << [request_id, ttl, now]
      @decision.call
    end
  end

  def test_replay_ttl_is_twice_the_window_plus_one
    [[300, 601], [5, 11], [0, 1]].each do |window, ttl|
      store = RecordingStore.new
      res, = exchange(middleware(window_seconds: window, replay_store: store), "POST", "/x", body: "b")
      assert_equal 200, res.status
      assert_equal ttl, store.calls.fetch(0)[1], "window #{window}"
    end
  end

  def test_replay_store_is_asked_only_after_authentication
    store = RecordingStore.new
    exchange(middleware(replay_store: store), "POST", "/x", body: "b", tamper: true)
    assert_empty store.calls
  end

  # Contract 02: a store that raises anything fails closed (503 plus a log line, the app is not
  # called, the request is never treated as fresh); only rng_failure is a 500.
  def test_replay_store_failures_fail_closed
    failures = {
      "IOError" => -> { raise IOError, "redis is down with secret-host-name" },
      "RuntimeError" => -> { raise "boom" },
      "XWingHPKE::InvalidArgumentError" => -> { raise XWingHPKE.build_error("invalid_argument", "bad store call") },
      "XWingHPKE::XWingHPKEError" => -> { raise XWingHPKE::XWingHPKEError, "a store error without a code" }
    }
    failures.each do |name, failure|
      @echo.instance_variable_set(:@seen, nil)
      log_io.truncate(0)
      log_io.rewind
      res, = exchange(middleware(replay_store: RecordingStore.new(&failure)), "POST", "/x", body: "b")
      assert_equal [503, "service unavailable"], [res.status, res.body], name
      assert_nil @echo.seen, "#{name}: the app must not run"
      assert_includes log_io.string, "replay_store_full", name
      refute_includes log_io.string, "secret-host-name", name
    end
  end

  def test_replay_store_rng_failure_is_a_500
    store = RecordingStore.new { raise XWingHPKE.build_error("rng_failure", "no randomness") }
    res, = exchange(middleware(replay_store: store), "POST", "/x", body: "b")
    assert_equal [500, "invalid encrypted request"], [res.status, res.body]
    assert_includes log_io.string, "RandomnessError"
    assert_nil @echo.seen
  end

  def test_replay_store_saying_replay_is_a_400
    res, = exchange(middleware(replay_store: RecordingStore.new { false }), "POST", "/x", body: "b")
    assert_equal 400, res.status
    assert_includes log_io.string, "replay_detected"
  end

  def test_malformed_pqe_request_header_is_a_logged_400
    res = ::Rack::MockRequest.new(middleware).get("/x", "HTTP_PQE_REQUEST" => "!!!!")
    assert_equal [400, "invalid encrypted request"], [res.status, res.body]
    assert_includes log_io.string, "invalid_format"
    assert_nil @echo.seen
  end

  # ------------------------------------------------ what the app is not allowed to see

  def test_method_override_headers_and_other_stripped_request_headers_never_reach_the_app
    XWingHPKE::STRIPPED_REQUEST_HEADERS.each do |header|
      key = "HTTP_#{header.upcase.tr('-', '_')}"
      exchange(middleware, "POST", "/x", body: "b", env: { key => "DELETE" })
      refute @echo.seen.key?(key), "#{header} must be removed"
    end
  end

  class OverrideApp
    def call(env)
      body = env["rack.input"].read
      [200, { "content-type" => "text/plain" }, ["#{env['REQUEST_METHOD']} handler (#{body})"]]
    end
  end

  def test_rack_method_override_inside_the_middleware_cannot_be_driven_by_an_attacker
    app = middleware(::Rack::MethodOverride.new(OverrideApp.new))
    %w[X-HTTP-Method-Override X-HTTP-Method X-Method-Override].each do |header|
      key = "HTTP_#{header.upcase.tr('-', '_')}"
      res, sealed = exchange(app, "POST", "/accounts/7", body: "x", env: { key => "DELETE" })
      assert_equal "POST handler (x)", decrypted(res, sealed).last, header
    end
    # the same layer still works for an authenticated form field
    res, sealed = exchange(app, "POST", "/accounts/7", body: "_method=DELETE", content_type: "application/x-www-form-urlencoded")
    assert_match(/\ADELETE handler/, decrypted(res, sealed).last)
  end

  def test_accept_encoding_is_removed_so_an_inner_deflater_leaves_the_response_alone
    app = middleware(::Rack::Deflater.new(@echo))
    res, sealed = exchange(app, "POST", "/x", body: "b" * 500, env: { "HTTP_ACCEPT_ENCODING" => "gzip" })
    assert_nil res["content-encoding"]
    type, body = decrypted(res, sealed) # would raise a decryption error (or hold gzip) if compressed
    assert_equal "application/json", type
    assert_equal "b" * 500, JSON.parse(body)["body"]
    refute @echo.seen.key?("HTTP_ACCEPT_ENCODING")
  end

  def test_hijacking_is_disabled_for_encrypted_requests
    TestRack.hijack_log.clear
    hijack = -> { TestRack.hijack_log << :hijacked }
    res, sealed = exchange(middleware, "POST", "/hijack", body: "x", env: { "rack.hijack?" => true, "rack.hijack" => hijack })
    assert_empty TestRack.hijack_log, "the app must not be able to take over the socket"
    assert_equal "sealed, not hijacked", decrypted(res, sealed).last
    refute @echo.seen.key?("rack.hijack?")
    refute @echo.seen.key?("rack.hijack")
    refute @echo.seen.key?("rack.upgrade?")
  end

  def test_upgrade_offers_are_removed_and_a_101_response_is_refused
    res, = exchange(middleware, "GET", "/101", env: { "rack.upgrade?" => :websocket, "rack.upgrade" => proc {} })
    assert_equal [500, "invalid encrypted request"], [res.status, res.body]
    refute @echo.seen.key?("rack.upgrade?")
    assert_includes log_io.string, "101"
  end

  def test_partial_hijack_response_is_refused
    res, = exchange(middleware, "GET", "/partial-hijack")
    assert_equal [500, "invalid encrypted request"], [res.status, res.body]
    assert_includes log_io.string, "partial hijack"
  end

  # ------------------------------------------------ what the client is not allowed to see

  def all_validator_headers
    XWingHPKE::STRIPPED_RESPONSE_HEADERS.to_h { |name| [name, "plaintext-derived"] }
                                        .merge("x-keep" => "1", "cache-control" => "public, max-age=60")
  end

  def sealed_with_headers(status, headers, method: "GET")
    app = ->(_env) { [status, headers, status == 200 && method != "HEAD" ? ["body"] : []] }
    exchange(middleware(app), method, "/x")
  end

  # Mutants: stripping only wrapped responses, stripping a subset, or not setting no-store.
  def test_validators_are_stripped_and_no_store_is_set_on_wrapped_responses
    res, sealed = sealed_with_headers(200, all_validator_headers.except("content-encoding"))
    (XWingHPKE::STRIPPED_RESPONSE_HEADERS - %w[content-length content-encoding]).each do |name|
      assert_nil res[name], "#{name} must be removed from a wrapped response"
    end
    assert_equal res.body.bytesize.to_s, res["content-length"]
    assert_equal "application/vnd.xwing-hpke", res["content-type"]
    assert_equal "no-store", res["cache-control"]
    assert_equal "1", res["x-keep"]
    assert_equal "body", decrypted(res, sealed).last
  end

  def test_validators_are_stripped_and_no_store_is_set_on_unwrapped_responses
    [["GET", 304], ["GET", 204], ["GET", 205], ["GET", 103], ["HEAD", 200]].each do |method, status|
      res, = sealed_with_headers(status, all_validator_headers, method: method)
      XWingHPKE::STRIPPED_RESPONSE_HEADERS.each do |name|
        assert_nil res[name], "#{name} must be removed from #{method} #{status}"
      end
      assert_equal "no-store", res["cache-control"], "#{method} #{status}"
      assert_equal "1", res["x-keep"]
      assert_equal "", res.body, "#{method} #{status} carries no body"
    end
  end

  def test_rack_etag_and_deflater_inside_cannot_leak_the_plaintext
    guess = ->(_env) { [200, { "content-type" => "application/json" }, ['{"approved":false}']] }
    app = middleware(::Rack::Deflater.new(::Rack::ETag.new(guess)))
    %w[GET HEAD].each do |method|
      res, sealed = exchange(app, method, "/x", env: { "HTTP_ACCEPT_ENCODING" => "gzip" })
      %w[etag content-md5 last-modified content-encoding digest repr-digest content-digest].each { |h| assert_nil res[h], "#{method} #{h}" }
      assert_equal "no-store", res["cache-control"]
      assert_equal '{"approved":false}', decrypted(res, sealed).last if method == "GET"
    end
  end

  def test_cache_control_of_the_app_is_replaced
    res, = exchange(middleware, "GET", "/cached")
    assert_equal "no-store", res["cache-control"]
    assert_equal "1", res["x-keep"]
  end

  def test_content_encoding_other_than_identity_is_refused_but_identity_is_fine
    res, = exchange(middleware, "GET", "/gzip")
    assert_equal [500, "invalid encrypted request"], [res.status, res.body]
    assert_includes log_io.string, "content-encoding"
    res, sealed = exchange(middleware, "GET", "/identity")
    assert_equal "fine", decrypted(res, sealed).last
    assert_nil res["content-encoding"]
  end

  # Contract 02: a sendfile header would make the fronting server send the file in plaintext.
  def test_sendfile_responses_are_refused_with_a_logged_500
    XWingHPKE::SENDFILE_HEADERS.each do |header|
      app = ->(_env) { [200, { "content-type" => "text/plain", header => "/protected/report.txt" }, []] }
      res, = exchange(middleware(app), "GET", "/x")
      assert_equal [500, "invalid encrypted request"], [res.status, res.body], header
      assert_nil res[header], header
      assert_includes log_io.string, "sendfile"
    end
  end

  def test_real_rack_sendfile_inside_the_middleware_is_refused
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "report.txt"), "TOP SECRET FILE")
      files = ::Rack::Sendfile.new(::Rack::Files.new(dir), "X-Accel-Redirect", [[dir, "/protected"]])
      res, = exchange(middleware(files), "GET", "/report.txt")
      assert_equal [500, "invalid encrypted request"], [res.status, res.body]
      assert_nil res["x-accel-redirect"]
      refute_includes res.body, "TOP SECRET"
    end
  end

  def test_file_bodies_are_buffered_and_sealed
    res, sealed = exchange(middleware, "GET", "/file")
    assert_equal ["text/plain", File.binread(__FILE__, 12)], decrypted(res, sealed)
  end

  def test_bodies_of_unwrapped_responses_are_closed
    body = CountingBody.new([])
    app = ->(_env) { [304, { "etag" => "x" }, body] }
    res, = exchange(middleware(app), "GET", "/x")
    assert_equal [304, ""], [res.status, res.body]
    assert body.closed
  end

  def test_a_response_without_content_length_or_type_handling_keeps_working_for_205
    res, = exchange(middleware, "GET", "/205")
    assert_equal [205, ""], [res.status, res.body]
    assert_equal "no-store", res["cache-control"]
  end

  def test_array_valued_content_type_is_sealed_as_text
    res, sealed = exchange(middleware, "GET", "/array-type")
    assert_equal ["text/plain", "arr"], decrypted(res, sealed)
  end

  # Contract 02 "Sealing failures": plaintext 500 with the rejection body, never a crash, never the
  # app's plaintext.
  def test_responses_that_cannot_be_sealed_are_a_500_with_the_rejection_body
    {
      "/badtype" => "InvalidArgumentError", "/int-type" => "TypeError", "/array-bad" => "TypeError", "/bad-status" => "RangeError",
      "/str-status" => "ArgumentError"
    }.each do |path, reason|
      log_io.truncate(0)
      log_io.rewind
      res, = exchange(middleware, "GET", path)
      assert_equal [500, "invalid encrypted request"], [res.status, res.body], path
      assert_equal "text/plain", res["content-type"]
      assert_includes log_io.string, reason, path
      refute_includes log_io.string, "bare"
    end
  end

  def test_application_body_errors_propagate
    assert_raises(IOError) { exchange(middleware, "GET", "/failing-body") }
  end

  # ------------------------------------------------ options are validated at construction

  def test_bad_options_fail_at_construction
    ring = @ring
    build = ->(**opts) { XWingHPKE::Rack::Middleware.new(@echo, keyring: ring, **opts) }
    assert_raises(TypeError) { XWingHPKE::Rack::Middleware.new(@echo, keyring: "not a ring") }
    assert_raises(XWingHPKE::InvalidArgumentError) { build.call(window_seconds: -1) }
    assert_raises(TypeError) { build.call(window_seconds: "300") }
    assert_raises(XWingHPKE::InvalidArgumentError) { build.call(max_body_bytes: -1) }
    assert_raises(TypeError) { build.call(max_body_bytes: 1.5) }
    assert_raises(TypeError) { build.call(exempt_paths: "/x") }
    assert_raises(TypeError) { build.call(exempt_paths: [:x]) }
    assert_raises(XWingHPKE::InvalidArgumentError) { build.call(exempt_paths: ["/\xFF".b]) }
    assert_raises(TypeError) { build.call(replay_store: Object.new) }
    %i[require_encryption bind_target serve_public_keys].each do |flag|
      assert_raises(TypeError, flag.to_s) { build.call(flag => "yes") }
      assert_raises(TypeError, flag.to_s) { build.call(flag => nil) }
    end
  end

  def test_valid_edge_options_construct
    assert middleware(window_seconds: 0)
    assert middleware(max_body_bytes: 1)
    assert middleware(max_body_bytes: 0, exempt_paths: [], replay_store: RecordingStore.new)
  end

  def test_window_zero_still_serves_a_fresh_request
    res, = exchange(middleware(window_seconds: 0), "POST", "/x", body: "b", now: Time.now.to_i)
    assert_equal 200, res.status
  end

  # ------------------------------------------------ a real Sinatra app

  class SinatraApp < Sinatra::Base
    set :environment, :test
    set :host_authorization, permitted_hosts: []

    post "/notes" do
      data = JSON.parse(request.body.read)
      content_type :json
      status 201
      JSON.generate(saved: data["text"].upcase, ct: request.content_type)
    end

    post("/admin/transfer") { "ADMIN ROUTE RAN" }
    post("/public/ok") { "public ok" }

    get "/notes/:id" do
      content_type :json
      JSON.generate(id: params[:id], q: params[:q])
    end
  end

  def test_sinatra_app_behind_the_middleware
    app = middleware(SinatraApp)
    res, sealed = exchange(app, "POST", "/notes", body: '{"text":"hello"}')
    assert_equal 201, res.status
    type, body = decrypted(res, sealed)
    assert_equal "application/json", type
    assert_equal({ "saved" => "HELLO", "ct" => "application/json" }, JSON.parse(body))
    res, sealed = exchange(app, "GET", "/notes/7?q=z")
    assert_equal({ "id" => "7", "q" => "z" }, JSON.parse(decrypted(res, sealed).last))
  end

  # ------------------------------------------------ round 2: target, body limits, escape hatches

  # A request input that records every `read` it is asked for.
  class CountingInput
    attr_reader :requested

    def initialize(data)
      @io = StringIO.new(data)
      @requested = []
    end

    def read(length = nil)
      @requested << length
      @io.read(length)
    end
  end

  def post_with_input(app, sealed, input, length: nil)
    env = ::Rack::MockRequest.env_for("/x", method: "POST", input: input, "CONTENT_TYPE" => sealed.headers["Content-Type"])
    env["CONTENT_LENGTH"] = length.to_s if length
    app.call(env)
  end

  # Target binding is the raw REQUEST_URI. A mutant that always rebuilds SCRIPT_NAME + PATH_INFO +
  # query turns `/a%2Fb` into `/a/b` and fails the first half; one that ignores it fails the second.
  def test_the_raw_request_uri_is_the_bound_target_not_the_rebuilt_path
    env = lambda do |sealed_target, uri|
      sealed = XWingHPKE::HTTP.seal_request(@pk, "GET", sealed_target)
      ::Rack::MockRequest.env_for("/a/b?x=1", "REQUEST_URI" => uri, "HTTP_PQE_REQUEST" => sealed.headers["PQE-Request"])
    end
    assert_equal 200, middleware.call(env.call("/a%2Fb?x=1", "/a%2Fb?x=1")).first
    refute_equal 200, middleware.call(env.call("/a/b?x=1", "/a%2Fb?x=1")).first, "PATH_INFO and query match, the raw target does not"
    assert_equal 200, middleware.call(env.call("/a/b?x=1", "")).first, "without REQUEST_URI the target is rebuilt"
  end

  def test_the_body_is_read_with_a_bound_and_the_limit_itself_is_accepted
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "payload", "text/plain")
    size = sealed.body.bytesize
    exact = CountingInput.new(sealed.body)
    assert_equal 200, post_with_input(middleware(max_body_bytes: size), sealed, exact).first
    assert_equal [size + 1], exact.requested, "at most limit + 1 bytes are ever requested"
    over = CountingInput.new(sealed.body)
    res = post_with_input(middleware(max_body_bytes: size - 1), sealed, over)
    assert_equal [413, XWingHPKE::REJECTION_BODY], [res.first, res.last.first]
    assert_equal [size], over.requested
  end

  # A declared Content-Length equal to the limit is accepted; one byte more is refused unread.
  def test_a_declared_length_equal_to_the_limit_is_accepted
    sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/x", "payload", "text/plain")
    size = sealed.body.bytesize
    assert_equal 200, post_with_input(middleware(max_body_bytes: size), sealed, sealed.body, length: size).first
    assert_equal 413, post_with_input(middleware(max_body_bytes: size - 1), sealed, sealed.body, length: size).first
  end

  class CallableBody
    attr_reader :closed

    def initialize(chunks)
      @chunks = chunks
    end

    def call(stream)
      @chunks.each { |chunk| stream.write(chunk) }
    end

    def close
      @closed = true
    end
  end

  def sized_app(body)
    ->(_env) { [200, { "content-type" => "text/plain" }, body] }
  end

  def test_max_response_bytes_refuses_larger_bodies_of_every_shape
    forms = {
      "array" => -> { CountingBody.new(["x" * 11]) },
      "each in chunks" => -> { CountingBody.new(["x" * 6, "x" * 5]) },
      "callable" => -> { CallableBody.new(["x" * 6, "x" * 5]) }
    }
    forms.each do |name, make|
      body = make.call
      res, = exchange(middleware(sized_app(body), max_response_bytes: 10), "GET", "/x")
      assert_equal [500, XWingHPKE::REJECTION_BODY, "no-store"], [res.status, res.body, res["cache-control"]], name
      assert_includes log_io.string, "response over 10 bytes", name
      assert body.closed, "#{name}: the body is closed"
      body = make.call
      body.instance_variable_set(:@chunks, [body.instance_variable_get(:@chunks).join[0, 10]])
      res, sealed = exchange(middleware(sized_app(body), max_response_bytes: 10), "GET", "/x")
      assert_equal 200, res.status, "#{name}: exactly the limit is sealed"
      assert_equal "x" * 10, decrypted(res, sealed).last
    end
  end

  # R3-4: a streaming body written from another thread or fiber, and an app that swallows the
  # write error, still get the 500, the log line and no-store, and nothing oversized is sealed.
  def test_max_response_bytes_holds_across_threads_fibers_and_rescuing_apps
    chunk = "x" * 60
    writers = {
      "thread" => ->(st) { Thread.new { 5.times { st.write(chunk) } }.join },
      "fiber" => ->(st) { Fiber.new { 5.times { st.write(chunk) } }.resume },
      "thread, rescue around the loop" => ->(st) { Thread.new { 5.times { st.write(chunk) } rescue nil }.join }, # rubocop:disable Style/RescueModifier
      "thread, rescue per chunk" => ->(st) { Thread.new { 50.times { st.write(chunk) rescue nil } }.join }, # rubocop:disable Style/RescueModifier
      "fiber, rescue per chunk" => lambda { |st|
        Fiber.new { 50.times { begin; st.write(chunk); rescue StandardError; nil; end } }.resume
      },
      "same thread, rescue per chunk" => ->(st) { 50.times { st.write(chunk) rescue nil } } # rubocop:disable Style/RescueModifier
    }
    previous = Thread.report_on_exception
    Thread.report_on_exception = false
    writers.each do |name, write|
      log_io.truncate(0)
      body = CallableBody.new([])
      body.define_singleton_method(:call) { |stream| write.call(stream) }
      res, = exchange(middleware(sized_app(body), max_response_bytes: 100), "GET", "/x")
      assert_equal [500, XWingHPKE::REJECTION_BODY, "no-store"], [res.status, res.body, res["cache-control"]], name
      assert_includes log_io.string, "response over 100 bytes", name
      assert body.closed, "#{name}: the body is closed"
    end
  ensure
    Thread.report_on_exception = previous
  end

  # The check comes before the copy: an oversized chunk is never appended or even converted.
  # R3-2: wire input keeps `invalid_format` and its 400: a client's bytes must not become a 500.
  def test_a_pqe_request_header_that_is_not_utf8_is_a_400
    res = ::Rack::MockRequest.new(middleware).get("/x", "HTTP_PQE_REQUEST" => "SECRET\xFF".b)
    assert_equal [400, XWingHPKE::REJECTION_BODY, "no-store"], [res.status, res.body, res["cache-control"]]
    assert_includes log_io.string, "invalid_format"
    refute_includes log_io.string.b, "SECRET".b
  end

  def test_stream_buffer_does_not_touch_an_oversized_chunk
    converted = []
    spy = Class.new(String) { define_method(:b) { (converted << :b) && super() } }.new("x" * 11)
    holder = Object.new
    holder.define_singleton_method(:to_s) { spy }
    buffer = XWingHPKE::Rack::StreamBuffer.new(limit: 10)
    assert_raises(StandardError) { buffer.write(holder) }
    assert_empty converted
  end

  def test_stream_buffer_checks_before_appending
    buffer = XWingHPKE::Rack::StreamBuffer.new(limit: 10)
    assert_equal 6, buffer.write("a" * 6)
    refute_predicate buffer, :overflowed?
    error = assert_raises(StandardError) { buffer.write("b" * 5) }
    assert_equal "response body is larger than max_response_bytes", error.message
    assert_predicate buffer, :overflowed?
    assert_empty buffer.buffer, "the buffer never holds more than the limit, and is emptied on overflow"
    assert_raises(StandardError) { buffer.write("") }
    assert_raises(StandardError) { buffer << "c" }
    assert_empty buffer.buffer, "later writes are never appended"
    exact = XWingHPKE::Rack::StreamBuffer.new(limit: 10)
    exact.write("a" * 10)
    refute_predicate exact, :overflowed?
    assert_equal 10, exact.buffer.bytesize
  end

  def test_max_response_bytes_defaults_to_16_mib
    assert_equal 16 * 1024 * 1024, XWingHPKE::DEFAULT_MAX_BODY_BYTES
    big = CallableBody.new(Array.new(17) { "x" * (1024 * 1024) })
    res, = exchange(middleware(sized_app(big)), "GET", "/x")
    assert_equal 500, res.status
  end

  def test_upgrade_requests_are_refused_before_the_app_runs
    calls = 0
    app = lambda { |_env|
      calls += 1
      [200, { "content-type" => "text/plain" }, ["ran"]]
    }
    [{ "HTTP_UPGRADE" => "websocket", "HTTP_CONNECTION" => "Upgrade" }, { "rack.protocol" => ["websocket"] }, { "HTTP_UPGRADE" => "" }].each do |env|
      res, = exchange(middleware(app), "GET", "/x", env: env)
      assert_equal [500, XWingHPKE::REJECTION_BODY], [res.status, res.body], env.inspect
    end
    assert_equal 0, calls
    assert_includes log_io.string, "upgrade of an encrypted request refused"
    assert_equal 200, exchange(middleware(app), "GET", "/x").first.status
    assert_equal 1, calls
  end

  def test_an_upgrade_taken_during_the_call_is_refused
    taken = ->(env) { env["rack.upgrade"] = Object.new and [200, { "content-type" => "text/plain" }, ["x"]] }
    res, = exchange(middleware(taken), "GET", "/x")
    assert_equal [500, XWingHPKE::REJECTION_BODY], [res.status, res.body]
    protocol = ->(_env) { [200, { "content-type" => "text/plain", "rack.protocol" => "websocket" }, ["x"]] }
    res, = exchange(middleware(protocol), "GET", "/x")
    assert_equal 500, res.status
  end

  def test_raw_sockets_and_interim_responses_are_not_reachable_by_the_app
    socket = StringIO.new
    hints = []
    env = { "puma.socket" => socket, "unicorn.socket" => socket, "async.callback" => proc {}, "async.close" => proc {},
            "rack.early_hints" => ->(headers) { hints << headers }, "rack.hijack" => proc {} }
    res, = exchange(middleware, "GET", "/health", env: env)
    assert_equal 200, res.status
    seen = @echo.seen.keys
    assert_empty seen & %w[puma.socket unicorn.socket async.callback async.close rack.early_hints rack.hijack rack.hijack? rack.upgrade
                           rack.upgrade? rack.protocol]
    assert_empty socket.string
    assert_empty hints
  end

  # The core decides which request headers are stripped; every HTTP_* key goes through it.
  def test_every_stripped_request_header_is_removed_from_the_env
    names = XWingHPKE::STRIPPED_REQUEST_HEADERS - ["pqe-request"]
    headers = names.to_h { |name| ["HTTP_#{name.upcase.tr('-', '_')}", "v"] }
    headers["HTTP_X_KEEP"] = "1"
    headers["IF_NONE_MATCH"] = "not an HTTP_ header key: untouched"
    headers["HTTP_TRANSFER_ENCODING"] = "chunked"
    exchange(middleware, "GET", "/health", env: headers)
    assert_includes names, "if-none-match"
    assert_includes names, "x-rewrite-url"
    seen = @echo.seen
    names.each { |name| refute seen.key?("HTTP_#{name.upcase.tr('-', '_')}"), name }
    refute seen.key?("HTTP_PQE_REQUEST")
    refute seen.key?("HTTP_TRANSFER_ENCODING")
    assert_equal "1", seen["HTTP_X_KEEP"]
    assert seen.key?("IF_NONE_MATCH"), "only HTTP_* keys are header views"
  end

  def test_logger_and_counts_are_validated_at_construction
    build = ->(**opts) { XWingHPKE::Rack::Middleware.new(@echo, keyring: @ring, **opts) }
    assert_raises(TypeError) { build.call(logger: 5) }
    assert_raises(XWingHPKE::InvalidArgumentError) { build.call(window_seconds: 2**64) }
    assert_raises(XWingHPKE::InvalidArgumentError) { build.call(max_body_bytes: 2**64) }
    assert_raises(XWingHPKE::InvalidArgumentError) { build.call(max_response_bytes: -1) }
    assert_raises(TypeError) { build.call(max_response_bytes: 1.5) }
    wide = middleware(window_seconds: (2**64) - 1)
    assert_equal 200, exchange(wide, "GET", "/health").first.status, "the largest accepted window works"
    assert build.call(max_response_bytes: 0)
  end

  def test_a_405_and_every_middleware_reply_carry_the_rejection_body_and_no_store
    app = middleware(serve_public_keys: true)
    res = ::Rack::MockRequest.new(app).post(XWingHPKE::WELL_KNOWN_PATH)
    assert_equal [405, XWingHPKE::REJECTION_BODY, "GET, HEAD", "no-store"], [res.status, res.body, res["allow"], res["cache-control"]]
    res = ::Rack::MockRequest.new(middleware).get("/x")
    assert_equal [400, XWingHPKE::REJECTION_BODY, "no-store"], [res.status, res.body, res["cache-control"]]
  end
end
