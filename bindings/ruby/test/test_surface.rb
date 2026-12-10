# frozen_string_literal: true

require_relative "test_helper"
require "puma"
require "puma/server"
require "rack"
require "rack/mock_request"

# Contract 02 acceptance check 1: every public export is enumerated, and each one is called here
# with its result asserted. `test_the_table_matches_the_exports` fails when an export has no entry
# (and when an entry names something that no longer exists).
class TestSurface < Minitest::Test
  def setup
    @sk = XWingHPKE::SecretKey.generate
    @pk = @sk.public_key
    @dk = XWingHPKE::DataKey.generate
    @ring = XWingHPKE::Keyring.new([@sk])
    @sealed = XWingHPKE::HTTP.seal_request(@pk, "POST", "/s", "b", "text/plain")
    @opened = XWingHPKE::HTTP.open_request(@ring, "POST", "/s", @sealed.body)
  end

  def roundtrip(sealed)
    method = sealed.body.empty? ? "GET" : "POST"
    opened = XWingHPKE::HTTP.open_request(@ring, method, method == "GET" ? "/" : "/s", sealed.headers["PQE-Request"] || sealed.body)
    sealed.open_response(200, opened.seal_response(200, "text/plain", "ok"))
  end

  def with_env(name, value)
    ENV[name] = value
    yield
  ensure
    ENV.delete(name)
  end

  # A live server for the client verbs.
  def with_live_client
    echo = ->(env) { [200, { "content-type" => "text/plain" }, [env["REQUEST_METHOD"]]] }
    app = XWingHPKE::Rack::Middleware.new(echo, keyring: @ring, logger: logger)
    server = Puma::Server.new(app, nil, { min_threads: 1, max_threads: 2, log_writer: Puma::LogWriter.strings })
    server.add_tcp_listener("127.0.0.1", 0)
    server.run
    yield XWingHPKE::HTTP::Client.new("http://127.0.0.1:#{server.connected_ports.first}", public_key: @pk)
  ensure
    server&.stop(true)
  end

  # name => lambda that calls the export and asserts its result.
  def checks
    wrapped = @dk.wrap(@pk)
    {
      "SecretKey.generate" => -> { assert_instance_of XWingHPKE::SecretKey, XWingHPKE::SecretKey.generate },
      "SecretKey.from_text" => -> { assert_equal @sk.id, XWingHPKE::SecretKey.from_text(@sk.to_text).id },
      "SecretKey.from_bytes" => -> { assert_equal @sk.id, XWingHPKE::SecretKey.from_bytes(@sk.to_bytes).id },
      "SecretKey#to_text" => -> { assert_match(/\Apqe1sk:/, @sk.to_text) },
      "SecretKey#to_bytes" => -> { assert_equal Encoding::BINARY, @sk.to_bytes.encoding },
      "SecretKey#public_key" => -> { assert_equal @sk.id, @sk.public_key.id },
      "SecretKey#id" => -> { assert_match(/\A\h{32}\z/, @sk.id) },
      "SecretKey#open_text" => -> { assert_equal "y", @sk.open_text(@pk.seal_text("y")) },
      "SecretKey#open" => -> { assert_equal "x", @sk.open(@pk.seal("x")) },
      "SecretKey#inspect" => -> { assert_equal "#<XWingHPKE::SecretKey id=#{@sk.id}>", @sk.inspect },
      "SecretKey#to_s" => -> { assert_equal @sk.inspect, @sk.to_s },
      "PublicKey.from_text" => -> { assert_equal @pk.id, XWingHPKE::PublicKey.from_text(@pk.to_text).id },
      "PublicKey.from_bytes" => -> { assert_equal @pk.id, XWingHPKE::PublicKey.from_bytes(@pk.to_bytes).id },
      "PublicKey#to_text" => -> { assert_match(/\Apqe1pk:/, @pk.to_text) },
      "PublicKey#to_bytes" => -> { assert_equal Encoding::BINARY, @pk.to_bytes.encoding },
      "PublicKey#id" => -> { assert_equal @sk.id, @pk.id },
      "PublicKey#seal_text" => -> { assert_equal "x", @sk.open_text(@pk.seal_text("x")) },
      "PublicKey#seal" => -> { assert_equal "PQEM", @pk.seal("x")[0, 4] },
      "PublicKey#inspect" => -> { assert_equal "#<XWingHPKE::PublicKey id=#{@pk.id}>", @pk.inspect },
      "PublicKey#to_s" => -> { assert_equal @pk.inspect, @pk.to_s },
      "DataKey.generate" => -> { assert_instance_of XWingHPKE::DataKey, XWingHPKE::DataKey.generate },
      "DataKey.unwrap" => -> { assert_equal @dk.id, XWingHPKE::DataKey.unwrap(wrapped, @sk).id },
      "DataKey#id" => -> { assert_match(/\A\h{32}\z/, @dk.id) },
      "DataKey#wrap" => -> { assert_equal "PQEW", @dk.wrap(@pk)[0, 4] },
      "DataKey#wrap_text" => -> { assert_match(/\Apqe1wk:/, @dk.wrap_text(@pk)) },
      "DataKey#encrypt" => -> { assert_equal "PQEF", @dk.encrypt("x")[0, 4] },
      "DataKey#decrypt" => -> { assert_equal "x", @dk.decrypt(@dk.encrypt("x")) },
      "DataKey#inspect" => -> { assert_equal "#<XWingHPKE::DataKey id=#{@dk.id}>", @dk.inspect },
      "DataKey#to_s" => -> { assert_equal @dk.inspect, @dk.to_s },
      "Keyring.new" => -> { assert_equal [@sk.id], XWingHPKE::Keyring.new([@sk]).public_keys.map(&:id) },
      "Keyring.empty" => -> { assert_empty XWingHPKE::Keyring.empty.public_keys },
      "Keyring.from_text" => -> { assert_equal [@sk.id], XWingHPKE::Keyring.from_text(@sk.to_text).public_keys.map(&:id) },
      "Keyring.from_env" => lambda {
        with_env("PQE_SURFACE", @sk.to_text) { assert_equal @sk.id, XWingHPKE::Keyring.from_env("PQE_SURFACE").primary_public_key.id }
      },
      "Keyring#add" => -> { assert_equal [@sk.id], XWingHPKE::Keyring.empty.add(@sk).public_keys.map(&:id) },
      "Keyring#add_text" => -> { assert_equal [@sk.id], XWingHPKE::Keyring.empty.add_text(@sk.to_text).public_keys.map(&:id) },
      "Keyring#add_secret_key" => -> { assert_equal [@sk.id], XWingHPKE::Keyring.empty.tap { |r| r.add_secret_key(@sk) }.public_keys.map(&:id) },
      "Keyring#add_public_key" => -> { assert_equal [@pk.id], XWingHPKE::Keyring.empty.tap { |r| r.add_public_key(@pk) }.public_keys.map(&:id) },
      "Keyring#add_data_key" => -> { assert_equal(@dk.id, XWingHPKE::Keyring.empty.tap { |r| r.add_data_key(@dk) }.encrypt("x").then { |m| XWingHPKE.inspect(m).key_id }) },
      "Keyring#add_wrapped_data_key" => -> { assert_equal(@dk.id, XWingHPKE::Keyring.new([@sk]).add_wrapped_data_key(wrapped).encrypt("x").then { |m| XWingHPKE.inspect(m).key_id }) },
      "Keyring#primary_public_key" => -> { assert_equal @sk.id, @ring.primary_public_key.id },
      "Keyring#public_keys" => -> { assert_equal [@sk.id], @ring.public_keys.map(&:id) },
      "Keyring#public_keys_document" => -> { assert_equal %({"keys":[{"id":"#{@sk.id}","public_key":"#{@pk.to_text}"}],"primary":"#{@sk.id}"}), @ring.public_keys_document },
      "Keyring#encrypt" => -> { assert_equal "PQEM", @ring.encrypt("x")[0, 4] },
      "Keyring#decrypt" => -> { assert_equal "x", @ring.decrypt(@ring.encrypt("x")) },
      "Keyring#encrypt_text" => -> { assert_match(/\Apqe1m:/, @ring.encrypt_text("x")) },
      "Keyring#decrypt_text" => -> { assert_equal "x", @ring.decrypt_text(@ring.encrypt_text("x")) },
      "Keyring#encrypt_json" => -> { assert_match(/\Apqe1m:/, @ring.encrypt_json({ "a" => 1 })) },
      "Keyring#decrypt_json" => -> { assert_equal({ "a" => 1 }, @ring.decrypt_json(@ring.encrypt_json({ "a" => 1 }))) },
      "Keyring#seal" => -> { assert_equal "PQEM", @ring.seal("x")[0, 4] },
      "Keyring#open" => -> { assert_equal "x", @ring.open(@ring.seal("x")) },
      "Keyring#inspect" => -> { assert_equal "#<XWingHPKE::Keyring public_keys=#{[@sk.id].inspect}>", @ring.inspect },
      "Keyring#to_s" => -> { assert_equal @ring.inspect, @ring.to_s },
      "MemoryReplayStore.new" => -> { assert_instance_of XWingHPKE::MemoryReplayStore, XWingHPKE::MemoryReplayStore.new(5) },
      "MemoryReplayStore#check_and_store" => lambda {
        store = XWingHPKE::MemoryReplayStore.new
        assert store.check_and_store("0" * 16, 10, 1)
        refute store.check_and_store("0" * 16, 10, 2)
      },
      "OpenedRequest#content_type" => -> { assert_equal "text/plain", @opened.content_type },
      "OpenedRequest#body" => -> { assert_equal "b", @opened.body },
      "OpenedRequest#request_id" => -> { assert_equal 16, @opened.request_id.bytesize },
      "OpenedRequest#timestamp" => -> { assert_in_delta Time.now.to_i, @opened.timestamp, 5 },
      "OpenedRequest#seal_response" => -> { assert_equal "PQER", @opened.seal_response(200, "text/plain", "ok")[0, 4] },
      "OpenedRequest#inspect" => -> { assert_equal '#<XWingHPKE::OpenedRequest content_type="text/plain" body_bytes=1>', @opened.inspect },
      "OpenedRequest#to_s" => -> { assert_equal @opened.inspect, @opened.to_s },
      "ResponseOpener#open" => -> { assert_equal ["text/plain", "ok"], roundtrip(XWingHPKE::HTTP.seal_request(@pk, "GET", "/")) },
      "HTTP.seal_request" => -> { assert_equal %w[PQE-Request], XWingHPKE::HTTP.seal_request(@pk, "GET", "/").headers.keys },
      "HTTP.open_request" => -> { assert_equal "b", XWingHPKE::HTTP.open_request(@ring, "POST", "/s", XWingHPKE::HTTP.seal_request(@pk, "POST", "/s", "b").body).body },
      "HTTP.encode_header" => -> { assert_equal "abc", XWingHPKE::HTTP.decode_header(XWingHPKE::HTTP.encode_header("abc")) },
      "HTTP.decode_header" => -> { assert_equal "\xFF".b, XWingHPKE::HTTP.decode_header(XWingHPKE::HTTP.encode_header("\xFF".b)) },
      "HTTP.check_replay" => -> { assert XWingHPKE::HTTP.check_replay(XWingHPKE::MemoryReplayStore.new, "1" * 16, 5, 1) },
      "HTTP.media_type?" => -> { assert XWingHPKE::HTTP.media_type?(XWingHPKE::MEDIA_TYPE) },
      "HTTP.encrypted_request?" => -> { assert XWingHPKE::HTTP.encrypted_request?("GET", nil, "x") },
      "HTTP.wraps_response?" => -> { refute XWingHPKE::HTTP.wraps_response?("HEAD", 200) },
      "HTTP.exempt_path?" => -> { assert XWingHPKE::HTTP.exempt_path?("/a/b", ["/a"]) },
      "HTTP::SealedRequest#headers" => -> { assert_equal({ "Content-Type" => XWingHPKE::MEDIA_TYPE }, @sealed.headers) },
      "HTTP::SealedRequest#body" => -> { assert_equal "PQEQ", @sealed.body[0, 4] },
      "HTTP::SealedRequest#open_response" => -> { assert_equal ["text/plain", "ok"], roundtrip(XWingHPKE::HTTP.seal_request(@pk, "POST", "/s", "b")) },
      "HTTP::Response#json" => -> { assert_equal({ "a" => 1 }, XWingHPKE::HTTP::Response.new(body: '{"a":1}').json) },
      "HTTP::Response#encrypted?" => -> { assert XWingHPKE::HTTP::Response.new(encrypted: true).encrypted? },
      "HTTP::SealedRequest.new" => -> { assert_equal "h", XWingHPKE::HTTP::SealedRequest.new("h", "b", nil).headers },
      "XWingHPKE::XWingHPKEError.new" => -> { assert_equal "c", XWingHPKE::XWingHPKEError.new("m", code: "c").code },
      "Rack::Middleware.new" => -> { assert_instance_of XWingHPKE::Rack::Middleware, XWingHPKE::Rack::Middleware.new(->(_e) {}, keyring: @ring, logger: logger) },
      "Rack::StreamBuffer.new" => -> { assert_instance_of XWingHPKE::Rack::StreamBuffer, XWingHPKE::Rack::StreamBuffer.new },
      "ActiveRecord::Type.new" => -> { assert_equal :text, surface_type.instance_variable_get(:@mode) },
      "ActiveRecord::Unreadable.new" => -> { assert_equal "c", XWingHPKE::ActiveRecord::Unreadable.new("c", nil).ciphertext },
      "HTTP::Client.new" => -> { assert_instance_of XWingHPKE::HTTP::Client, XWingHPKE::HTTP::Client.new("http://localhost:1", public_key: @pk) },
      "XWingHPKE.encode_aad" => -> { assert_equal "\x00\x00\x00\x01a\x00\x00\x00\x011".b, XWingHPKE.encode_aad(["a", 1]) },
      "XWingHPKE.inspect" => -> { assert_equal "M", XWingHPKE.inspect(@ring.seal("x")).kind },
      "XWingHPKE.bodyless?" => -> { assert XWingHPKE.bodyless?("get") },
      "XWingHPKE.build_error" => -> { assert_equal "unknown_key", XWingHPKE.build_error("unknown_key", "x").code },
      "XWingHPKE.configure" => -> { XWingHPKE.configure { |c| assert_instance_of XWingHPKE::Configuration, c } },
      "XWingHPKE.configuration" => -> { assert_instance_of XWingHPKE::Configuration, XWingHPKE.configuration },
      "XWingHPKE.reset_configuration!" => -> { assert_nil XWingHPKE.reset_configuration! },
      "XWingHPKE::XWingHPKEError#code" => -> { assert_equal "unknown_key", XWingHPKE.build_error("unknown_key", "x").code },
      "XWingHPKE::XWingHPKEError#http_status" => -> { assert_equal 503, XWingHPKE.build_error("replay_store_full", "x").http_status },
      "Configuration#keyring" => -> { assert_equal @sk.id, XWingHPKE::Configuration.new.tap { |c| c.keyring = @ring }.keyring.primary_public_key.id },
      "Configuration#keyring=" => -> { assert_same @ring, XWingHPKE::Configuration.new.tap { |c| c.keyring = @ring }.keyring },
      "Rack::Middleware#call" => -> { assert_equal 400, XWingHPKE::Rack::Middleware.new(->(_e) { [200, {}, []] }, keyring: @ring, logger: logger).call(::Rack::MockRequest.env_for("/"))[0] },
      "Rack::StreamBuffer#write" => -> { assert_equal 2, XWingHPKE::Rack::StreamBuffer.new.write("ab") },
      "Rack::StreamBuffer#<<" => -> { assert_equal "ab", (XWingHPKE::Rack::StreamBuffer.new << "ab").buffer },
      "Rack::StreamBuffer#flush" => -> { assert_instance_of XWingHPKE::Rack::StreamBuffer, XWingHPKE::Rack::StreamBuffer.new.flush },
      "Rack::StreamBuffer#close_write" => -> { assert XWingHPKE::Rack::StreamBuffer.new.tap(&:close_write).closed? },
      "Rack::StreamBuffer#close" => -> { assert XWingHPKE::Rack::StreamBuffer.new.tap(&:close).closed? },
      "Rack::StreamBuffer#closed?" => -> { refute XWingHPKE::Rack::StreamBuffer.new.closed? },
      "Rack::StreamBuffer#overflowed?" => -> { refute XWingHPKE::Rack::StreamBuffer.new.overflowed? },
      "Rack::StreamBuffer#buffer" => -> { assert_equal "", XWingHPKE::Rack::StreamBuffer.new.buffer },
      "ActiveRecord::Model#pq_encrypts" => lambda {
        model = Class.new { extend XWingHPKE::ActiveRecord::Model }
        assert_raises(ArgumentError) { model.pq_encrypts(:x, type: :nope) }
      },
      "ActiveRecord::Type#type" => -> { assert_equal :xwing_hpke, surface_type.type },
      "ActiveRecord::Type#for_query" => -> { assert_raises(XWingHPKE::InvalidArgumentError) { surface_type.for_query.serialize("x") } },
      "ActiveRecord::Type#assert_valid_value" => -> { assert_raises(XWingHPKE::InvalidArgumentError) { surface_type.assert_valid_value(1) } },
      "ActiveRecord::Type#cast" => -> { assert_equal "v", surface_type.cast("v") },
      "ActiveRecord::Type#serialize" => -> { assert_match(/\Apqe1m:/, with_surface_ring { surface_type.serialize("x") }) },
      "ActiveRecord::Type#deserialize" => -> { assert_equal("x", with_surface_ring { surface_type.deserialize(surface_type.serialize("x")) }) },
      "ActiveRecord::Type#changed_in_place?" => -> { refute(with_surface_ring { surface_type.changed_in_place?(surface_type.serialize("x"), "x") }) },
      "ActiveRecord::Unreadable#ciphertext" => -> { assert_equal "c", XWingHPKE::ActiveRecord::Unreadable.new("c", nil).ciphertext },
      "ActiveRecord::Unreadable#error" => -> { assert_equal :e, XWingHPKE::ActiveRecord::Unreadable.new("c", :e).error },
      "ActiveRecord::Unreadable.unreadable?" => lambda {
        assert XWingHPKE::ActiveRecord::Unreadable.unreadable?(XWingHPKE::ActiveRecord::Unreadable.new("c", nil))
        refute XWingHPKE::ActiveRecord::Unreadable.unreadable?("c")
      },
      "ActiveRecord::Unreadable#nil?" => -> { refute XWingHPKE::ActiveRecord::Unreadable.new("c", nil).nil? },
      "ActiveRecord::Unreadable#==" => lambda {
        unreadable = XWingHPKE::ActiveRecord::Unreadable.new("c", nil)
        assert unreadable == unreadable # rubocop:disable Lint/BinaryOperatorWithIdenticalOperands
        refute unreadable == XWingHPKE::ActiveRecord::Unreadable.new("c", nil)
      }
    }.merge(client_checks).merge(response_checks)
  end

  # The decoded response is a Struct: every member has a reader and a writer.
  def response_checks
    XWingHPKE::HTTP::Response.members.each_with_object({}) do |member, table|
      table["HTTP::Response##{member}"] = -> { assert_equal 7, XWingHPKE::HTTP::Response.new(member => 7).public_send(member) }
      table["HTTP::Response##{member}="] = -> { assert_equal 8, XWingHPKE::HTTP::Response.new.tap { |r| r.public_send("#{member}=", 8) }.public_send(member) }
    end
  end

  def client_checks
    verbs = %w[get delete head options].to_h do |verb|
      ["HTTP::Client##{verb}", -> { with_live_client { |c| assert_equal 200, c.public_send(verb, "/x").status } }]
    end
    bodies = %w[post put patch].to_h do |verb|
      ["HTTP::Client##{verb}", -> { with_live_client { |c| assert_equal verb.upcase, c.public_send(verb, "/x", "b").body } }]
    end
    verbs.merge(bodies).merge("HTTP::Client#request" => -> { with_live_client { |c| assert_equal "GET", c.request("get", "/x").body } })
  end

  def surface_type
    XWingHPKE::ActiveRecord::Type.new(model: Struct.new(:table_name, :name).new("t", "T"), column: "c", mode: :text)
  end

  def with_surface_ring
    XWingHPKE.configure { |c| c.keyring = @ring }
    yield
  ensure
    XWingHPKE.reset_configuration!
  end

  INTERNAL = %w[native_ with_capacity].freeze

  # `Label.method` for the singleton methods an owner defines itself, `Label#method` for its public
  # instance methods, and `Label.new` when it defines `initialize`.
  def public_methods_of(owner, label, singletons: true)
    names = singletons ? owner.singleton_methods(false).reject { |m| m.to_s.start_with?(*INTERNAL) }.map { |m| "#{label}.#{m}" } : []
    names << "#{label}.new" if singletons && !names.include?("#{label}.new") && owner.instance_method(:initialize).owner == owner
    names + owner.public_instance_methods(false).reject { |m| m.to_s.start_with?(*INTERNAL) }.map { |m| "#{label}##{m}" }
  end

  def exports
    classes = {
      "SecretKey" => XWingHPKE::SecretKey, "PublicKey" => XWingHPKE::PublicKey, "DataKey" => XWingHPKE::DataKey,
      "Keyring" => XWingHPKE::Keyring, "MemoryReplayStore" => XWingHPKE::MemoryReplayStore,
      "OpenedRequest" => XWingHPKE::OpenedRequest, "ResponseOpener" => XWingHPKE::ResponseOpener,
      "HTTP::SealedRequest" => XWingHPKE::HTTP::SealedRequest, "HTTP::Client" => XWingHPKE::HTTP::Client,
      "XWingHPKE::XWingHPKEError" => XWingHPKE::XWingHPKEError, "Configuration" => XWingHPKE::Configuration,
      "Rack::Middleware" => XWingHPKE::Rack::Middleware, "Rack::StreamBuffer" => XWingHPKE::Rack::StreamBuffer,
      "ActiveRecord::Type" => XWingHPKE::ActiveRecord::Type, "ActiveRecord::Unreadable" => XWingHPKE::ActiveRecord::Unreadable
    }
    modules = { "XWingHPKE" => XWingHPKE, "HTTP" => XWingHPKE::HTTP, "ActiveRecord::Model" => XWingHPKE::ActiveRecord::Model }
    classes.flat_map { |label, owner| public_methods_of(owner, label) } +
      public_methods_of(XWingHPKE::HTTP::Response, "HTTP::Response", singletons: false) +
      modules.flat_map { |label, owner| module_exports(owner, label) }
  end

  def module_exports(owner, label)
    names = owner.singleton_methods(false).reject { |m| m.to_s.start_with?(*INTERNAL) }.map { |m| "#{label}.#{m}" }
    names + owner.public_instance_methods(false).map { |m| "#{label}##{m}" } # `extend`-style mixins
  end

  def test_the_table_matches_the_exports
    table = checks.keys
    exported = exports
    assert_empty exported - table, "exports without a surface check"
    assert_empty table - exported, "surface checks naming a missing export"
  end

  def test_every_export_is_called_and_asserts
    checks.each do |name, check|
      before = assertions
      check.call
      assert_operator assertions, :>, before, "#{name} must assert its result"
    end
  end

  def test_constants_exist
    %w[MEDIA_TYPE REQUEST_HEADER DEFAULT_WINDOW_SECS DEFAULT_MAX_BODY_BYTES DEFAULT_REPLAY_CAPACITY REJECTION_BODY
       WELL_KNOWN_PATH STRIPPED_RESPONSE_HEADERS STRIPPED_REQUEST_HEADERS SENDFILE_HEADERS VERSION].each do |name|
      assert XWingHPKE.const_defined?(name), name
    end
  end
end
