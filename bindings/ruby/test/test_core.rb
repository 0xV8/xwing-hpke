# frozen_string_literal: true

require_relative "test_helper"
require "pp"

class TestCore < Minitest::Test
  def setup
    @sk = XWingHPKE::SecretKey.generate
    @pk = @sk.public_key
  end

  def test_secret_key_round_trips_and_hides_itself
    assert_equal @sk.id, XWingHPKE::SecretKey.from_text(@sk.to_text).id
    assert_equal @sk.id, XWingHPKE::SecretKey.from_bytes(@sk.to_bytes).id
    assert_equal Encoding::BINARY, @sk.to_bytes.encoding
    assert_match(/\A[0-9a-f]{32}\z/, @sk.id)
    assert_equal "#<XWingHPKE::SecretKey id=#{@sk.id}>", @sk.inspect
    assert_equal @sk.inspect, @sk.to_s
    refute_includes @sk.inspect, @sk.to_text
    assert_empty @sk.instance_variables
    assert_raises(TypeError) { Marshal.dump(@sk) }
  end

  def test_gem_name_require_loads_the_same_module
    # Bundler.require loads a gem by its name, "xwing-hpke", so that file must exist and load XWingHPKE.
    require "xwing-hpke"
    assert_kind_of Module, XWingHPKE
    assert_includes $LOADED_FEATURES, File.expand_path("../lib/xwing-hpke.rb", __dir__)
  end

  def test_public_key_round_trips
    assert_equal @pk.id, XWingHPKE::PublicKey.from_text(@pk.to_text).id
    assert_equal @pk.to_bytes, XWingHPKE::PublicKey.from_bytes(@pk.to_bytes).to_bytes
    assert_equal @sk.id, @pk.id
    assert_equal "#<XWingHPKE::PublicKey id=#{@pk.id}>", @pk.to_s
  end

  def test_seal_and_open
    msg = @pk.seal("secret", ["users", 7], "ctx")
    assert_equal Encoding::BINARY, msg.encoding
    assert_equal "secret", @sk.open(msg, ["users", 7], "ctx")
    assert_raises(XWingHPKE::DecryptionError) { @sk.open(msg, ["users", 8], "ctx") }
    assert_equal "", @sk.open(@pk.seal(""))
  end

  def test_data_key
    dk = XWingHPKE::DataKey.generate
    wrapped = dk.wrap(@pk)
    wrapped_text = dk.wrap_text(@pk)
    assert_equal dk.id, XWingHPKE::DataKey.unwrap(wrapped, @sk).id
    assert_equal dk.id, XWingHPKE::DataKey.unwrap(wrapped_text, @sk).id
    assert_equal "#<XWingHPKE::DataKey id=#{dk.id}>", dk.to_s
    msg = dk.encrypt("field", "aad", "ctx")
    assert_equal "field", dk.decrypt(msg, "aad", "ctx")
    assert_raises(XWingHPKE::DecryptionError) { dk.decrypt(msg, "other", "ctx") }
  end

  def test_keyring_construction_from_objects_and_tokens
    other = XWingHPKE::SecretKey.generate
    dk = XWingHPKE::DataKey.generate
    dk2 = XWingHPKE::DataKey.generate
    ring = XWingHPKE::Keyring.new([@sk, other.public_key, dk, "#{XWingHPKE::SecretKey.generate.to_text}, #{dk2.wrap_text(@pk)}"])
    assert_equal 3, ring.public_keys.size
    assert_equal dk2.id, XWingHPKE.inspect(ring.encrypt("x")).key_id, "wrapped tokens come first, the data key objects last"
    assert_equal @pk.id, ring.primary_public_key.id
    assert_equal "#<XWingHPKE::Keyring public_keys=#{ring.public_keys.map(&:id).inspect}>", ring.inspect
    assert_equal ring.inspect, ring.to_s
  end

  def test_keyring_text_tokens_accept_public_keys
    other = XWingHPKE::SecretKey.generate.public_key
    ring = XWingHPKE::Keyring.new("#{@sk.to_text},\n#{other.to_text}")
    assert_equal [@sk.id, other.id], ring.public_keys.map(&:id)
    assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::Keyring.new("\xFF".b) }
  end

  def test_keyring_token_text_orders_wrapped_last
    dk = XWingHPKE::DataKey.generate
    ring = XWingHPKE::Keyring.new("#{dk.wrap_text(@pk)} #{@sk.to_text}")
    assert_equal dk.id, XWingHPKE.inspect(ring.encrypt("x")).key_id
  end

  def test_keyring_from_text_and_env
    ring = XWingHPKE::Keyring.from_text("#{@sk.to_text},#{XWingHPKE::SecretKey.generate.public_key.to_text}")
    assert_equal 2, ring.public_keys.size
    ENV["PQE_TEST_KEYS"] = @sk.to_text
    assert_equal @sk.id, XWingHPKE::Keyring.from_env("PQE_TEST_KEYS").primary_public_key.id
    ENV["XWING_HPKE_KEYS"] = @sk.to_text
    assert_equal @sk.id, XWingHPKE::Keyring.from_env.primary_public_key.id
    ENV.delete("PQE_TEST_KEYS")
    ENV.delete("XWING_HPKE_KEYS")
    err = assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::Keyring.from_env("PQE_TEST_KEYS") }
    assert_equal "invalid_argument", err.code
  end

  def test_keyring_add_methods
    ring = XWingHPKE::Keyring.empty
    assert_nil ring.primary_public_key
    assert_empty ring.public_keys
    assert_same ring, ring.add(@sk)
    dk = XWingHPKE::DataKey.generate
    assert_same ring, ring.add_wrapped_data_key(dk.wrap(@pk))
    other = XWingHPKE::DataKey.generate
    ring.add_wrapped_data_key(other.wrap_text(@pk))
    assert_equal dk.id, XWingHPKE.inspect(ring.encrypt("x")).key_id
    assert_same ring, ring.add_text("")
    assert_raises(TypeError) { ring.add(42) }
    assert_raises(XWingHPKE::InvalidArgumentError) { ring.add(@sk) }
    assert_raises(XWingHPKE::InvalidArgumentError) { ring.add(dk) }
  end

  def test_keyring_encrypt_variants
    ring = XWingHPKE::Keyring.new([@sk])
    assert_equal "PQEM", ring.encrypt("a")[0, 4]
    assert_equal "pqe1m:", ring.encrypt_text("a")[0, 6]
    assert_equal "a", ring.decrypt(ring.encrypt("a"))
    assert_equal "a", ring.decrypt_text(ring.encrypt_text("a"))
    assert_equal "a", ring.open(ring.seal("a"))
    ring.add_data_key(XWingHPKE::DataKey.generate)
    assert_equal "pqe1f:", ring.encrypt_text("a")[0, 6]
    assert_equal "PQEF", ring.encrypt("a")[0, 4]
    assert_raises(XWingHPKE::InvalidFormatError) { ring.open(ring.encrypt("a")) }
    assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::Keyring.empty.encrypt("a") }
    assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::Keyring.empty.seal("a") }
  end

  def test_keyring_json
    ring = XWingHPKE::Keyring.new([@sk])
    value = { "a" => [1, 2.5, nil, true], "b" => "é" }
    text = ring.encrypt_json(value, %w[t c], "x")
    assert_equal value, ring.decrypt_json(text, %w[t c], "x")
    assert_equal "é", ring.decrypt_json(ring.encrypt_json("é"))
    assert_raises(XWingHPKE::DecryptionError) { ring.decrypt_json(text) }
  end

  def test_keyring_rotation
    old = XWingHPKE::Keyring.new([@sk])
    msg = old.encrypt("old row")
    fresh = XWingHPKE::SecretKey.generate
    rotated = XWingHPKE::Keyring.new([fresh, @sk])
    assert_equal "old row", rotated.decrypt(msg)
    assert_equal fresh.id, rotated.primary_public_key.id
    assert_raises(XWingHPKE::UnknownKeyError) { XWingHPKE::Keyring.new([fresh]).decrypt(msg) }
  end

  def test_encrypt_only_keyring_cannot_decrypt
    producer = XWingHPKE::Keyring.new([@pk])
    msg = producer.encrypt("x")
    assert_raises(XWingHPKE::UnknownKeyError) { producer.decrypt(msg) }
    assert_equal "x", XWingHPKE::Keyring.new([@sk]).decrypt(msg)
  end

  def test_keyring_is_safe_across_eight_threads
    ring = XWingHPKE::Keyring.new([@sk])
    results = Array.new(8) do |i|
      Thread.new do
        25.times.map do |j|
          aad = ["thread", i, j]
          ring.decrypt_text(ring.encrypt_text("v#{i}-#{j}", aad), aad)
        end
      end
    end.map(&:value)
    assert_equal(8.times.map { |i| 25.times.map { |j| "v#{i}-#{j}" } }, results)
  end

  def test_keyring_is_safe_while_other_threads_add_keys
    ring = XWingHPKE::Keyring.new([@sk])
    writers = Array.new(4) { Thread.new { 5.times { ring.add_public_key(XWingHPKE::SecretKey.generate.public_key) } } }
    readers = Array.new(4) { Thread.new { 20.times { ring.decrypt(ring.encrypt("x")) } } }
    (writers + readers).each(&:join)
    assert_equal 21, ring.public_keys.size
  end

  def test_aad_argument_forms
    ring = XWingHPKE::Keyring.new([@sk])
    parts = ["users", "email", 42, "\xFF".b]
    packed = XWingHPKE.encode_aad(parts)
    assert_equal Encoding::BINARY, packed.encoding
    assert_equal ring.decrypt(ring.encrypt("x", parts, parts), packed, packed), "x"
    assert_equal "x", ring.decrypt(ring.encrypt("x", "raw", "ctx"), "raw".b, "ctx")
    assert_equal "x", ring.decrypt(ring.encrypt("x", nil, nil), "", "")
    assert_equal "x", ring.decrypt(ring.encrypt("x", "café", "café"), "café".b, "caf\xC3\xA9".b)
    assert_raises(TypeError) { ring.encrypt("x", 5) }
    assert_raises(TypeError) { ring.encrypt("x", [nil]) }
    assert_raises(TypeError) { ring.encrypt("x", [1.5]) }
    assert_raises(TypeError) { ring.encrypt(5) }
    assert_raises(TypeError) { XWingHPKE.encode_aad("not an array") }
    assert_equal "", XWingHPKE.encode_aad([])
  end

  def test_inspect_describes_without_secrets
    ring = XWingHPKE::Keyring.new([@sk])
    info = XWingHPKE.inspect(ring.encrypt("hello"))
    assert_equal "M", info.kind
    assert_equal [1, 1], [info.version, info.suite]
    assert_equal @sk.id, info.key_id
    assert_operator info.len, :>, 1000
    assert_equal "M", XWingHPKE.inspect(ring.encrypt_text("hello")).kind
    assert_equal "S", XWingHPKE.inspect(@sk.to_text).kind
    assert_nil XWingHPKE.inspect(@sk.to_text).key_id
    assert_equal "P", XWingHPKE.inspect(@pk.to_bytes).kind
    assert_raises(XWingHPKE::InvalidFormatError) { XWingHPKE.inspect("nope") }
  end

  def test_constants_come_from_the_core
    assert_equal "application/vnd.xwing-hpke", XWingHPKE::MEDIA_TYPE
    assert_equal "PQE-Request", XWingHPKE::REQUEST_HEADER
    assert_equal 300, XWingHPKE::DEFAULT_WINDOW_SECS
    assert_equal 16 * 1024 * 1024, XWingHPKE::DEFAULT_MAX_BODY_BYTES
    assert_equal 100_000, XWingHPKE::DEFAULT_REPLAY_CAPACITY
    assert_match(/\A\d+\.\d+\.\d+\z/, XWingHPKE::VERSION)
  end

  # ------------------------------------------------ Amendment A: the core's helpers

  def test_http_status_comes_from_the_core
    expected = { "replay_store_full" => 503, "rng_failure" => 500 }
    XWingHPKE::ERROR_CLASSES.each_key do |code|
      assert_equal expected.fetch(code, 400), XWingHPKE.build_error(code, "x").http_status, code
    end
    assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::XWingHPKEError.new("no code").http_status }
    assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::XWingHPKEError.new("odd", code: "nonsense").http_status }
  end

  def test_replay_ttl_comes_from_the_core
    assert_equal([1, 11, 601], [0, 5, 300].map { |w| XWingHPKE.native_replay_ttl_secs(w) })
    assert_equal((2**64) - 1, XWingHPKE.native_replay_ttl_secs((2**64) - 1))
  end

  def test_constants_and_lists_come_from_the_core
    assert_equal "invalid encrypted request", XWingHPKE::REJECTION_BODY
    assert_equal "/.well-known/xwing-hpke-keys", XWingHPKE::WELL_KNOWN_PATH
    assert_includes XWingHPKE::STRIPPED_RESPONSE_HEADERS, "etag"
    assert_includes XWingHPKE::STRIPPED_REQUEST_HEADERS, "x-http-method-override"
    assert_includes XWingHPKE::STRIPPED_REQUEST_HEADERS, "accept-encoding"
    assert_includes XWingHPKE::SENDFILE_HEADERS, "x-accel-redirect"
    [XWingHPKE::STRIPPED_RESPONSE_HEADERS, XWingHPKE::STRIPPED_REQUEST_HEADERS, XWingHPKE::SENDFILE_HEADERS].each do |list|
      assert list.frozen?
      assert(list.all?(&:frozen?))
      assert_equal list.map(&:downcase), list
    end
  end

  def test_inspect_keeps_module_inspect_without_an_argument
    assert_equal "XWingHPKE", XWingHPKE.inspect
    assert_equal "[XWingHPKE]", [XWingHPKE].inspect
    assert_equal "XWingHPKE", XWingHPKE.to_s
    assert_equal "M", XWingHPKE.inspect(XWingHPKE::Keyring.new([@sk]).seal("x")).kind
    assert_equal "XWingHPKE", PP.pp(XWingHPKE, +"").chomp
  end

  def test_keyring_open_is_the_cores
    ring = XWingHPKE::Keyring.new([@sk])
    err = assert_raises(XWingHPKE::InvalidFormatError) { ring.open("junk") }
    assert_equal "invalid_format", err.code
    ring.add_data_key(XWingHPKE::DataKey.generate)
    assert_raises(XWingHPKE::InvalidFormatError) { ring.open(ring.encrypt("a")) } # kind F
    other = XWingHPKE::Keyring.new([XWingHPKE::SecretKey.generate])
    assert_raises(XWingHPKE::UnknownKeyError) { other.open(ring.seal("a")) }
    both = XWingHPKE::Keyring.new([XWingHPKE::SecretKey.generate, @sk])
    assert_equal "a", both.open(ring.seal("a"))
  end

  def test_add_text_is_atomic_and_uses_the_cores_grammar
    ring = XWingHPKE::Keyring.new([@sk])
    other = XWingHPKE::SecretKey.generate
    assert_same ring, ring.add_text("#{other.to_text} #{XWingHPKE::SecretKey.generate.public_key.to_text}")
    assert_equal 3, ring.public_keys.size
    before = ring.public_keys.map(&:id)
    assert_raises(XWingHPKE::InvalidFormatError) { ring.add_text("#{XWingHPKE::SecretKey.generate.to_text} pqe1sk:broken") }
    assert_raises(XWingHPKE::InvalidArgumentError) { ring.add_text("#{XWingHPKE::SecretKey.generate.to_text} #{@sk.to_text}") }
    assert_equal before, ring.public_keys.map(&:id), "a failed add_text must leave the ring unchanged"
  end

  # lib.rs add_wrapped: malformed, unknown-key and undecryptable wrapped tokens.
  def test_wrapped_key_tokens_report_the_right_errors
    dk = XWingHPKE::DataKey.generate
    ring = XWingHPKE::Keyring.new([@sk])
    token = dk.wrap_text(@pk)
    assert_raises(XWingHPKE::InvalidFormatError) { ring.add_wrapped_data_key("pqe1wk:!!!") }
    assert_raises(XWingHPKE::InvalidFormatError) { ring.add_wrapped_data_key("\xFF\xFE".b) }
    assert_raises(XWingHPKE::InvalidFormatError) { ring.add_text("pqe1wk:!!!") }
    stranger = XWingHPKE::Keyring.new([XWingHPKE::SecretKey.generate])
    assert_raises(XWingHPKE::UnknownKeyError) { stranger.add_wrapped_data_key(token) }
    assert_raises(XWingHPKE::UnknownKeyError) { stranger.add_text(token) }
    assert_raises(XWingHPKE::UnknownKeyError) { stranger.add_wrapped_data_key(dk.wrap(@pk)) }
    tampered = token.dup
    tampered[40] = tampered[40] == "A" ? "B" : "A"
    assert_raises(XWingHPKE::XWingHPKEError) { ring.add_wrapped_data_key(tampered) }
    assert_raises(XWingHPKE::XWingHPKEError) { XWingHPKE::DataKey.unwrap(tampered, @sk) }
    assert_empty(XWingHPKE::Keyring.new([@sk.public_key]).public_keys.reject { |k| k.id == @sk.id })
    ring.add_wrapped_data_key(token)
    assert_equal dk.id, XWingHPKE.inspect(ring.encrypt("x")).key_id
    assert_raises(XWingHPKE::InvalidFormatError) { XWingHPKE::DataKey.unwrap("\xFF".b, @sk) }
    assert_raises(XWingHPKE::InvalidFormatError) { XWingHPKE::DataKey.unwrap("pqe1wk:???", @sk) }
  end

  # ------------------------------------------------ encodings (Contract 02, "Encodings (Ruby)")

  def test_strings_are_taken_as_raw_bytes_whatever_their_encoding
    ring = XWingHPKE::Keyring.new([@sk])
    {
      "Shift_JIS" => "\x82\xA0\x82\xA2".b, "ISO-8859-1" => "caf\xE9".b, "EUC-JP" => "\xA4\xA2\xA4\xA4".b,
      "UTF-16LE" => "h\x00i\x00".b, "US-ASCII" => "\x83\xFF\x00".b
    }.each do |encoding, bytes|
      tagged = bytes.dup.force_encoding(encoding)
      assert_equal bytes, ring.decrypt(ring.encrypt(tagged, tagged, tagged), bytes, bytes), encoding
      assert_equal bytes, @sk.open(@pk.seal(tagged, tagged, tagged), bytes, bytes), encoding
      assert_equal bytes, ring.open(ring.seal(tagged)), encoding
      assert_equal bytes, ring.decrypt_text(ring.encrypt_text(tagged)), encoding
    end
  end

  def test_invalid_tagged_strings_never_put_input_bytes_in_errors
    seed = @sk.to_bytes
    ascii = seed.dup.force_encoding("US-ASCII")
    key = XWingHPKE::SecretKey.from_bytes(ascii)
    assert_equal @sk.id, key.id
    secret_text = @sk.to_text
    [secret_text.encode("UTF-16LE").b, secret_text.b.reverse, "\x83broken".dup.force_encoding("US-ASCII"),
     "pqe1sk:\x83\xFF".dup.force_encoding("EUC-JP")].each do |bad|
      err = assert_raises(XWingHPKE::XWingHPKEError) { XWingHPKE::SecretKey.from_text(bad) }
      refute_includes err.message.b, "\x83".b
      refute_includes err.message, secret_text
    end
    err = assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::PublicKey.from_text("\xA4\xA2".dup.force_encoding("EUC-JP")) }
    assert_equal "invalid_argument", err.code
    refute_includes err.message.b, "\xA4".b
  end

  def test_non_strings_are_type_errors
    [nil, 5, :sym, 1.5].each do |bad|
      assert_raises(TypeError) { XWingHPKE::SecretKey.from_text(bad) }
      assert_raises(TypeError) { XWingHPKE::Keyring.from_text(bad) }
      assert_raises(TypeError) { XWingHPKE::Keyring.empty.add_text(bad) }
      assert_raises(TypeError) { XWingHPKE::DataKey.unwrap(bad, @sk) }
      assert_raises(TypeError) { XWingHPKE.bodyless?(bad) }
    end
  end

  # ------------------------------------------------ round 2

  def test_seal_text_and_open_text_are_the_armored_m_object
    text = @pk.seal_text("secret", "aad", "ctx")
    assert_match(/\Apqe1m:/, text)
    assert_equal "secret", @sk.open_text(text, "aad", "ctx")
    assert_equal "secret", XWingHPKE::Keyring.new([@sk]).decrypt_text(text, "aad", "ctx")
    assert_equal "secret", @sk.open(XWingHPKE::Keyring.new([@sk]).seal("secret", "aad", "ctx"), "aad", "ctx")
    assert_raises(XWingHPKE::DecryptionError) { @sk.open_text(text, "other", "ctx") }
    assert_raises(XWingHPKE::InvalidArgumentError) { @sk.open_text("\xFF".b, "a", "c") }
    assert_raises(TypeError) { @pk.seal_text(5) }
    assert_equal "\xFF\x00".b, @sk.open_text(@pk.seal_text("\xFF\x00".b))
  end

  def test_stripped_request_header_names_are_decided_by_the_core
    check = XWingHPKE.method(:native_is_stripped_request_header)
    %w[If-None-Match IF_MODIFIED_SINCE x_http_method_override Accept-Encoding pqe_request].each { |name| assert check.call(name), name }
    %w[X-Keep Accept Content-Type If-None-Matchx].each { |name| refute check.call(name), name }
    refute check.call("\xFF".b), "a name that is not UTF-8 is not a stripped header"
  end

  # Contract 02 "Keyring constructor order".
  def test_keyring_constructor_joins_in_argument_order_with_wrapped_tokens_last
    wk = XWingHPKE::DataKey.generate.wrap_text(@pk)
    assert XWingHPKE::Keyring.new([wk, @sk]), "a wrapped token listed before its secret key still loads"
    assert XWingHPKE::Keyring.new([wk, @sk.to_text])
    other = XWingHPKE::SecretKey.generate
    assert_equal other.public_key.id, XWingHPKE::Keyring.new([other.public_key, @sk]).primary_public_key.id
    assert_equal @pk.id, XWingHPKE::Keyring.new([@sk, other.public_key]).primary_public_key.id
    assert_equal other.public_key.id, XWingHPKE::Keyring.new(["#{other.to_text} #{@sk.to_text}"]).primary_public_key.id
    dk = XWingHPKE::DataKey.generate
    ring = XWingHPKE::Keyring.new([dk, @sk])
    assert_equal dk.id, XWingHPKE.inspect(ring.encrypt("x")).key_id, "a DataKey listed first is still added last, and encrypts"
    assert_equal "x", ring.decrypt(ring.encrypt("x"))
    assert_equal [], XWingHPKE::Keyring.new.public_keys
    assert_equal [], XWingHPKE::Keyring.new([]).public_keys
  end

  def test_keyring_constructor_is_atomic_and_type_checked
    err = assert_raises(TypeError) { XWingHPKE::Keyring.new([@sk, 5]) }
    assert_equal "a Keyring takes only Strings and key objects", err.message
    assert_raises(TypeError) { XWingHPKE::Keyring.new([@sk, nil]) }
    assert_raises(XWingHPKE::InvalidFormatError) { XWingHPKE::Keyring.new([@sk, "pqe1sk:garbage"]) }
    assert_raises(XWingHPKE::InvalidArgumentError) { XWingHPKE::Keyring.new(["\xFF".b]) }
    assert_raises(XWingHPKE::UnknownKeyError) { XWingHPKE::Keyring.new([XWingHPKE::DataKey.generate.wrap_text(XWingHPKE::SecretKey.generate.public_key)]) }
  end

  def test_add_takes_every_kind_of_item
    ring = XWingHPKE::Keyring.empty
    other = XWingHPKE::SecretKey.generate
    dk = XWingHPKE::DataKey.generate
    assert_same ring, ring.add(@sk)
    ring.add(other.public_key).add(dk).add(XWingHPKE::SecretKey.generate.to_text)
    assert_equal 3, ring.public_keys.size
    assert_equal @pk.id, ring.primary_public_key.id
    assert_equal dk.id, XWingHPKE.inspect(ring.encrypt("x")).key_id
    err = assert_raises(TypeError) { ring.add(5) }
    assert_equal "cannot add Integer to a Keyring", err.message
  end

  # R3-2: text that is not valid UTF-8 is `invalid_argument` wherever key, keyring or armor text is
  # required, with no input byte in the error.
  def test_invalid_utf8_key_keyring_and_armor_text_is_invalid_argument
    bad = "SECRET\xFF\xFEMARK".dup.force_encoding("UTF-8")
    ring = XWingHPKE::Keyring.new([@sk])
    calls = {
      "Keyring.new([bad])" => -> { XWingHPKE::Keyring.new([bad]) },
      "Keyring.new(bad)" => -> { XWingHPKE::Keyring.new(bad) },
      "Keyring.from_text" => -> { XWingHPKE::Keyring.from_text(bad) },
      "Keyring#add_text" => -> { XWingHPKE::Keyring.new([@sk]).add_text(bad) },
      "Keyring#add" => -> { XWingHPKE::Keyring.new([@sk]).add(bad) },
      "SecretKey.from_text" => -> { XWingHPKE::SecretKey.from_text("pqe1sk:#{bad}") },
      "PublicKey.from_text" => -> { XWingHPKE::PublicKey.from_text(bad) },
      "decrypt_text" => -> { ring.decrypt_text("pqe1m:#{bad}") },
      "SecretKey#open_text" => -> { @sk.open_text("pqe1m:#{bad}") },
      "Keyring.from_env name" => -> { XWingHPKE::Keyring.from_env(bad) }
    }
    calls.each do |name, call|
      err = assert_raises(XWingHPKE::InvalidArgumentError, name, &call)
      assert_equal "invalid_argument", err.code, name
      assert_equal "invalid_argument: text is not valid UTF-8", err.message, name
      refute_includes err.full_message(highlight: false).b, "SECRET".b, name
    end
  end

  # R3-3: the constructor takes only real Strings and key objects, so no `to_str` runs.
  class ToStr
    attr_reader :calls

    def initialize(text)
      @text = text
      @calls = 0
    end

    def to_str
      @calls += 1
      GC.start
      @text
    end
  end

  def test_keyring_constructor_never_runs_app_code
    item = ToStr.new(@sk.to_text)
    assert_raises(TypeError) { XWingHPKE::Keyring.new([item]) }
    assert_raises(TypeError) { XWingHPKE::Keyring.new([@sk, item]) }
    assert_equal 0, item.calls, "to_str must not be called"
    assert_raises(TypeError) { XWingHPKE::Keyring.new([:symbol]) }
    assert_raises(TypeError) { XWingHPKE::Keyring.new([[@sk]]) }
  end

  def test_keyring_constructor_survives_gc_stress_and_compaction
    keys = Array.new(6) { XWingHPKE::SecretKey.generate }
    items = keys.flat_map { |k| [k, XWingHPKE::SecretKey.generate.public_key.to_text, "#{XWingHPKE::SecretKey.generate.to_text} "] }
    expected = nil
    GC.stress = true
    begin
      3.times { expected = XWingHPKE::Keyring.new(items).public_keys.map(&:id) }
    ensure
      GC.stress = false
    end
    assert_equal XWingHPKE::Keyring.new(items).public_keys.map(&:id), expected
    GC.compact if GC.respond_to?(:compact)
    GC.verify_compaction_references(expand_heap: true, toward: :empty) if GC.respond_to?(:verify_compaction_references)
    assert_equal expected, XWingHPKE::Keyring.new(items).public_keys.map(&:id)
  end

  def test_keyring_constructor_reads_the_array_live
    valid = Array.new(3) { XWingHPKE::SecretKey.generate }
    ids = valid.map(&:id)
    shared = valid.dup
    stop = false
    mutator = Thread.new do
      until stop
        shared.clear
        shared.push(*valid)
        shared.pop
        Thread.pass
      end
    end
    200.times { assert_empty XWingHPKE::Keyring.new(shared).public_keys.map(&:id) - ids }
  ensure
    stop = true
    mutator&.join
  end
end
