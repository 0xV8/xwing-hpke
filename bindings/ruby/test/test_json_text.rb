# frozen_string_literal: true

require_relative "test_helper"

# R3-1: every JSON path raises this gem's own error with a fixed message and no cause, and no
# plaintext (not even a byte of it) reaches any form of the error.
class TestJSONText < Minitest::Test
  MARK = "SECRETMARK"

  def setup
    @ring = XWingHPKE::Keyring.new([XWingHPKE::SecretKey.generate])
  end

  # Every form an error report can take.
  def assert_clean(error, name)
    forms = [error.message, error.inspect, error.full_message(highlight: false), error.detailed_message, Marshal.dump(error)]
    forms.each { |form| refute_includes form.b, MARK.b, "#{name}: #{form.inspect[0, 60]}" }
    assert_nil error.cause, name
    refute_respond_to error, :invalid_object
  end

  def assert_refused(klass, code, name, &)
    error = assert_raises(klass, name, &)
    assert_equal code, error.code, name
    assert_clean(error, name)
    error
  end

  def bad_utf8
    "#{MARK}\xFF".force_encoding("UTF-8")
  end

  def test_unwritable_values_are_invalid_argument
    cyclic = []
    cyclic << cyclic
    deep = (0..(XWingHPKE::JSONText::MAX_DEPTH + 1)).reduce("leaf") { |inner, _| [inner] }
    values = {
      "string" => bad_utf8,
      "array" => [1, [bad_utf8]],
      "hash value" => { "k" => bad_utf8 },
      "hash key" => { bad_utf8 => 1 },
      "binary with high bytes" => { "k" => "#{MARK}\xFF".b },
      "euc-jp invalid" => { "k" => "#{MARK}\xA4".force_encoding("EUC-JP") },
      "nan" => { "k" => Float::NAN, "m" => MARK },
      "to_s not UTF-8" => { "k" => Class.new { define_method(:to_s) { "#{MARK}\xFF".force_encoding("UTF-8") } }.new },
      "cyclic" => cyclic,
      "too deep" => deep
    }
    values.each do |name, value|
      assert_refused(XWingHPKE::InvalidArgumentError, "invalid_argument", "encrypt_json #{name}") { @ring.encrypt_json(value) }
    end
  end

  def test_writable_values_round_trip
    value = { "a" => [1, 2.5, nil, true, "é"], :sym => "x", "v" => :symbol_value, "b" => "ascii".b, "n" => { "deep" => [{}] } }
    expected = { "a" => [1, 2.5, nil, true, "é"], "sym" => "x", "v" => "symbol_value", "b" => "ascii", "n" => { "deep" => [{}] } }
    assert_equal expected, @ring.decrypt_json(@ring.encrypt_json(value))
    assert_equal 5, @ring.decrypt_json(@ring.encrypt_json(5))
    assert_equal "ünï".encode("ISO-8859-1").encode("UTF-8"), @ring.decrypt_json(@ring.encrypt_json("ünï".encode("ISO-8859-1")))
  end

  def test_unreadable_plaintext_is_invalid_format
    texts = {
      "not json" => "#{MARK} SSN 123-45-6789",
      "truncated" => "{\"k\": \"#{MARK}",
      "not UTF-8" => "\"#{MARK}\xFF\"".b,
      "not UTF-8 inside an object" => "{\"k\": \"#{MARK}\xFF\"}".b,
      "too deep" => ("[" * 200) + MARK + ("]" * 200),
      "lone surrogate" => "\"#{MARK}\\ud800\""
    }
    texts.each do |name, plain|
      cipher = @ring.encrypt_text(plain)
      begin
        value = @ring.decrypt_json(cipher)
      rescue XWingHPKE::XWingHPKEError => e
        assert_equal "invalid_format", e.code, name
        assert_instance_of XWingHPKE::InvalidFormatError, e, name
        assert_clean(e, name)
      else
        assert_predicate value.to_s, :valid_encoding?, "#{name}: decrypt_json never returns an invalid String"
        assert_equal "lone surrogate", name
      end
    end
  end

  def test_decrypt_json_never_returns_an_invalid_string
    assert_raises(XWingHPKE::InvalidFormatError) { @ring.decrypt_json(@ring.encrypt_text("\"\xFF\"".b)) }
    assert_equal({ "k" => "v" }, @ring.decrypt_json(@ring.encrypt_text('{"k":"v"}')))
  end

  def test_the_helpers_do_not_mask_other_errors
    assert_raises(TypeError) { @ring.decrypt_json(5) }
    assert_raises(XWingHPKE::UnknownKeyError) { @ring.decrypt_json(XWingHPKE::Keyring.new([XWingHPKE::SecretKey.generate]).encrypt_text("1")) }
  end

  # An older JSON library can return a String that is not valid UTF-8 for an escaped lone
  # surrogate; the helper refuses it instead of returning it.
  def test_a_parser_result_that_is_not_valid_text_is_refused
    original = JSON.method(:parse)
    JSON.define_singleton_method(:parse) { |*| { "k" => ["#{MARK}\xFF".force_encoding("UTF-8")] } }
    assert_refused(XWingHPKE::InvalidFormatError, "invalid_format", "parser result") { @ring.decrypt_json(@ring.encrypt_text("{}")) }
  ensure
    JSON.define_singleton_method(:parse, original)
  end

  # The value is walked before the JSON library sees it, so a library that does not check UTF-8
  # (an older one) is never handed a bad String; and the plaintext is checked before it is parsed.
  def test_the_library_never_sees_invalid_text
    calls = []
    seen = []
    generate = JSON.method(:generate)
    parse = JSON.method(:parse)
    JSON.define_singleton_method(:generate) { |*args, **opts| (calls << :generate) && generate.call(*args, **opts) }
    JSON.define_singleton_method(:parse) { |*args, **opts| (calls << :parse) && (seen << opts) && parse.call(*args, **opts) }
    [bad_utf8, [bad_utf8], { "k" => bad_utf8 }, { bad_utf8 => 1 }, "#{MARK}\xFF".b, nested(513), { "k" => nested(512) }].each do |value|
      assert_raises(XWingHPKE::InvalidArgumentError) { @ring.encrypt_json(value) }
    end
    assert_empty calls, "JSON.generate was reached"
    assert_raises(XWingHPKE::InvalidFormatError) { @ring.decrypt_json(@ring.encrypt_text("\"#{MARK}\xFF\"".b)) }
    assert_empty calls, "JSON.parse was reached"
    assert_equal [1], @ring.decrypt_json(@ring.encrypt_json([1]))
    assert_equal %i[generate parse], calls
    assert_equal [{ max_nesting: 512, allow_duplicate_key: true }], seen, "the library is given the profile's limits"
  ensure
    JSON.define_singleton_method(:generate, generate)
    JSON.define_singleton_method(:parse, parse)
  end

  # Contract 02 "One JSON profile": depth 512 is the limit on both sides, duplicates are last-wins,
  # non-finite numbers are refused on read.
  def nested(depth)
    (1...depth).reduce(["leaf"]) { |inner, _| [inner] }
  end

  def test_depth_512_round_trips_and_513_is_refused
    assert_equal nested(512), @ring.decrypt_json(@ring.encrypt_json(nested(512)))
    assert_equal({ "k" => nested(511) }, @ring.decrypt_json(@ring.encrypt_json({ "k" => nested(511) })))
    assert_refused(XWingHPKE::InvalidArgumentError, "invalid_argument", "write 513") { @ring.encrypt_json(nested(513)) }
    assert_refused(XWingHPKE::InvalidArgumentError, "invalid_argument", "write 513 in an object") { @ring.encrypt_json({ "k" => nested(512) }) }
    too_deep = @ring.encrypt_text("#{'[' * 513}\"#{MARK}\"#{']' * 513}")
    assert_refused(XWingHPKE::InvalidFormatError, "invalid_format", "read 513") { @ring.decrypt_json(too_deep) }
    assert_equal nested(512), @ring.decrypt_json(@ring.encrypt_text("#{'[' * 512}\"leaf\"#{']' * 512}"))
  end

  def test_duplicate_member_names_are_accepted_and_the_last_wins
    assert_equal({ "k" => "last" }, @ring.decrypt_json(@ring.encrypt_text('{"k":"first","k":"last"}')))
    assert_equal({ "1" => "b" }, @ring.decrypt_json(@ring.encrypt_text('{"1":"a","1":"b"}')))
    assert_equal({ "o" => { "k" => 2 } }, @ring.decrypt_json(@ring.encrypt_text('{"o":{"k":1,"k":2}}')))
  end

  def test_non_finite_numbers_are_refused_on_read
    ["1e400", "[-1e400]", '{"k":1e999}', "NaN", "Infinity"].each do |plain|
      assert_refused(XWingHPKE::InvalidFormatError, "invalid_format", plain) { @ring.decrypt_json(@ring.encrypt_text(plain)) }
    end
    assert_equal 1.0e300, @ring.decrypt_json(@ring.encrypt_text("1e300"))
  end

  # Requests run in fibers (Falcon, Async, Rails with fiber isolation), whose stack is small: the
  # walk is iterative, and nothing here may report valid data as invalid.
  def in_fiber(&)
    Fiber.new(&).resume
  end

  def nested_hashes(depth)
    (1...depth).reduce({ "k" => "leaf" }) { |inner, _| { "k" => inner } }
  end

  def test_depth_512_works_in_a_fiber
    # Only the library calls run inside the fiber; deep values are compared outside it (Array#==
    # recurses on the C stack, which is not what is being tested).
    round_trips = in_fiber do
      [nested(512), nested_hashes(512)].map { |value| @ring.decrypt_json(@ring.encrypt_json(value)) }
    end
    assert_equal [nested(512), nested_hashes(512)], round_trips
    read = in_fiber { @ring.decrypt_json(@ring.encrypt_text(JSON.generate(nested_hashes(512), max_nesting: 512))) }
    assert_equal nested_hashes(512), read
    in_fiber do
      assert_refused(XWingHPKE::InvalidArgumentError, "invalid_argument", "write 513") { @ring.encrypt_json(nested(513)) }
      assert_refused(XWingHPKE::InvalidArgumentError, "invalid_argument", "write 513 objects") { @ring.encrypt_json(nested_hashes(513)) }
      deep_objects = @ring.encrypt_text("#{'{"k":' * 513}\"#{MARK}\"#{'}' * 513}")
      assert_refused(XWingHPKE::InvalidFormatError, "invalid_format", "read 513") { @ring.decrypt_json(deep_objects) }
    end
  end

  def test_cycles_are_refused_in_a_fiber
    array = []
    array << array << array
    hash = {}
    hash["k"] = [hash, hash]
    in_fiber do
      assert_refused(XWingHPKE::InvalidArgumentError, "invalid_argument", "array cycle") { @ring.encrypt_json(array) }
      assert_refused(XWingHPKE::InvalidArgumentError, "invalid_argument", "hash cycle") { @ring.encrypt_json(hash) }
    end
    shared = [1]
    assert_equal [[1], [1]], @ring.decrypt_json(@ring.encrypt_json([shared, shared])), "a shared (not cyclic) member is fine"
  end

  def test_a_hostile_deep_document_is_refused_in_a_fiber
    document = @ring.encrypt_text("[" * 2_000_000)
    in_fiber do
      assert_refused(XWingHPKE::InvalidFormatError, "invalid_format", "2,000,000 deep") { @ring.decrypt_json(document) }
    end
  end

  # The app's own `to_json` that recurses forever is the app's error, not ours.
  def test_an_app_to_json_that_recurses_surfaces_its_own_error
    looping = Class.new { define_method(:to_json) { |*args| to_json(*args) } }.new
    assert_raises(SystemStackError) { @ring.encrypt_json([looping]) }
    assert_raises(SystemStackError) { in_fiber { @ring.encrypt_json([looping]) } }
    cipher = @ring.encrypt_text("[1]")
    parse = JSON.method(:parse)
    JSON.define_singleton_method(:parse) { |*, **| raise SystemStackError }
    assert_raises(SystemStackError) { @ring.decrypt_json(cipher) }
  ensure
    JSON.define_singleton_method(:parse, parse) if parse
  end
end
