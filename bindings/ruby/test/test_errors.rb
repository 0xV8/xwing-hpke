# frozen_string_literal: true

require_relative "test_helper"

# Contract 02 acceptance check 3: one test per error code, checking class and `.code`.
class TestErrors < Minitest::Test
  def assert_error(klass, code, &)
    err = assert_raises(XWingHPKE::XWingHPKEError, &)
    assert_instance_of klass, err
    assert_equal code, err.code
    assert err.message.start_with?(code), err.message
    err
  end

  def vector(name)
    TestSupport::VECTORS["vectors"].find { |v| v["name"] == name }
  end

  def test_invalid_format
    assert_error(XWingHPKE::InvalidFormatError, "invalid_format") { XWingHPKE::Keyring.new([]).decrypt("garbage") }
  end

  def test_unsupported_version
    v = vector("m_version_0x02")
    assert_error(XWingHPKE::InvalidFormatError, "unsupported_version") { vector_ring.decrypt(TestSupport.hex(v["input_hex"]), TestSupport.hex(v["aad"]), v["context"]) }
  end

  def test_unsupported_suite
    v = vector("m_suite_0x09")
    assert_error(XWingHPKE::InvalidFormatError, "unsupported_suite") { vector_ring.decrypt(TestSupport.hex(v["input_hex"]), TestSupport.hex(v["aad"]), v["context"]) }
  end

  def test_invalid_key
    bad = TestSupport::VECTORS["vectors"].find { |v| v["op"] == "load_keyring" && v["expect"] == "invalid_key" }
    assert_error(XWingHPKE::InvalidKeyError, "invalid_key") { XWingHPKE::Keyring.from_text(bad["keyring_text"]) }
  end

  def test_unknown_key
    msg = XWingHPKE::SecretKey.generate.public_key.seal("x")
    assert_error(XWingHPKE::UnknownKeyError, "unknown_key") { new_ring.decrypt(msg) }
  end

  def test_decryption_failed
    ring = new_ring
    assert_error(XWingHPKE::DecryptionError, "decryption_failed") { ring.decrypt(ring.encrypt("x"), "wrong aad") }
  end

  def test_request_expired
    ring = new_ring
    sealed = XWingHPKE::HTTP.seal_request(ring.primary_public_key, "POST", "/x", "b", now: 1_000)
    assert_error(XWingHPKE::ReplayError, "request_expired") do
      XWingHPKE::HTTP.open_request(ring, "POST", "/x", sealed.body, now: 2_000)
    end
  end

  def test_replay_detected
    ring = new_ring
    sealed = XWingHPKE::HTTP.seal_request(ring.primary_public_key, "POST", "/x", "b")
    XWingHPKE::HTTP.open_request(ring, "POST", "/x", sealed.body)
    assert_error(XWingHPKE::ReplayError, "replay_detected") { XWingHPKE::HTTP.open_request(ring, "POST", "/x", sealed.body) }
  end

  def test_replay_store_full
    ring = new_ring
    store = XWingHPKE::MemoryReplayStore.new(1)
    2.times.map { XWingHPKE::HTTP.seal_request(ring.primary_public_key, "POST", "/x", "b") }.each_with_index do |s, i|
      call = -> { XWingHPKE::HTTP.open_request(ring, "POST", "/x", s.body, replay_store: store) }
      i.zero? ? call.call : assert_error(XWingHPKE::ReplayError, "replay_store_full", &call)
    end
  end

  def test_invalid_argument
    sk = XWingHPKE::SecretKey.generate
    assert_error(XWingHPKE::InvalidArgumentError, "invalid_argument") { XWingHPKE::Keyring.new([sk, sk]) }
  end

  def test_rng_failure_maps_to_randomness_error
    # The OS RNG cannot be made to fail from a test; the mapping is exercised directly.
    err = XWingHPKE.build_error("rng_failure", "rng_failure: operating system random number generator failed")
    assert_instance_of XWingHPKE::RandomnessError, err
    assert_equal "rng_failure", err.code
    assert_kind_of XWingHPKE::XWingHPKEError, err
  end

  def test_every_contract_code_has_a_class
    codes = %w[invalid_format unsupported_version unsupported_suite invalid_key unknown_key decryption_failed
               request_expired replay_detected replay_store_full invalid_argument rng_failure]
    assert_equal codes.sort, XWingHPKE::ERROR_CLASSES.keys.sort
    assert_same XWingHPKE::XWingHPKEError, XWingHPKE::Error
    assert_nil XWingHPKE::XWingHPKEError.new.code
  end
end
