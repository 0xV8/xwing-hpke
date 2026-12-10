# frozen_string_literal: true

require_relative "test_helper"

# Contract 05 rule 3: every entry of test-vectors/v1.json.
class TestVectors < Minitest::Test
  V = TestSupport::VECTORS

  def expect_outcome(vector, &)
    if vector["expect"] == "ok"
      yield
    else
      err = assert_raises(XWingHPKE::XWingHPKEError, &)
      assert_equal vector["expect"], err.code, vector["name"]
      assert_equal XWingHPKE::ERROR_CLASSES.fetch(vector["expect"]), err.class, vector["name"]
    end
  end

  def aad_of(vector)
    return TestSupport.hex(vector["aad"]) if vector.key?("aad")

    vector["aad_parts"]
  end

  def run_decrypt(vector)
    ring = vector_ring
    input = vector["input_text"] || TestSupport.hex(vector["input_hex"])
    expect_outcome(vector) do
      plain = vector["input_text"] ? ring.decrypt_text(input, aad_of(vector), vector["context"]) : ring.decrypt(input, aad_of(vector), vector["context"])
      assert_equal Encoding::BINARY, plain.encoding
      assert_equal TestSupport.hex(vector["plaintext_hex"]), plain, vector["name"]
    end
  end

  def run_unwrap(vector)
    sk = XWingHPKE::SecretKey.from_text(vector["secret_key"])
    input = vector["input_text"] || TestSupport.hex(vector["input_hex"])
    expect_outcome(vector) do
      assert_equal vector["expect_key_id"], XWingHPKE::DataKey.unwrap(input, sk).id
    end
  end

  def run_open_request(vector)
    input = TestSupport.hex(vector["input_hex"])
    input = XWingHPKE::HTTP.encode_header(input) if XWingHPKE.bodyless?(vector["method"])
    expect_outcome(vector) do
      opened = XWingHPKE::HTTP.open_request(vector_ring, vector["method"], vector["target"], input,
                                            now: vector["now"], window: vector["window_secs"],
                                            replay_store: XWingHPKE::MemoryReplayStore.new)
      assert_equal vector["content_type"], opened.content_type
      assert_equal TestSupport.hex(vector["plaintext_hex"]), opened.body
    end
  end

  # Every entry through all three entry points: they share the core's grammar and ordering (A2),
  # so a keyring that loads one way loads every way and a bad one fails with the same code.
  def run_load_keyring(vector)
    text = vector["keyring_text"]
    expect_outcome(vector) { XWingHPKE::Keyring.from_text(text) }
    expect_outcome(vector) { XWingHPKE::Keyring.new(text) }
    expect_outcome(vector) { XWingHPKE::Keyring.empty.add_text(text) }
  end

  V["vectors"].each do |vector|
    define_method("test_vector_#{vector['name']}") do
      send("run_#{vector['op']}", vector)
    end
  end

  def test_vector_file_is_complete
    ops = V["vectors"].map { |v| v["op"] }.uniq.sort
    assert_equal %w[decrypt load_keyring open_request unwrap], ops
    assert_equal 45, V["vectors"].size
  end

  def test_unwrapped_data_key_decrypts_vector_ring_data_key
    ring = vector_ring
    assert_equal(V["keys"]["data_key_id"], ring.encrypt("x").then { |m| XWingHPKE.inspect(m).key_id })
  end
end
