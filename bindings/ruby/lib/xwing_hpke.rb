# frozen_string_literal: true

require "json"
require_relative "xwing_hpke/version"
require_relative "xwing_hpke/errors"
require_relative "xwing_hpke/args"
require_relative "xwing_hpke/json_text"
require_relative "xwing_hpke/xwing_hpke_ruby"

# Post-quantum hybrid encryption (X-Wing = X25519 + ML-KEM-768 inside HPKE, RFC 9180).
# Every byte format and all cryptography live in the native core; this file is the Ruby surface.
module XWingHPKE
  DEFAULT_KEYRING_ENV = "XWING_HPKE_KEYS"
  NO_INPUT = Object.new.freeze
  private_constant :NO_INPUT
  [STRIPPED_RESPONSE_HEADERS, STRIPPED_REQUEST_HEADERS, SENDFILE_HEADERS].each { |list| list.each(&:freeze).freeze }

  # Non-secret description of an object (see {XWingHPKE.inspect}).
  Inspection = Struct.new(:kind, :version, :suite, :key_id, :len, keyword_init: true)

  # `lp(p1) || lp(p2) || ...` (Contract 00 section 10). Parts are Strings or Integers.
  def self.encode_aad(parts)
    raise TypeError, "expected an Array, got #{parts.class}" unless parts.is_a?(Array)

    native_encode_aad(parts.map { |p| Args.part(p) })
  end

  # Describes raw bytes or a text armor without revealing secrets. Without an argument this is
  # still `Module#inspect` (the name), so IRB, debuggers and error reporters keep working.
  def self.inspect(input = NO_INPUT)
    return super() if NO_INPUT.equal?(input)

    kind, version, suite, key_id, length = native_inspect(Args.str(input))
    Inspection.new(kind: kind, version: version, suite: suite, key_id: key_id, len: length)
  end

  # Whether `method` is sent without a body (GET, HEAD, DELETE, OPTIONS).
  def self.bodyless?(method)
    native_is_bodyless(Args.str(method))
  end

  # X-Wing public key (encrypt only).
  class PublicKey
    class << self
      def from_text(text)
        native_from_text(Args.str(text))
      end

      def from_bytes(bytes)
        native_from_bytes(Args.str(bytes))
      end
    end

    def seal(plaintext, aad = nil, context = nil)
      native_seal(Args.str(plaintext), Args.aad(aad), Args.aad(context))
    end

    # Like {#seal}, as `pqe1m:` armor text.
    def seal_text(plaintext, aad = nil, context = nil)
      native_seal_text(Args.str(plaintext), Args.aad(aad), Args.aad(context))
    end

    def inspect
      "#<#{self.class.name} id=#{id}>"
    end
    alias to_s inspect
  end

  # X-Wing secret key. Never printed: inspection shows only the id.
  class SecretKey
    class << self
      def from_text(text)
        native_from_text(Args.str(text))
      end

      def from_bytes(bytes)
        native_from_bytes(Args.str(bytes))
      end
    end

    def open(message, aad = nil, context = nil)
      native_open(Args.str(message), Args.aad(aad), Args.aad(context))
    end

    # Opens the `pqe1m:` armor made by {PublicKey#seal_text}.
    def open_text(text, aad = nil, context = nil)
      native_open_text(Args.str(text), Args.aad(aad), Args.aad(context))
    end

    def inspect
      "#<#{self.class.name} id=#{id}>"
    end
    alias to_s inspect
  end

  # 256-bit symmetric data key for field encryption.
  class DataKey
    class << self
      # Unwraps a W object given as binary bytes or as `pqe1wk:` text (the core tells them apart).
      def unwrap(wrapped, secret_key)
        native_unwrap(Args.str(wrapped), secret_key)
      end
    end

    def encrypt(plaintext, aad = nil, context = nil)
      native_encrypt(Args.str(plaintext), Args.aad(aad), Args.aad(context))
    end

    def decrypt(message, aad = nil, context = nil)
      native_decrypt(Args.str(message), Args.aad(aad), Args.aad(context))
    end

    def inspect
      "#<#{self.class.name} id=#{id}>"
    end
    alias to_s inspect
  end

  # A set of keys. The first public key is the primary one; later keys only decrypt (rotation).
  # Safe to share across threads.
  class Keyring
    class << self
      # `Keyring.new([secret_key, "pqe1pk:...", data_key])`: keys and/or text tokens. Behaves like
      # {from_text} on the items' text in argument order (the first secret or public key is the
      # primary one, wrapped tokens last), then adds the data keys; atomic.
      def new(items = [])
        native_from_items(Array(items))
      end

      def from_text(text)
        native_from_text(Args.str(text))
      end

      def from_env(var = DEFAULT_KEYRING_ENV)
        native_from_env(Args.str(var))
      end
    end

    # Adds a key object or a String of tokens separated by commas or whitespace.
    def add(item)
      case item
      when SecretKey then add_secret_key(item)
      when PublicKey then add_public_key(item)
      when DataKey then add_data_key(item)
      when String then add_text(item)
      else raise TypeError, "cannot add #{item.class} to a Keyring"
      end
      self
    end

    # Adds `pqe1sk:`, `pqe1pk:` and `pqe1wk:` tokens separated by commas or whitespace. The core
    # parses them (wrapped data keys last) and the add is atomic: on an error nothing is added.
    def add_text(text)
      native_add_text(Args.str(text))
      self
    end

    # Unwraps a W object (bytes or `pqe1wk:` text) with a secret key already in the ring.
    def add_wrapped_data_key(wrapped)
      native_add_wrapped_data_key(Args.str(wrapped))
      self
    end

    # The well-known public-keys JSON served at {WELL_KNOWN_PATH}, exactly as the core writes it.
    def public_keys_document
      native_public_keys_document
    end

    def encrypt(plaintext, aad = nil, context = nil)
      native_encrypt(Args.str(plaintext), Args.aad(aad), Args.aad(context))
    end

    def seal(plaintext, aad = nil, context = nil)
      native_seal(Args.str(plaintext), Args.aad(aad), Args.aad(context))
    end

    def decrypt(message, aad = nil, context = nil)
      native_decrypt(Args.str(message), Args.aad(aad), Args.aad(context))
    end

    # Opens an M object (always kind M, the counterpart of {#seal}).
    def open(message, aad = nil, context = nil)
      native_open(Args.str(message), Args.aad(aad), Args.aad(context))
    end

    def encrypt_text(plaintext, aad = nil, context = nil)
      native_encrypt_text(Args.str(plaintext), Args.aad(aad), Args.aad(context))
    end

    def decrypt_text(text, aad = nil, context = nil)
      native_decrypt_text(Args.str(text), Args.aad(aad), Args.aad(context))
    end

    # Serializes `value` with the standard JSON library (UTF-8) and returns the armored text.
    def encrypt_json(value, aad = nil, context = nil)
      encrypt_text(JSONText.dump(value), aad, context)
    end

    # Inverse of {#encrypt_json}; returns the Ruby object.
    def decrypt_json(text, aad = nil, context = nil)
      JSONText.load(decrypt_text(text, aad, context))
    end

    def inspect
      "#<#{self.class.name} public_keys=#{public_keys.map(&:id).inspect}>"
    end
    alias to_s inspect
  end

  # Replay protection for the server side of the HTTP protocol (in-memory, bounded).
  class MemoryReplayStore
    def self.new(capacity = DEFAULT_REPLAY_CAPACITY)
      with_capacity(capacity)
    end
  end

  # The response half of a decrypted request.
  class OpenedRequest
    def seal_response(status, content_type, body)
      native_seal_response(status, Args.str(content_type), Args.str(body))
    end

    def inspect
      "#<#{self.class.name} content_type=#{content_type.inspect} body_bytes=#{body.bytesize}>"
    end
    alias to_s inspect
  end

  # Decrypts the response to exactly one request.
  class ResponseOpener
    def open(status, body)
      native_open(status, Args.str(body))
    end
  end
end

require_relative "xwing_hpke/http"
