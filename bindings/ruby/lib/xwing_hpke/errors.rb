# frozen_string_literal: true

module XWingHPKE
  # Base class of every error raised by this library. `#code` is the stable, language
  # independent code of Contract 00 section 12.
  class XWingHPKEError < StandardError
    attr_reader :code

    def initialize(message = nil, code: nil)
      super(message)
      @code = code
    end

    # The HTTP status a server answers with when opening a request fails with this error
    # (Contract 01 A4: 503 replay_store_full, 500 rng_failure, otherwise 400).
    def http_status
      XWingHPKE.native_http_status(code.to_s)
    end
  end

  Error = XWingHPKEError

  # invalid_format, unsupported_version, unsupported_suite
  class InvalidFormatError < XWingHPKEError; end
  # invalid_key
  class InvalidKeyError < XWingHPKEError; end
  # unknown_key
  class UnknownKeyError < XWingHPKEError; end
  # decryption_failed (deliberately undifferentiated)
  class DecryptionError < XWingHPKEError; end
  # request_expired, replay_detected, replay_store_full
  class ReplayError < XWingHPKEError; end
  # invalid_argument
  class InvalidArgumentError < XWingHPKEError; end
  # rng_failure
  class RandomnessError < XWingHPKEError; end

  ERROR_CLASSES = {
    "invalid_format" => InvalidFormatError,
    "unsupported_version" => InvalidFormatError,
    "unsupported_suite" => InvalidFormatError,
    "invalid_key" => InvalidKeyError,
    "unknown_key" => UnknownKeyError,
    "decryption_failed" => DecryptionError,
    "request_expired" => ReplayError,
    "replay_detected" => ReplayError,
    "replay_store_full" => ReplayError,
    "invalid_argument" => InvalidArgumentError,
    "rng_failure" => RandomnessError
  }.freeze

  # Builds the exception for a stable code. The native extension calls this for every core error.
  def self.build_error(code, message)
    ERROR_CLASSES.fetch(code).new(message, code: code)
  end
end
