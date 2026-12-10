# frozen_string_literal: true

require "simplecov"
SimpleCov.start do
  enable_coverage :branch
  add_filter "/test/"
  add_filter "/vendor/"
  track_files "lib/**/*.rb"
  minimum_coverage line: 100, branch: 100
end

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "minitest/autorun"
require "json"
require "pp"
require "xwing_hpke"
require "xwing_hpke/rack"
require "xwing_hpke/active_record"

module TestSupport
  VECTORS = JSON.parse(File.read(File.expand_path("../../../test-vectors/v1.json", __dir__)))

  def self.hex(str)
    [str].pack("H*")
  end

  def new_ring
    XWingHPKE::Keyring.new([XWingHPKE::SecretKey.generate])
  end

  def vector_ring
    XWingHPKE::Keyring.from_text(VECTORS["keyring"])
  end

  # Collects log output from the middleware.
  def log_io
    @log_io ||= StringIO.new
  end

  def logger
    @logger ||= Logger.new(log_io)
  end
end
Minitest::Test.include TestSupport
