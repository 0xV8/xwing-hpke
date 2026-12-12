# frozen_string_literal: true

require_relative "scripts/stage_gem"

# `gem build xwing-hpke.gemspec` is the whole build: it generates the bundled LICENSE and THIRD_PARTY_NOTICES and the
# standalone native crate (see scripts/stage_gem.rb) before the file list is read.
GemStage.license!(__dir__)
GemStage.stage!(__dir__) if GemStage.building_gem?
staged = File.file?(File.join(__dir__, GemStage::STAGE, "Cargo.toml"))

Gem::Specification.new do |spec|
  spec.name = "xwing-hpke"
  spec.version = File.read(File.join(__dir__, "lib/xwing_hpke/version.rb"))[/VERSION = "([^"]+)"/, 1]
  spec.authors = ["Vipin"]
  spec.summary = "Post-quantum hybrid encryption for Ruby: X-Wing (X25519 + ML-KEM-768) in HPKE (RFC 9180). Source-available."
  spec.description = "Source-available post-quantum (PQC, quantum-safe) hybrid encryption for Ruby: X-Wing, which combines " \
                     "X25519 with ML-KEM-768 (formerly Kyber), inside HPKE (RFC 9180). Includes a Rack middleware " \
                     "(works with Rails and Sinatra), a Net::HTTP client and an ActiveRecord attribute type."
  spec.homepage = "https://github.com/0xV8/xwing-hpke"
  spec.license = "LicenseRef-xwing-hpke-1.0"
  spec.required_ruby_version = ">= 3.3"
  spec.metadata["rubygems_mfa_required"] = "true"
  spec.metadata["source_code_uri"] = "https://github.com/0xV8/xwing-hpke"
  spec.metadata["changelog_uri"] = "https://github.com/0xV8/xwing-hpke/blob/main/docs/releases/CHANGELOG.md"
  spec.metadata["documentation_uri"] = "https://github.com/0xV8/xwing-hpke/blob/main/bindings/ruby/README.md"
  spec.metadata["bug_tracker_uri"] = "https://github.com/0xV8/xwing-hpke/issues"

  spec.files = Dir.chdir(__dir__) do
    Dir["lib/**/*.rb", "README.md", "LICENSE", "THIRD_PARTY_NOTICES", "#{GemStage::STAGE}/**/*"].select { |f| File.file?(f) }
  end
  spec.require_paths = ["lib"]
  spec.extensions = staged ? ["#{GemStage::STAGE}/extconf.rb"] : []

  spec.add_dependency "rb_sys", "~> 0.9"
end
