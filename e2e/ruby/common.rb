# frozen_string_literal: true

# Settings every Ruby server shares (Contract 06 section 2.1).
require "xwing_hpke"
require "xwing_hpke/rack"

module E2E
  def self.options
    {
      keyring: XWingHPKE::Keyring.from_env, # XWING_HPKE_KEYS
      require_encryption: true,
      exempt_paths: ["/healthz"],
      window_seconds: 300,
      bind_target: true,
      max_body_bytes: 1024 * 1024,
      serve_public_keys: ENV["SERVE_PUBLIC_KEYS"] == "1"
    }
  end
end
