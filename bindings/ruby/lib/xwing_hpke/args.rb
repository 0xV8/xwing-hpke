# frozen_string_literal: true

module XWingHPKE
  # Argument normalization shared by every public method. Strings are taken as their raw bytes,
  # whatever their encoding: nothing is transcoded, and no input byte is ever put in a message.
  # The native side validates UTF-8 wherever text is required.
  module Args
    module_function

    def str(value)
      raise TypeError, "expected a String, got #{value.class}" unless value.is_a?(String)

      value
    end

    # One element of a structured AAD: String (raw bytes) or Integer (decimal ASCII).
    def part(value)
      case value
      when String then value
      when Integer then value.to_s
      else raise TypeError, "AAD parts must be String or Integer, got #{value.class}"
      end
    end

    # The `aad` and `context` arguments: nil (empty), a String (raw), or an Array of parts.
    def aad(value)
      case value
      when nil then ""
      when String then value
      when Array then XWingHPKE.encode_aad(value)
      else raise TypeError, "expected nil, String or Array, got #{value.class}"
      end
    end
  end
end
