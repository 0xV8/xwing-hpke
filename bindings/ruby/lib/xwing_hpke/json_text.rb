# frozen_string_literal: true

require "json"

module XWingHPKE
  # The one pair of helpers behind every JSON path (`encrypt_json`, `decrypt_json` and the JSON
  # column). Both raise this gem's own error with a fixed message and no `cause`: the JSON library's
  # errors carry the offending value (`#invalid_object`, parser excerpts), and that value is
  # plaintext. Nothing of the input reaches a message, `detailed_message`, `full_message`, `Marshal`
  # or `#cause`.
  module JSONText
    # Contract 02 "One JSON profile": writers refuse values nested deeper than this many arrays or
    # objects, readers accept every document up to it. The library's own default (100) would refuse
    # documents the other bindings write, so it is set explicitly on both sides.
    MAX_DEPTH = 512
    # Duplicate member names are accepted and the last wins (json before 2.13 does this always; the
    # option says so for newer versions, which warn or refuse by default).
    PARSE = { max_nesting: MAX_DEPTH, allow_duplicate_key: true }.freeze
    GENERATE = { max_nesting: MAX_DEPTH }.freeze

    module_function

    # The UTF-8 JSON text of `value`. A String (or Hash key) that is not valid UTF-8 is
    # `invalid_argument`; a value the JSON library cannot represent is too.
    def dump(value)
      refuse_write unless clean?(value)

      JSON.generate(value, **GENERATE)
    rescue JSON::JSONError, EncodingError
      refuse_write
    end

    # The Ruby value of decrypted bytes: valid UTF-8 JSON, else `invalid_format`.
    def load(plain)
      text = plain.force_encoding(Encoding::UTF_8)
      refuse_read unless text.valid_encoding?
      value = JSON.parse(text, **PARSE)
      clean?(value) ? value : refuse_read
    rescue JSON::JSONError
      refuse_read
    end

    def refuse_write
      raise XWingHPKE.build_error("invalid_argument", "invalid_argument: value is not valid UTF-8 JSON"), cause: nil
    end

    def refuse_read
      raise XWingHPKE.build_error("invalid_format", "invalid_format: decrypted value is not valid UTF-8 JSON"), cause: nil
    end

    # Marks the end of a container on the work stack of {clean?}.
    Close = Struct.new(:container)
    private_constant :Close

    # Whether every String (hash keys included) in `root` is valid text (a binary String only if
    # it is plain ASCII), every number is finite, no container contains itself, and at most
    # MAX_DEPTH arrays or objects are nested. It uses an explicit work stack, not recursion: a
    # fiber's stack is small (about 128 KB) and a recursive walk would fail at a few hundred levels.
    def clean?(root)
      open = {}.compare_by_identity # the containers around the node being visited
      work = [root]
      until work.empty?
        node = work.pop
        if node.is_a?(Close)
          open.delete(node.container)
        elsif !visit(node, open, work)
          return false
        end
      end
      true
    end

    def visit(node, open, work)
      case node
      when String then text?(node)
      when Symbol then text?(node.name)
      when Float then node.finite?
      when Hash, Array then enter(node, open, work)
      else true
      end
    end

    # Opens a container: its members go on the work stack, a Close marker below them.
    def enter(container, open, work)
      return false if open.key?(container) || open.size >= MAX_DEPTH

      open[container] = true
      work << Close.new(container)
      if container.is_a?(Hash)
        container.all? { |key, item| text?(key.to_s) && work.push(item) }
      else
        work.concat(container)
        true
      end
    end

    def text?(string)
      string.valid_encoding? && (string.encoding != Encoding::BINARY || string.ascii_only?)
    end
  end
end
