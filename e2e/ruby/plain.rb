# frozen_string_literal: true

# Plain-API program (impl ruby-plain): seal/open byte-compatible with the CLI.
# Run: ruby plain.rb seal --public-key-file pk --in x --out y [--aad A --context C] | open --in y --out z
require "json"
require "optparse"
require "xwing_hpke"

opts = { aad: "", context: "" }
OptionParser.new do |o|
  o.on("--public-key-file F") { |v| opts[:pk] = v }
  o.on("--in F") { |v| opts[:in] = v }
  o.on("--out F") { |v| opts[:out] = v }
  o.on("--dir D") { |v| opts[:dir] = v }
  o.on("--aad A") { |v| opts[:aad] = v }
  o.on("--context C") { |v| opts[:context] = v }
end.parse!
cmd = ARGV.shift

# J1 (Contract 06 amendment): the shared JSON profile through the binding's own JSON helpers.
J_AAD = "j1"
J_CTX = "xwing-hpke:j1"
LEAF = "\u{1D11E}\u{1F600} end"

def deep_value
  v = [LEAF]
  511.times { v = [v] }
  v
end

def deep_value?(v)
  511.times do
    return false unless v.is_a?(Array) && v.size == 1

    v = v[0]
  end
  v == [LEAF]
end

if cmd == "json-write"
  ring = XWingHPKE::Keyring.from_env
  File.write("#{opts[:dir]}/deep.pqe", ring.encrypt_json(deep_value, J_AAD, J_CTX))
  File.write("#{opts[:dir]}/dup.pqe", ring.encrypt_text('{"k":"first","k":"last"}', J_AAD, J_CTX))
  File.write("#{opts[:dir]}/deep513.pqe", ring.encrypt_text("#{'[' * 513}1#{']' * 513}", J_AAD, J_CTX))
  too_deep = 1
  513.times { too_deep = [too_deep] }
  begin
    ring.encrypt_json(too_deep, J_AAD, J_CTX)
    warn "error: depth-513 write accepted"
    exit 1
  rescue XWingHPKE::XWingHPKEError => e
    (warn "error: depth-513 write gave #{e.code}"; exit 1) unless e.code == "invalid_argument"
  end
  puts JSON.generate("impl" => "ruby-plain", "wrote" => 3)
  exit 0
elsif cmd == "json-read"
  ring = XWingHPKE::Keyring.from_env
  get = ->(n) { File.read("#{opts[:dir]}/#{n}") }
  problems = []
  begin
    problems << "deep: value differs" unless deep_value?(ring.decrypt_json(get.("deep.pqe"), J_AAD, J_CTX))
    problems << "dup: last key did not win" unless ring.decrypt_json(get.("dup.pqe"), J_AAD, J_CTX) == { "k" => "last" }
  rescue XWingHPKE::XWingHPKEError => e
    problems << "deep/dup: #{e.code}"
  end
  begin
    ring.decrypt_json(get.("deep513.pqe"), J_AAD, J_CTX)
    problems << "deep513: accepted"
  rescue XWingHPKE::XWingHPKEError => e
    problems << "deep513: #{e.code}" unless e.code == "invalid_format"
  end
  puts JSON.generate("reader" => "ruby-plain", "ok" => problems.empty?,
                     "detail" => problems.empty? ? "depth 512, duplicate keys, 513 refused" : problems.join("; "))
  exit(problems.empty? ? 0 : 1)
end

begin
  data = File.binread(opts[:in])
  out =
    case cmd
    when "seal"
      pk = XWingHPKE::PublicKey.from_text(File.read(opts[:pk]).strip)
      # PublicKey has no seal_text in Ruby: a public-only keyring produces the armor.
      XWingHPKE::Keyring.new([pk]).encrypt_text(data, opts[:aad], opts[:context])
    when "open"
      XWingHPKE::Keyring.from_env.decrypt_text(data.strip, opts[:aad], opts[:context])
    else abort("usage: plain.rb (seal|open) ...")
    end
  File.binwrite(opts[:out], out)
rescue XWingHPKE::XWingHPKEError => e
  warn "error: #{e.code}"
  exit 1
end
